// Package proxy is the proxy process's proxy listener: capability token check, routing
// of each CONNECT to a credentialed host, an agent host or a blind tunnel, TLS
// termination with proxy CA leaves, injection, scrub and the network guard
// (docs/ARCHITECTURE.md "Request path").
//
// Every error path denies the request and never attaches a credential.
package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/azure"
	"github.com/dsfaccini/scro/proxy/internal/cloudflare"
	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/counters"
	"github.com/dsfaccini/scro/proxy/internal/fly"
	"github.com/dsfaccini/scro/proxy/internal/gate"
	"github.com/dsfaccini/scro/proxy/internal/gcp"
	"github.com/dsfaccini/scro/proxy/internal/hetzner"
	"github.com/dsfaccini/scro/proxy/internal/keybox"
	"github.com/dsfaccini/scro/proxy/internal/mcp"
	"github.com/dsfaccini/scro/proxy/internal/mcpoauth"
	"github.com/dsfaccini/scro/proxy/internal/npm"
	"github.com/dsfaccini/scro/proxy/internal/oauthcache"
	"github.com/dsfaccini/scro/proxy/internal/pgbroker"
	"github.com/dsfaccini/scro/proxy/internal/polar"
	"github.com/dsfaccini/scro/proxy/internal/railway"
	"github.com/dsfaccini/scro/proxy/internal/redact"
	"github.com/dsfaccini/scro/proxy/internal/sigv4"
	"github.com/dsfaccini/scro/proxy/internal/slack"
	"github.com/dsfaccini/scro/proxy/internal/ssbroker"
	"github.com/dsfaccini/scro/proxy/internal/sshbroker"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/workspace"
)

// Tokens looks up capability token records.
type Tokens interface {
	// Token returns the record with this token id. While the vault is unlocked
	// the implementation checks the record MAC and returns an error when it
	// fails, with verified true on success. While the vault is locked it returns
	// the record unchecked with verified false; such a token reaches only blind
	// tunnels and own logins (DECISIONS.md D48, C557). An unknown id is an
	// error.
	Token(id string) (tok store.Token, verified bool, err error)
	// Bind binds the token with id, which waits for its first use, to the
	// address addr of that use while the vault is unlocked (C159), and returns
	// the token as stored afterwards: bound to addr, or as a bind that came
	// first left it.
	Bind(id string, addr netip.Addr) (store.Token, error)
}

// Credentials lists the stored credential records. Records are not MAC-checked
// here; Vault.OpenSecret checks them before any secret leaves the vault.
type Credentials interface {
	Credentials() []store.Credential
}

// Vault reports the window and opens secrets.
type Vault interface {
	// Unlocked reports whether a window is open.
	Unlocked() bool
	// LockedBy names what locked a locked vault, as the vault state read
	// does (docs/seam.md §7): "start" after a process start; "" unless locked.
	LockedBy() string
	// OpenSecret checks the credential's record MAC and returns its secret. It
	// returns ErrVaultLocked when no window is open and another error when the
	// record MAC fails or the ciphertext does not open. The proxy zeroes the
	// returned slice when the request is done.
	OpenSecret(c store.Credential) ([]byte, error)
}

// ErrVaultLocked is what Vault.OpenSecret returns when no window is open.
var ErrVaultLocked = errors.New("vault locked")

// ErrPGBrokerDisabled is what PGTargetOffer returns when SCRO_PROXY_PG_BROKER=off.
var ErrPGBrokerDisabled = errors.New("PostgreSQL broker is disabled (SCRO_PROXY_PG_BROKER=off)")

// Blocks tells which machines and runs of cloud jobs the person blocked.
// *blocks.List implements it.
type Blocks interface {
	// Until is when the block on agentID, or on the run instanceID under it,
	// ends; ok is false while neither is blocked.
	Until(agentID, instanceID string) (until time.Time, ok bool)
}

// CA mints leaf certificates. *ca.CA implements it.
type CA interface {
	// Leaf returns a leaf for a host name or IP address without a port.
	Leaf(host string) (*tls.Certificate, error)
	// GetCertificate fits tls.Config.GetCertificate; it serves the proxy listener itself.
	GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error)
}

// Resolver resolves host names. *net.Resolver implements it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// DialFunc dials a checked "ip:port" address.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// DefaultMaxBodyBytes is the default bound on a buffered request body.
const DefaultMaxBodyBytes = 64 << 20

// CanaryRecorder records calibrated CONNECT anomaly alerts and aggregate
// diagnostic counters without synchronous disk fsyncs or HTTP calls.
// *canaries.Manager implements it.
type CanaryRecorder interface {
	RecordAnomaly(kind, surface, agentID, tokenID, sourceKey, sourceIP string)
	IncExpiredKeyProof()
	IncUnboundKeyProof()
	IncUnknownToken()
	IncExpiredToken()
	IncFirstUseLocked()
	IncNonConnectProbe()
}

// Config wires the proxy. CA, Tokens, Credentials and Vault are required.
type Config struct {
	CA          CA
	Tokens      Tokens
	Credentials Credentials
	Vault       Vault
	// Counters counts for telemetry; nil counts nothing.
	Counters *counters.Set
	// Blocks refuses a blocked machine's requests; nil blocks none.
	Blocks Blocks
	// Canaries records calibrated CONNECT anomaly alerts and diagnostics.
	Canaries CanaryRecorder
	// CanaryDecoys checks enrolled HMAC-indexed proxy/placeholder decoys and
	// serves machine-key-authenticated /v1/forwarder/canary-* routes.
	CanaryDecoys      CanaryDecoyStore
	CanaryReplayCache *canaryRPCReplayCache
	// TLS makes the proxy listener speak TLS with a proxy CA leaf (D12).
	TLS bool
	// RequireProxyProtocolV2 requires every incoming TCP connection on the
	// proxy listener to arrive from TrustedRouters and begin with a valid
	// PROXY protocol v2 header. Off by default.
	RequireProxyProtocolV2 bool
	// TrustedRouters are the router peer IPs/CIDRs permitted to send PROXY
	// protocol v2 headers when RequireProxyProtocolV2 is true.
	TrustedRouters []netip.Prefix
	// GateProcess is the gate process every gate runs in; nil means none, and
	// a request that would use a credential with a gate is refused.
	GateProcess *config.GateProcess
	// GateTimeout bounds an authorize call and an agent host call.
	GateTimeout time.Duration
	// BodyPreviewLimit is the proxy-wide default request-body preview cap in
	// bytes; 0 keeps the built-in default.
	BodyPreviewLimit int
	// Gates holds per-gate settings such as BodyPreviewLimit overrides.
	Gates map[string]config.Gate
	// SelfAddrs are this VM's own public addresses. A blind tunnel never
	// reaches them, on any port (D100).
	SelfAddrs []netip.Prefix
	// BlockedEndpoints refuses connections to local scro service endpoints on
	// both blind tunnels and credentialed routes.
	BlockedEndpoints *EndpointBlocker
	// TunnelRatePerMin bounds sustained blind-tunnel CONNECT attempts per
	// machine token; 0 means DefaultTunnelRatePerMin.
	TunnelRatePerMin int
	// TunnelBurst bounds a burst of blind-tunnel CONNECT attempts per machine
	// token; 0 means DefaultTunnelBurst.
	TunnelBurst int
	// CheckTunnelHost, when set, checks a blind-tunnel or unnamed Azure Key
	// Vault target host before TLS termination or Resolver.LookupNetIP, so
	// refused hostnames emit zero DNS queries. Returning a non-nil error
	// refuses the CONNECT with 403.
	CheckTunnelHost func(name, hostport string) error
	// MaxBodyBytes bounds a buffered request body; 0 means DefaultMaxBodyBytes.
	MaxBodyBytes int64
	// BodyBudgetBytes bounds the request body bytes held at once, at least
	// MaxBodyBytes; 0 means MaxBodyBytes plus 16 MiB.
	BodyBudgetBytes int64
	// RedactorBudget bounds the total live automaton memory held concurrently
	// by active requests and sockets; nil defaults to redact.DefaultBudgetBytes.
	RedactorBudget *redact.Budget
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// Logger receives request logs; nil means slog.Default().
	Logger *slog.Logger

	// UpstreamRoots verifies upstream TLS; nil means the system roots.
	UpstreamRoots *x509.CertPool
	// Resolver resolves CONNECT hosts; nil means net.DefaultResolver.
	Resolver Resolver
	// Dial dials resolved addresses; nil means a net.Dialer with a 10 s timeout.
	Dial DialFunc
	// RemoteDNS hands a name local DNS cannot answer to the upstream proxy;
	// nil, the default, refuses it.
	RemoteDNS *RemoteDNS
	// IsPublic decides which addresses a blind tunnel may reach; nil means PublicAddr.
	IsPublic func(netip.Addr) bool
	// InterfaceAddrs lists this machine's addresses, which a blind tunnel never
	// reaches on any port; nil means net.InterfaceAddrs.
	InterfaceAddrs func() ([]netip.Addr, error)
	// GateClient carries authorize and agent host calls; nil means a
	// transport that ignores proxy environment variables.
	GateClient *http.Client
	// Requests keeps the request record of each authorize call for the vault
	// page (docs/seam.md §5); nil keeps none.
	Requests gate.Recorder
	// Intakes serves the agent host's /v1/intake/ routes (docs/intake.md §3);
	// nil answers them 404.
	Intakes Intakes
	// Keys serves the agent host's key routes (keys.go); nil answers them 404.
	Keys Keys
	// JWTExchanger serves POST /v1/oidc/exchange and ephemeral token lookups.
	JWTExchanger JWTExchanger
	// EnrollHandler serves unauthenticated machine-offer enrollment routes over
	// the agent host (:8080) for machines without vault listener (:443) access.
	EnrollHandler EnrollHandler
	// Agents lists the stored tokens' agent ids, sorted and unique, for
	// GET /v1/agents; nil returns none.
	Agents func() []string
	// VaultOrigin is the vault page's origin, such as https://vault.example.com,
	// from which a credential request's answer builds the link that opens it;
	// empty for none.
	VaultOrigin string
	// CAHashFunc, when set, is read dynamically so an in-place CA replacement updates it.
	CAHash     string
	CAHashFunc func() string
	// OAuthSessionsPath is the path to oauth_sessions.json in the proxy data dir.
	OAuthSessionsPath string
	// OAuthKeySource derives the 32-byte oauth_sessions.json AEAD key from the
	// unlocked vault key.
	OAuthKeySource func() ([]byte, error)
	// OAuthCIMDURL overrides the default CIMD client metadata URL.
	OAuthCIMDURL string
	// OAuthSealToKey seals an immutable MCP OAuth enrollment root to the seal key.
	OAuthSealToKey func(info, secret []byte) (enc, ct []byte, err error)
	// OAuthSendOffer stages an MCP OAuth credential offer in keybox.
	OAuthSendOffer func(o keybox.Offer) (keybox.Offer, error)
	// OAuthAllowHost is set only in proxytest builds to permit explicitly mapped
	// test upstream OAuth hosts while keeping SSRF blocking active for all others.
	OAuthAllowHost func(host string) bool
	// OAuthAllowInsecureHTTP permits http:// upstream OAuth endpoints in unit tests only.
	OAuthAllowInsecureHTTP bool
	// PGTargetOffer validates and stores a pending pg.target.v1 enrollment offer
	// from POST https://scro.agent/v1/pg-target-offers.
	PGTargetOffer func(target store.PGTarget) (PGTargetOfferReply, error)
	// PGBroker serves Streamable HTTP MCP calls on pg.scro.agent when enabled.
	PGBroker PGBroker
	// SSHBroker signs SSH logins on ssh.scro.agent; nil answers 503.
	SSHBroker SSHBroker
	// SSHOffers holds the SSH keys and targets a machine proposes; nil answers 503.
	SSHOffers SSHOffers
	// BlockBlindSSH refuses SSH through a blind tunnel for every machine.
	BlockBlindSSH bool
}

// PGTargetOfferReply is the non-secret offer receipt returned to the CLI.
type PGTargetOfferReply struct {
	OfferID        string    `json:"offer_id"`
	Code           string    `json:"code"`
	ContractSHA256 string    `json:"contract_sha256"`
	ExpiresAt      time.Time `json:"expires_at"`
	ReviewURL      string    `json:"review_url,omitempty"`
}

// Proxy is the proxy listener. Create it with New.
type Proxy struct {
	cfg Config
	log *slog.Logger
	// gate calls the gate process; nil without one.
	gate *gate.Client
	// agentHost is the canonical agent host; empty means none.
	agentHost string
	upstream  *http.Client
	// s3Upstream carries the requests of the S3 rows of the sigv4 host table:
	// upstream's transport with its transparent decompression off, so the
	// proxy process relays the bytes S3 sends (C63).
	s3Upstream *http.Client
	// wsUpstream carries WebSocket upgrade requests over HTTP/1.1 because
	// HTTP/2 ALPN cannot return 101 Switching Protocols.
	wsUpstream *http.Client
	// publicUpstream carries own-login requests on unlisted *.googleapis.com
	// hosts through p.dialTunnel, enforcing the same network guard as blind
	// tunnels and own-login upgrades.
	publicUpstream *http.Client
	agentHTTP      *http.Client
	// google gets and holds Google access tokens; DropGoogleTokens clears
	// it when the vault's window closes (docs/design/google-cloud.md §2.2).
	google *gcp.Exchanger
	// azure gets and holds Entra access tokens; DropAzureTokens clears it
	// when the vault's window closes.
	azure *azure.Exchanger
	// mcpSchemas passively caches tools/list inputSchema hashes for Gate: "mcp";
	// DropMCPSchemas clears it when the vault's window closes.
	mcpSchemas *mcp.SchemaCache
	// oauthCache persists rotated MCP OAuth 2.1 tokens in oauth_sessions.json
	// sealed under HKDF-SHA256(vault_key, "scro/v1/mcp-oauth-session").
	oauthCache *oauthcache.Cache
	// oauth coordinates the two-leg federated OAuth 2.1 broker and enroll-intents.
	oauth *mcpoauth.Broker
	srv   *http.Server
	// bodies is the body budget (C303).
	bodies *bodyBudget
	// redactors bounds concurrent compiled Redactor memory.
	redactors *redact.Budget
	// redactorCache retains compiled immutable Redactor instances for static
	// vault-backed credentials, accounted inside redactors.
	redactorCache *redactorCache
	// clock bounds body and redactor budget waits across machine sleep; nil
	// means the system clock. Only tests set it.
	clock vault.Clock
	// exchangeLimits bounds unauthenticated POST /v1/oidc/exchange calls per IP.
	exchangeLimits *exchangeRateLimiter
	// tunnelLimits bounds blind-tunnel CONNECT attempts per machine token,
	// including while the vault is locked (C-blind-tunnel-connect-limit).
	tunnelLimits *tunnelRateLimiter
	// sessions tracks recently active forwarder sessions per agent for the vault
	// page's Block modal.
	sessions *sessionTracker

	// retries serves connections kept open after a 407 (D128).
	retries     *retryListener
	retriesOnce sync.Once

	mu          sync.Mutex
	conns       map[net.Conn]struct{}
	idle        map[net.Conn]struct{}
	done        bool
	stopping    chan struct{}
	stopOnce    sync.Once
	closeCtx    context.Context
	closeCancel context.CancelFunc
	// window is the current unlock window, or while the vault is locked the
	// next one (WindowClosed).
	window atomic.Pointer[window]
	termWG sync.WaitGroup

	// upstreamByCred tracks the last upstream HTTP status and time seen per
	// credential id since this process started, for GET /v1/token.
	// Cleared on restart; matched against the
	// credential's current stamp so secret rotation clears stale 401s.
	upstreamMu     sync.Mutex
	upstreamByCred map[string]upstreamRecord

	// sockets holds the carried sockets (docs/design/websocket.md §6).
	sockets socketRegistry
	// socketTick is how often a carried socket runs its checks again:
	// socketRecheck, shorter in tests.
	socketTick time.Duration
	// socketTimer fires when the clock reaches a carried socket's token
	// expiry: clockTimer, driven by the test's clock in tests.
	socketTimer func(at time.Time) (<-chan time.Time, func())
	// socketCloseWrite bounds the proxy process's close frame to a client and
	// the wait for the provider to end its connection after its own:
	// socketCloseWrite, shorter in tests.
	socketCloseWrite time.Duration
	// socketClosed, when set, gets a closed socket's wire forms after they
	// are cleared, for tests.
	socketClosed func(forms [][]byte)

	// bodyIdle, streamRecheck and exchangeReadTimeout are the constants of
	// those names, shorter in tests.
	bodyIdle, streamRecheck, exchangeReadTimeout time.Duration
}

type upstreamRecord struct {
	stamp              string
	lastStatus         int
	lastAt             time.Time
	last401At          *time.Time
	last401MissingPerm string
}

// RecordUpstream records the HTTP status upstream returned for a request using
// credential id with stamp. Called from the proxy
// listener and from the fetch listener.
func (p *Proxy) RecordUpstream(credID, stamp string, status int) {
	p.RecordUpstreamDetail(credID, stamp, status, "")
}

// RecordUpstreamDetail records the HTTP status upstream returned for a request
// using credential id with stamp, along with any validated missing-permission
// detail parsed from a restricted-key 401 response.
func (p *Proxy) RecordUpstreamDetail(credID, stamp string, status int, missingPerm string) {
	now := p.cfg.Now().UTC()
	p.upstreamMu.Lock()
	defer p.upstreamMu.Unlock()
	cur := p.upstreamByCred[credID]
	if cur.stamp != stamp {
		cur = upstreamRecord{stamp: stamp}
	}
	cur.lastStatus = status
	cur.lastAt = now
	if status == http.StatusUnauthorized {
		t := now
		cur.last401At = &t
		cur.last401MissingPerm = missingPerm
	}
	p.upstreamByCred[credID] = cur
}

func (p *Proxy) upstreamFor(credID, stamp string) *tokenUpstream {
	p.upstreamMu.Lock()
	defer p.upstreamMu.Unlock()
	rec, ok := p.upstreamByCred[credID]
	if !ok || rec.stamp != stamp {
		return nil
	}
	var last401 *time.Time
	if rec.last401At != nil {
		t := *rec.last401At
		last401 = &t
	}
	return &tokenUpstream{
		LastStatus:               rec.lastStatus,
		LastAt:                   rec.lastAt,
		Last401At:                last401,
		Last401MissingPermission: rec.last401MissingPerm,
	}
}

// New checks cfg and returns a proxy.
func New(cfg Config) (*Proxy, error) {
	if cfg.CA == nil || cfg.Tokens == nil || cfg.Credentials == nil || cfg.Vault == nil {
		return nil, errors.New("proxy: CA, Tokens, Credentials and Vault are required")
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if cfg.BodyBudgetBytes <= 0 {
		cfg.BodyBudgetBytes = cfg.MaxBodyBytes + bodyHeadroom
	}
	if cfg.BodyBudgetBytes < cfg.MaxBodyBytes {
		return nil, errors.New("proxy: BodyBudgetBytes must be at least MaxBodyBytes")
	}
	if cfg.RedactorBudget == nil {
		cfg.RedactorBudget = redact.NewBudget(redact.DefaultBudgetBytes)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Resolver == nil {
		cfg.Resolver = net.DefaultResolver
	}
	if cfg.Dial == nil {
		d := &net.Dialer{Timeout: 10 * time.Second}
		cfg.Dial = d.DialContext
	}
	if cfg.IsPublic == nil {
		cfg.IsPublic = PublicAddr
	}
	if cfg.InterfaceAddrs == nil {
		cfg.InterfaceAddrs = interfaceAddrs
	}
	if cfg.GateTimeout <= 0 {
		return nil, errors.New("proxy: GateTimeout must be positive")
	}
	if err := config.ValidateTrustedRouters(cfg.RequireProxyProtocolV2, cfg.TrustedRouters); err != nil {
		return nil, err
	}
	closeCtx, closeCancel := context.WithCancel(context.Background())
	bodies := newBodyBudget(cfg.BodyBudgetBytes)
	bodies.now = cfg.Now
	redCache := newRedactorCache(maxCachedRedactors)
	budget := cfg.RedactorBudget
	budget.SetEvictor(func(need int64) int64 {
		return redCache.evictIdle(budget, need)
	})
	p := &Proxy{
		cfg:                 cfg,
		log:                 cfg.Logger,
		conns:               map[net.Conn]struct{}{},
		idle:                map[net.Conn]struct{}{},
		stopping:            make(chan struct{}),
		closeCtx:            closeCtx,
		closeCancel:         closeCancel,
		upstreamByCred:      map[string]upstreamRecord{},
		retries:             &retryListener{conns: make(chan net.Conn), done: make(chan struct{})},
		bodies:              bodies,
		redactors:           budget,
		redactorCache:       redCache,
		exchangeLimits:      newExchangeRateLimiter(cfg.Now),
		tunnelLimits:        newTunnelRateLimiter(cfg.Now, cfg.TunnelRatePerMin, cfg.TunnelBurst),
		sessions:            newSessionTracker(),
		socketTick:          socketRecheck,
		bodyIdle:            bodyIdle,
		streamRecheck:       streamRecheck,
		exchangeReadTimeout: exchangeReadTimeout,
	}
	p.window.Store(newWindow())
	p.socketTimer, p.socketCloseWrite = p.clockTimer, socketCloseWrite
	if gp := cfg.GateProcess; gp != nil {
		if gp.URL == nil {
			return nil, errors.New("proxy: the gate process has no URL")
		}
		p.gate = gate.New(*gp, cfg.GateTimeout, cfg.GateClient, cfg.Requests)
		if err := p.gate.SetPreviewLimits(gate.PreviewLimitsFromConfig(cfg.BodyPreviewLimit, cfg.Gates)); err != nil {
			return nil, fmt.Errorf("proxy: body preview limits: %w", err)
		}
		if gp.AgentHost != "" {
			h, err := allowlist.CanonicalHost(gp.AgentHost)
			if err != nil {
				return nil, fmt.Errorf("proxy: agent host: %w", err)
			}
			p.agentHost = h
		}
	}
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	transport := &http.Transport{
		DialContext:           p.dialUpstream,
		TLSClientConfig:       &tls.Config{RootCAs: cfg.UpstreamRoots, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 10 * time.Minute, // the openai and anthropic SDK default (D142)
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConnsPerHost:   16,
		ForceAttemptHTTP2:     true,
	}
	p.upstream = &http.Client{Transport: transport, CheckRedirect: noRedirect}
	wsTransport := transport.Clone()
	wsTransport.ForceAttemptHTTP2 = false
	wsTransport.TLSClientConfig.NextProtos = []string{"http/1.1"}
	p.wsUpstream = &http.Client{Transport: wsTransport, CheckRedirect: noRedirect}
	p.google = gcp.NewExchanger(p.upstream, cfg.Now)
	p.azure = azure.NewExchanger(p.upstream, cfg.Now)
	p.mcpSchemas = mcp.NewSchemaCache(mcp.DefaultMaxSchemaEntries)
	p.oauthCache = oauthcache.NewCache(cfg.OAuthSessionsPath, cfg.OAuthKeySource, p.currentCredStamp, cfg.Now)
	p.oauthCache.Refreshed = cfg.Counters.MCPOAuthRefresh
	oauthTransport := transport.Clone()
	oauthTransport.DialContext = p.dialPublic
	oauthHTTP := &http.Client{Transport: oauthTransport, CheckRedirect: noRedirect, Timeout: cfg.GateTimeout}
	p.oauth = mcpoauth.NewBroker(oauthHTTP, cfg.Now, mcpoauth.OfferDeps{
		Unlocked:          cfg.Vault.Unlocked,
		SealToKey:         cfg.OAuthSealToKey,
		SendOffer:         cfg.OAuthSendOffer,
		Cache:             p.oauthCache,
		VaultOrigin:       cfg.VaultOrigin,
		CIMDURL:           cfg.OAuthCIMDURL,
		AllowInsecureHTTP: cfg.OAuthAllowInsecureHTTP,
	})
	s3 := transport.Clone()
	s3.DisableCompression = true
	p.s3Upstream = &http.Client{Transport: s3, CheckRedirect: noRedirect}
	publicTransport := transport.Clone()
	publicTransport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		name, portStr, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		c, err := p.dialTunnel(ctx, name, net.JoinHostPort(name, portStr))
		if err != nil {
			return nil, err
		}
		return &checkedConn{Conn: c}, nil
	}
	p.publicUpstream = &http.Client{Transport: publicTransport, CheckRedirect: noRedirect}
	if cfg.GateClient != nil {
		c := *cfg.GateClient
		p.agentHTTP = &c
	} else if cfg.GateProcess != nil {
		p.agentHTTP = &http.Client{Transport: gate.GateTransportFor(*cfg.GateProcess)}
	} else {
		p.agentHTTP = &http.Client{Transport: gate.GateTransport()}
	}
	p.agentHTTP.CheckRedirect = noRedirect
	p.agentHTTP.Timeout = cfg.GateTimeout
	var protos http.Protocols
	protos.SetHTTP1(true)
	protos.SetHTTP2(true)
	p.srv = &http.Server{
		Handler:           http.HandlerFunc(p.handleConnect),
		Protocols:         &protos,
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          slog.NewLogLogger(cfg.Logger.Handler(), slog.LevelDebug),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if rc, ok := c.(*retryConn); ok {
				ctx = context.WithValue(ctx, retryKey{}, true)
				if rc.tlsState != nil {
					ctx = context.WithValue(ctx, tlsStateKey{}, rc.tlsState)
				}
				return ctx
			}
			return ctx
		},
	}
	return p, nil
}

// ActiveSessions returns recently seen forwarder sessions for agentID.
func (p *Proxy) ActiveSessions(agentID string) []ActiveSession {
	return p.sessions.List(strings.ToLower(agentID), p.cfg.Now())
}

// Serve accepts CONNECT requests on l until Close. With
// Config.RequireProxyProtocolV2 it enforces trusted router peers and
// mandatory PROXY protocol v2 headers before TLS or HTTP handling. With
// Config.TLS the listener speaks TLS with a proxy CA leaf, preferring HTTP/1.1
// for standard HTTPS_PROXY clients (such as Go net/http) while accepting
// HTTP/2 CONNECT when a client offers h2 alone.
func (p *Proxy) Serve(l net.Listener) error {
	if p.cfg.RequireProxyProtocolV2 {
		ppL, err := newProxyProtoListener(l, p.cfg.TrustedRouters, proxyV2ReadTimeout, p.log)
		if err != nil {
			return err
		}
		l = ppL
	}
	if p.cfg.TLS {
		l = tls.NewListener(l, &tls.Config{
			GetCertificate: p.cfg.CA.GetCertificate,
			MinVersion:     tls.VersionTLS12,
			NextProtos:     []string{"http/1.1", "h2"},
		})
	}
	p.retriesOnce.Do(func() { go p.srv.Serve(p.retries) })
	return p.srv.Serve(l)
}

// ReloadGates updates per-gate body preview limits after a SIGHUP reload of
// SCRO_PROXY_GATES_FILE, preserving the configured proxy-wide default.
func (p *Proxy) ReloadGates(gates map[string]config.Gate) error {
	if p.gate == nil {
		return nil
	}
	return p.gate.SetPreviewLimits(gate.PreviewLimitsFromConfig(p.cfg.BodyPreviewLimit, gates))
}

func (p *Proxy) previewLimit(gateID string) int {
	if p.gate != nil {
		return p.gate.PreviewLimit(gateID)
	}
	return gate.PreviewLimit(gateID)
}

// Close stops the listener and closes every connection, including tunnels.
func (p *Proxy) Close() error {
	p.stopOnce.Do(func() { close(p.stopping) })
	p.closeCancel()
	err := p.srv.Close()
	p.retries.Close()
	p.mu.Lock()
	p.done = true
	for c := range p.conns {
		c.Close()
	}
	p.conns = map[net.Conn]struct{}{}
	p.idle = map[net.Conn]struct{}{}
	p.mu.Unlock()
	if p.redactorCache != nil {
		p.redactorCache.clear()
	}
	return err
}

// Shutdown stops accepting new connections, answers requests waiting on the
// gate or not yet sent upstream with 503 refRestarting, lets requests already
// sent upstream finish within ctx, and closes blind tunnels and any remaining
// connections at the end (docs/design/upgrade-robustness.md §3.3).
func (p *Proxy) Shutdown(ctx context.Context) error {
	p.stopOnce.Do(func() { close(p.stopping) })
	p.mu.Lock()
	for c := range p.idle {
		_ = c.SetReadDeadline(time.Unix(1, 0))
	}
	p.mu.Unlock()
	p.retries.Close()
	srvErr := p.srv.Shutdown(ctx)
	done := make(chan struct{})
	go func() {
		p.termWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
	closeErr := p.Close()
	<-done
	if srvErr != nil && !errors.Is(srvErr, http.ErrServerClosed) {
		return srvErr
	}
	return closeErr
}

// isStopping reports whether Shutdown or Close has begun.
func (p *Proxy) isStopping() bool {
	select {
	case <-p.stopping:
		return true
	default:
		return false
	}
}

// stopContext derives a context from parent that also cancels when p.stopping
// or, unless it is nil, ended closes.
func (p *Proxy) stopContext(parent context.Context, ended <-chan struct{}) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	go func() {
		select {
		case <-p.stopping:
		case <-ended:
		case <-ctx.Done():
		}
		cancel()
	}()
	return ctx, cancel
}

// window is an unlock window. closed closes when it does.
type window struct{ closed chan struct{} }

func newWindow() *window { return &window{make(chan struct{})} }

func (w *window) isClosed() bool {
	select {
	case <-w.closed:
		return true
	default:
		return false
	}
}

func (p *Proxy) setIdle(c net.Conn, isIdle bool) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if isIdle {
		if p.done || p.isStopping() {
			return false
		}
		p.idle[c] = struct{}{}
		return true
	}
	delete(p.idle, c)
	return true
}

func (p *Proxy) track(c net.Conn, terminated bool) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.done || (terminated && p.isStopping()) {
		return false
	}
	p.conns[c] = struct{}{}
	if terminated {
		p.termWG.Add(1)
	}
	return true
}

func (p *Proxy) untrack(c net.Conn, terminated bool) {
	p.mu.Lock()
	delete(p.conns, c)
	delete(p.idle, c)
	p.mu.Unlock()
	c.Close()
	if terminated {
		p.termWG.Done()
	}
}

// route is how a CONNECT is served.
type route int

const (
	routeTunnel route = iota
	routeCredentialed
	routeAgent
	routePG
	routeSSH
	routeExchange
	routeEnroll
	routeMCPEnroll
)

func (r route) String() string {
	switch r {
	case routeCredentialed:
		return "credentialed"
	case routeAgent:
		return "agent"
	case routePG:
		return "pg"
	case routeSSH:
		return "ssh"
	case routeExchange:
		return "exchange"
	case routeEnroll:
		return "enroll"
	case routeMCPEnroll:
		return "mcp_enroll"
	}
	return "tunnel"
}

type requestOptions struct {
	holdMillis         *int
	replyTimeoutMillis *int
	agentNote          string
}

const (
	requestOptionsHeader   = "Scro-Request-Options"
	maxRequestOptionsBytes = 4096
	maxRequestHoldMillis   = 90_000
	maxRequestReplyMillis  = 900_000
	maxRequestAgentNoteLen = 2000
)

func clampIntPtr(v *int, max int) *int {
	if v == nil {
		return nil
	}
	n := *v
	if n < 0 {
		n = 0
	}
	if n > max {
		n = max
	}
	return &n
}

func validStagedNoteToken(s string) bool {
	if !strings.HasPrefix(s, "ntk_") || len(s) < 20 || len(s) > 68 {
		return false
	}
	for i := 4; i < len(s); i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func parseRequestOptionsSuffix(raw string) requestOptions {
	var opts requestOptions
	if raw == "" || len(raw) > 256 {
		return opts
	}
	for _, part := range strings.Split(raw, ",") {
		k, v, ok := strings.Cut(part, "=")
		if !ok || v == "" {
			continue
		}
		switch k {
		case "h":
			if n, err := strconv.Atoi(v); err == nil && n >= 0 {
				opts.holdMillis = clampIntPtr(&n, maxRequestHoldMillis)
			}
		case "r":
			if n, err := strconv.Atoi(v); err == nil && n >= 0 {
				opts.replyTimeoutMillis = clampIntPtr(&n, maxRequestReplyMillis)
			}
		case "n":
			if validStagedNoteToken(v) {
				opts.agentNote = v
			}
		}
	}
	return opts
}

func parseConnectRequestOptions(h http.Header, keyVerified bool) requestOptions {
	var opts requestOptions
	vals := h.Values("Proxy-Authorization")
	if len(vals) == 1 {
		if scheme, enc, ok := strings.Cut(vals[0], " "); ok && strings.EqualFold(scheme, "Basic") {
			if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(enc)); err == nil {
				if user, _, ok := strings.Cut(string(raw), ":"); ok {
					if _, rawOpts, hasOpts := strings.Cut(user, "~"); hasOpts {
						opts = parseRequestOptionsSuffix(rawOpts)
					}
				}
			}
		}
	}
	if !keyVerified {
		return opts
	}
	rawHeader := strings.TrimSpace(h.Get(requestOptionsHeader))
	if rawHeader == "" || len(rawHeader) > maxRequestOptionsBytes {
		return opts
	}
	var decoded struct {
		HoldMillis         *int    `json:"hold_millis"`
		ReplyTimeoutMillis *int    `json:"reply_timeout_millis"`
		AgentNote          *string `json:"agent_note"`
	}
	if err := json.Unmarshal([]byte(rawHeader), &decoded); err != nil {
		return opts
	}
	if decoded.HoldMillis != nil {
		opts.holdMillis = clampIntPtr(decoded.HoldMillis, maxRequestHoldMillis)
	}
	if decoded.ReplyTimeoutMillis != nil {
		opts.replyTimeoutMillis = clampIntPtr(decoded.ReplyTimeoutMillis, maxRequestReplyMillis)
	}
	if decoded.AgentNote != nil {
		note := *decoded.AgentNote
		if utf8.ValidString(note) && len(utf16.Encode([]rune(note))) <= maxRequestAgentNoteLen {
			opts.agentNote = note
		}
	}
	return opts
}

// caller is who opened a CONNECT.
type caller struct {
	tokenID           string
	secret            []byte
	addr              netip.Addr
	agentID           string
	instanceID        string
	workspaceID       string
	actor             *gate.Actor
	trustID           string
	ancestorInstances []string
	displayHint       string
	reqOpts           requestOptions
	ephemeral         bool
	isSubsession      bool
	keyProofVerified  bool
	keyProofPubKey    []byte
	allowedCredIDs    *[]string
	sessionExpiresAt  time.Time
}

// effectiveWorkspaceID returns c.workspaceID, or gate.DefaultWorkspaceID ("default") when unset.
func (c caller) effectiveWorkspaceID() string {
	if c.workspaceID == "" {
		return gate.DefaultWorkspaceID
	}
	return c.workspaceID
}

// tunnelLimitKey returns the durable per-caller key for blind-tunnel CONNECT
// rate limiting. Ephemeral sessions minted across repeated JWT exchanges for
// the same workload run share one bucket keyed on verified InstanceID (or
// TrustID fallback), while persistent tokens and their forwarder subsessions
// share one bucket keyed on tokenID (C-blind-tunnel-connect-limit).
func (s *session) tunnelLimitKey() string {
	if s.ephemeral {
		if s.instanceID != "" {
			return "eph:" + s.instanceID
		}
		if s.trustID != "" {
			return "eph-trust:" + s.trustID
		}
	}
	return "tok:" + s.tokenID
}

// session is one accepted CONNECT.
type session struct {
	caller
	exchangeJWT string
	// host is the canonical CONNECT host, "name:port".
	host string
	// misnamed marks a blind tunnel whose client opened TLS to host instead of
	// the CONNECT host: every request on it is refused (C567).
	misnamed bool
	// name is the CONNECT host name in lowercase, without port.
	name string
	// urlHost is the authority of upstream URLs: name, plus ":port" unless 443.
	urlHost string
	route   route
	// aws is the row of the sigv4 host table for a credentialed urlHost, nil
	// for any other host. Every refusal on such a connection takes the row's
	// error shape.
	aws *sigv4.Row
	// gcp is the row of the Google host table for a credentialed urlHost, nil
	// for any other host; googleToken marks Google's token host. Every refusal
	// on either takes Google's error shape.
	gcp         *gcp.Row
	googleToken bool
	// unlistedGoogle marks a *.googleapis.com host that no credential of the
	// token names, for a token that may use a gcp credential: a request
	// carrying a gcp placeholder (in Authorization or query params) gets a
	// clear refusal naming the host, and any other request goes upstream via
	// the public network guard (or blind-tunnels if the client offers h2-only
	// ALPN).
	unlistedGoogle bool
	// workspace marks a Google Workspace host on which the token may use a
	// credential with gate googleworkspace, where every refusal takes
	// Google's error shape.
	workspace bool
	// searchConsole marks searchconsole.googleapis.com when the token may use
	// a google-search-console credential, where refusals take Google's error
	// shape and URL-prefix site/sitemap path segments allow encoded URLs.
	searchConsole bool
	// azure is the row of the Azure host table for a credentialed urlHost, nil
	// for any other host; azureToken marks Entra's token host. Every refusal
	// takes Azure's error shape on the first and OAuth's on the second.
	azure      *azure.Row
	azureToken bool
	// unnamedVault marks a Key Vault host that no credential of the token
	// names, for a token that may use an azure credential: a placeholder sent
	// there gets a refusal that says how to add the vault, and any other
	// request goes upstream as a blind tunnel would carry it.
	unnamedVault bool
	// cloudflare marks a credentialed api.cloudflare.com, where every
	// refusal takes Cloudflare's error envelope.
	cloudflare bool
	// r2 is the signing row of a credentialed R2 S3 host, nil for any other
	// host. Every refusal on such a connection takes S3's error shape.
	r2 *sigv4.Row
	// npm marks a credentialed registry.npmjs.org, where every refusal takes
	// the registry's error shape (npm.RefusalBody).
	npm bool
	// railway marks a credentialed backboard.railway.com, where every
	// refusal takes the shape the Railway CLI prints on its route.
	railway bool
	// fly marks a credentialed host of the gate fly, where every refusal
	// takes the shape flyctl prints on its route (fly.SurfaceOf).
	fly bool
	// hetzner marks a credentialed api.hetzner.cloud, where every refusal
	// takes Hetzner Cloud's error envelope (hetzner.RefusalBody).
	hetzner bool
	// slack marks a credentialed host of the gate slack, where every refusal
	// takes the Web API's error shape (slack.RefusalBody).
	slack bool
	// ssbroker marks a credentialed host carrying a credential of the gate
	// ssbroker, where every refusal takes the broker's error shape
	// (ssbroker.RefusalBody).
	ssbroker bool
	// polar marks a credentialed api.polar.sh, where every refusal takes
	// Polar's error shape (polar.RefusalBody).
	polar bool
	// mcp marks a credentialed host carrying a Gate: "mcp" credential, where
	// refusals take JSON-RPC 2.0 error envelopes and upgrades are refused.
	mcp bool
	// mcpOAuth marks a host carrying a SchemeMCPOAuth credential (or an active
	// enroll-intent), where Leg 1 / Leg 2 OAuth 2.1 facade paths are intercepted.
	mcpOAuth bool
	// watch is set on a terminated connection.
	watch *clientWatch
	// window is the one the request being served started in.
	window *window
}

func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		if p.cfg.Canaries != nil {
			p.cfg.Canaries.IncNonConnectProbe()
		}
		w.Header().Set("Allow", http.MethodConnect)
		http.Error(w, "scro: the proxy listener speaks only CONNECT", http.StatusMethodNotAllowed)
		return
	}
	addr := remoteAddr(r.RemoteAddr)
	if rawJWT, isExch, unusable := parseExchangeAuth(r.Header); isExch {
		if !addr.IsValid() || unusable || p.agentHost == "" || p.cfg.JWTExchanger == nil {
			p.log.Info("connect", "host", r.URL.Host, "decision", "deny", "status", http.StatusProxyAuthRequired, "reason", "exchange_auth")
			p.cfg.Counters.Refusal(counters.RefusalExchangeAuth)
			w.Header().Set("Proxy-Authenticate", proxyAuthenticate)
			refusal := exchangeOffRefusal
			if unusable {
				refusal = exchangeJWTRefusal
			}
			http.Error(w, refusal, http.StatusProxyAuthRequired)
			return
		}
		target := undotted(r.URL.Host)
		canonHost, err := allowlist.CanonicalHost(target)
		if err != nil || canonHost != p.agentHost {
			p.log.Info("connect", "host", r.URL.Host, "decision", "deny", "status", http.StatusProxyAuthRequired, "reason", "exchange_host")
			p.cfg.Counters.Refusal(counters.RefusalExchangeAuth)
			w.Header().Set("Proxy-Authenticate", proxyAuthenticate)
			http.Error(w, "scro: oidc/jwt proxy credentials work only for the agent host exchange route", http.StatusProxyAuthRequired)
			return
		}
		if !p.exchangeLimits.allow(addr) {
			p.log.Info("connect", "host", r.URL.Host, "decision", "deny", "status", http.StatusTooManyRequests, "reason", "exchange_rate_limit")
			p.cfg.Counters.Refusal(counters.RefusalExchangeRateLimit)
			http.Error(w, "scro: too many JWT exchange attempts; try again shortly", http.StatusTooManyRequests)
			return
		}
		name, port, err := net.SplitHostPort(target)
		if err != nil || name == "" {
			http.Error(w, "scro: CONNECT target must be host:port", http.StatusBadRequest)
			return
		}
		name = strings.ToLower(name)
		urlHost := name
		if port != "443" {
			urlHost = net.JoinHostPort(name, port)
		}
		s := &session{
			caller:      caller{addr: addr},
			host:        canonHost,
			name:        name,
			urlHost:     urlHost,
			route:       routeExchange,
			exchangeJWT: rawJWT,
		}
		rc := http.NewResponseController(w)
		conn, brw, err := rc.Hijack()
		if err != nil {
			return
		}
		client := &bufferedConn{Conn: conn, r: brw.Reader}
		if !p.track(conn, true) {
			conn.Close()
			return
		}
		defer p.untrack(conn, true)
		conn.SetDeadline(time.Time{})
		if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
			return
		}
		p.log.Info("connect", "host", s.host, "route", s.route.String(), "decision", "allow", "status", http.StatusOK)
		p.serveTerminated(client, s)
		return
	}
	if parseEnrollAuth(r.Header) {
		if !addr.IsValid() || p.agentHost == "" || p.cfg.EnrollHandler == nil {
			p.log.Info("connect", "host", r.URL.Host, "decision", "deny", "status", http.StatusProxyAuthRequired, "reason", "enroll_auth")
			p.cfg.Counters.Refusal(counters.RefusalEnrollAuth)
			w.Header().Set("Proxy-Authenticate", proxyAuthenticate)
			http.Error(w, "scro: machine enrollment over the proxy listener is unavailable", http.StatusProxyAuthRequired)
			return
		}
		target := undotted(r.URL.Host)
		canonHost, err := allowlist.CanonicalHost(target)
		if err != nil || canonHost != p.agentHost {
			p.log.Info("connect", "host", r.URL.Host, "decision", "deny", "status", http.StatusProxyAuthRequired, "reason", "enroll_host")
			p.cfg.Counters.Refusal(counters.RefusalEnrollAuth)
			w.Header().Set("Proxy-Authenticate", proxyAuthenticate)
			http.Error(w, "scro: enroll proxy credentials work only for the agent host", http.StatusProxyAuthRequired)
			return
		}
		if !p.exchangeLimits.allow(addr) {
			p.log.Info("connect", "host", r.URL.Host, "decision", "deny", "status", http.StatusTooManyRequests, "reason", "enroll_rate_limit")
			p.cfg.Counters.Refusal(counters.RefusalEnrollRateLimit)
			http.Error(w, "scro: too many machine enrollment attempts; try again shortly", http.StatusTooManyRequests)
			return
		}
		name, port, err := net.SplitHostPort(target)
		if err != nil || name == "" {
			http.Error(w, "scro: CONNECT target must be host:port", http.StatusBadRequest)
			return
		}
		name = strings.ToLower(name)
		urlHost := name
		if port != "443" {
			urlHost = net.JoinHostPort(name, port)
		}
		s := &session{
			caller:  caller{addr: addr},
			host:    canonHost,
			name:    name,
			urlHost: urlHost,
			route:   routeEnroll,
		}
		rc := http.NewResponseController(w)
		conn, brw, err := rc.Hijack()
		if err != nil {
			return
		}
		client := &bufferedConn{Conn: conn, r: brw.Reader}
		if !p.track(conn, true) {
			conn.Close()
			return
		}
		defer p.untrack(conn, true)
		conn.SetDeadline(time.Time{})
		if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
			return
		}
		p.log.Info("connect", "host", s.host, "route", s.route.String(), "decision", "allow", "status", http.StatusOK)
		p.serveTerminated(client, s)
		return
	}
	// The peer address goes to the gate as agent_addr (D114); without
	// one the connection is refused.
	tok, tokenID, secret, sessionHint, refusal := store.Token{}, "", []byte(nil), "", tokenRefusal
	var keyClaims KeyProofClaims
	var keyVerified bool
	if addr.IsValid() {
		tok, tokenID, secret, sessionHint, refusal = p.authenticate(r.Header, addr)
		if refusal == "" {
			var kpFail keyProofFailure
			keyClaims, keyVerified, refusal, kpFail = verifyConnectKeyProofDetailed(r, tok, r.URL.Host, p.cfg.Now())
			if p.cfg.Canaries != nil {
				switch kpFail {
				case keyProofFailMismatch:
					p.cfg.Canaries.RecordAnomaly("anomaly.key_proof", "proxy_connect", tok.CanonicalAgentID(), tok.ID, tok.ID, addr.String())
				case keyProofFailExpired:
					p.cfg.Canaries.IncExpiredKeyProof()
				case keyProofFailUnbound:
					p.cfg.Canaries.IncUnboundKeyProof()
				}
			}
		}
	}
	if refusal != "" {
		p.log.Info("connect", "host", r.URL.Host, "decision", "deny", "status", http.StatusProxyAuthRequired, "reason", refusalReason(refusal))
		// A client's first CONNECT without credentials asks for the challenge.
		if len(r.Header.Values("Proxy-Authorization")) > 0 {
			p.cfg.Counters.Refusal(connectRefusalKinds[refusalReason(refusal)])
		}
		if p.refuseKeepingOpen(w, r, refusal) {
			return
		}
		w.Header().Set("Proxy-Authenticate", proxyAuthenticate)
		http.Error(w, refusal, http.StatusProxyAuthRequired)
		return
	}
	effTok := effectiveToken(tok, keyClaims.AllowedCredentialIDs)
	isSubsession := keyVerified && (keyClaims.InstanceSuffix != "" || keyClaims.AllowedCredentialIDs != nil)
	isEphemeral := false
	var ephInstanceID, ephDisplayHint, ephTrustID string
	if p.cfg.JWTExchanger != nil {
		if et, ok := p.cfg.JWTExchanger.LookupEphemeral(tokenID); ok {
			isEphemeral = true
			ephInstanceID = et.InstanceID
			ephDisplayHint = et.DisplayHint
			ephTrustID = et.TrustID
		}
	}
	s, err := p.newSessionWithScope(r.URL.Host, effTok, isEphemeral, isSubsession)
	if err != nil {
		p.log.Info("connect", "host", r.URL.Host, "agent", tok.CanonicalAgentID(), "decision", "deny", "status", http.StatusBadRequest)
		http.Error(w, "scro: "+err.Error(), http.StatusBadRequest)
		return
	}
	s.tokenID, s.secret, s.addr, s.agentID, s.displayHint = tokenID, secret, addr, tok.CanonicalAgentID(), sessionHint
	s.reqOpts = parseConnectRequestOptions(r.Header, keyVerified)
	s.keyProofVerified = keyVerified
	if keyVerified {
		s.keyProofPubKey = bytes.Clone(tok.PublicKey)
		if keyClaims.AllowedCredentialIDs != nil {
			cloned := slices.Clone(*keyClaims.AllowedCredentialIDs)
			s.allowedCredIDs = &cloned
		}
		if keyClaims.ExpiresAt > 0 {
			s.sessionExpiresAt = time.Unix(keyClaims.ExpiresAt, 0)
		}
		if keyClaims.InstanceSuffix != "" {
			s.instanceID = store.ForwarderInstancePrefix + tok.ID + ":" + keyClaims.InstanceSuffix
		}
		s.isSubsession = isSubsession
		if len(keyClaims.AncestorSuffixes) > 0 {
			s.ancestorInstances = make([]string, len(keyClaims.AncestorSuffixes))
			for i, anc := range keyClaims.AncestorSuffixes {
				s.ancestorInstances[i] = store.ForwarderInstancePrefix + tok.ID + ":" + anc
			}
		}
		if keyClaims.DisplayHint != "" && s.displayHint == "" {
			s.displayHint = keyClaims.DisplayHint
		}
		if s.instanceID != "" {
			p.sessions.Record(s.agentID, s.instanceID, s.displayHint, p.cfg.Now())
		}
	}
	if isEphemeral {
		s.ephemeral = true
		s.instanceID = ephInstanceID
		s.trustID = ephTrustID
		if ephDisplayHint != "" {
			s.displayHint = ephDisplayHint
		}
	}

	// Ordering invariant (C-blind-tunnel-connect-limit): per-caller
	// blind-tunnel rate limiting and any pre-dial host check
	// (Config.CheckTunnelHost) run before TLS termination or DNS resolution
	// (Resolver.LookupNetIP), so refused CONNECTs emit zero DNS queries.
	// Wildcard unnamed Azure Key Vaults (s.unnamedVault), unlisted Google API
	// hosts (s.unlistedGoogle), and pending MCP OAuth enrollment hosts
	// (routeMCPEnroll) can resolve arbitrary hostnames and share the same
	// per-caller budget.
	if s.route == routeTunnel || s.unnamedVault || s.unlistedGoogle || s.route == routeMCPEnroll {
		if allowed, retryAfter := p.tunnelLimits.allow(s.tunnelLimitKey()); !allowed {
			p.log.Info("connect", "host", s.host, "agent", s.agentID, "route", s.route.String(), "decision", "deny", "status", http.StatusTooManyRequests, "reason", "tunnel_rate_limit")
			p.cfg.Counters.Refusal(counters.RefusalTunnelRateLimit)
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			http.Error(w, tunnelRateLimitRefusal, http.StatusTooManyRequests)
			return
		}
	}
	if s.unnamedVault || s.unlistedGoogle {
		if err := p.checkTunnelHost(s.name, s.host); err != nil {
			p.cfg.Counters.Refusal(counters.RefusalTunnelHost)
			p.log.Info("connect", "host", s.host, "agent", s.agentID, "route", s.route.String(), "decision", "deny", "status", http.StatusForbidden, "reason", err.Error())
			http.Error(w, "scro: "+err.Error(), http.StatusForbidden)
			return
		}
	}

	var upstream net.Conn
	blockSSH := s.route == routeTunnel && p.blocksBlindSSH(effTok)
	if blockSSH && strings.HasSuffix(s.host, ":22") {
		p.log.Info("connect", "host", s.host, "agent", s.agentID, "route", s.route.String(), "decision", "deny", "status", http.StatusForbidden, "reason", "blind_ssh")
		p.cfg.Counters.Refusal(counters.RefusalTunnelHost)
		http.Error(w, blindSSHRefusal, http.StatusForbidden)
		return
	}
	if s.route == routeTunnel {
		upstream, err = p.dialTunnel(r.Context(), s.name, s.host)
		if err != nil {
			status := http.StatusBadGateway
			if errors.Is(err, errRefused) {
				status = http.StatusForbidden
				p.cfg.Counters.Refusal(counters.RefusalTunnelHost)
			}
			p.log.Info("connect", "host", s.host, "agent", s.agentID, "route", s.route.String(), "decision", "deny", "status", status, "reason", err.Error())
			http.Error(w, "scro: "+err.Error(), status)
			return
		}
	}
	terminated := s.route != routeTunnel
	var client *bufferedConn
	if r.ProtoMajor == 2 {
		h2c := newH2StreamConn(w, r)
		if !p.track(h2c, terminated) {
			h2c.Close()
			if upstream != nil {
				upstream.Close()
			}
			return
		}
		defer p.untrack(h2c, terminated)
		w.WriteHeader(http.StatusOK)
		if err := h2c.rc.Flush(); err != nil {
			if upstream != nil {
				upstream.Close()
			}
			return
		}
		client = &bufferedConn{Conn: h2c, r: bufio.NewReader(h2c)}
	} else {
		rc := http.NewResponseController(w)
		conn, brw, err := rc.Hijack()
		if err != nil {
			if upstream != nil {
				upstream.Close()
			}
			return
		}
		if !p.track(conn, terminated) {
			conn.Close()
			if upstream != nil {
				upstream.Close()
			}
			return
		}
		defer p.untrack(conn, terminated)
		conn.SetDeadline(time.Time{})
		if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
			if upstream != nil {
				upstream.Close()
			}
			return
		}
		client = &bufferedConn{Conn: conn, r: brw.Reader}
	}
	p.log.Info("connect", "host", s.host, "agent", s.agentID, "route", s.route.String(), "decision", "allow", "status", http.StatusOK)
	if s.route == routeTunnel {
		if blockSSH {
			upstream = &noSSHConn{Conn: upstream}
		}
		if client, s = p.pipe(client, upstream, s, effTok); s == nil {
			return
		}
		p.log.Info("connect", "host", s.host, "agent", s.agentID, "route", s.route.String(), "decision", "deny", "reason", "the TLS server name differs from the CONNECT host")
	}
	// On an unlisted *.googleapis.com host, a client offering only h2 (such as
	// gRPC to Firestore/PubSub/BigQuery/Spanner) cannot negotiate HTTP/1.1 with
	// serveTerminated; blind-tunnel it once SNI matches the CONNECT host so
	// non-placeholder gRPC/HTTP/2 traffic is not broken.
	if s.unlistedGoogle && !s.misnamed {
		_ = client.SetReadDeadline(time.Now().Add(handshakeTimeout))
		if !p.setIdle(client.Conn, true) {
			client.Close()
			return
		}
		sni, alpn, from, err := clientHelloWithALPN(client)
		p.setIdle(client.Conn, false)
		_ = client.SetReadDeadline(time.Time{})
		if err != nil || p.isStopping() {
			if err != nil {
				p.log.Info("connect", "host", s.host, "agent", s.agentID, "route", s.route.String(), "decision", "deny", "reason", "unreadable TLS ClientHello")
			}
			client.Close()
			return
		}
		client = from
		h2Only := slices.Contains(alpn, "h2") && !slices.Contains(alpn, "http/1.1")
		sniOK := sni == "" || strings.EqualFold(strings.TrimSuffix(sni, "."), s.name)
		if h2Only && sniOK {
			dialCtx, dialCancel := p.stopContext(r.Context(), nil)
			upstream, err := p.dialTunnel(dialCtx, s.name, s.host)
			dialCancel()
			if err != nil {
				p.log.Info("connect", "host", s.host, "agent", s.agentID, "route", s.route.String(), "decision", "deny", "reason", err.Error())
				client.Close()
				return
			}
			if !p.track(upstream, false) {
				upstream.Close()
				client.Close()
				return
			}
			defer p.untrack(upstream, false)
			p.log.Info("connect", "host", s.host, "agent", s.agentID, "route", routeTunnel.String(), "decision", "allow", "status", http.StatusOK, "reason", "unlisted googleapis h2-only blind tunnel")
			var once sync.Once
			closeBoth := func() {
				once.Do(func() {
					client.Close()
					upstream.Close()
				})
			}
			done := make(chan struct{})
			stopDone := make(chan struct{})
			go func() {
				defer close(stopDone)
				select {
				case <-p.stopping:
					closeBoth()
				case <-done:
				}
			}()
			go func() {
				defer close(done)
				io.Copy(client, upstream)
				closeBoth()
			}()
			io.Copy(upstream, client)
			closeBoth()
			<-done
			<-stopDone
			return
		}
	}
	p.serveTerminated(client, s)
}

const (
	proxyAuthenticate = `Basic realm="scro"`
	tokenRefusal      = "scro: machine token missing, unknown or expired; if it is an ephemeral token, exchange a new JWT at POST /v1/oidc/exchange (proxy password oidc:JWT)"
	// The refusals of a JWT sign-in that reaches no exchange. Neither says to
	// exchange a new JWT, which is what the caller just tried.
	exchangeJWTRefusal = "scro: the proxy password oidc:JWT holds no JWT, or one that is too long; check the step that gets the JWT"
	exchangeOffRefusal = "scro: JWT exchange is not configured; tell the person"
	// The refusals of a token whose secret matched (C159), which only whoever
	// holds the secret reads, as does expiredMessage's (C179).
	addressRefusal         = "scro: machine token not valid from this address; the person changes its source CIDRs, or binds it again at its next use, on the vault page"
	firstUseRefusal        = "scro: machine token waits for its first use, which binds it to this address while the vault is unlocked; ask the person to unlock the vault"
	tunnelRateLimitRefusal = "scro: too many blind-tunnel CONNECT attempts for this machine token; wait a moment and try again"
)

// refuseKeepingOpen answers the first CONNECT of a connection that lacks a
// valid capability token with a 407 that keeps the connection open, and hands
// the connection back to the server for the client's retry (D128). net/http
// closes after every CONNECT it does not hijack, and libcurl before 8.21.0
// reconnects to a TLS proxy without a TLS handshake. A connection gets one
// such 407, whose body is refusal; it reports false when the 407 must close
// the connection.
func (p *Proxy) refuseKeepingOpen(w http.ResponseWriter, r *http.Request, refusal string) bool {
	if r.ProtoMajor != 1 || r.Context().Value(retryKey{}) != nil || r.Close || !r.ProtoAtLeast(1, 1) ||
		r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		return false
	}
	conn, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return false
	}
	body := refusal + "\n"
	resp := "HTTP/1.1 407 Proxy Authentication Required\r\n" +
		"Proxy-Authenticate: " + proxyAuthenticate + "\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n" +
		"X-Content-Type-Options: nosniff\r\n" +
		"Content-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body
	if _, err := conn.Write([]byte(resp)); err != nil {
		conn.Close()
		return true
	}
	p.retries.hand(&retryConn{bufferedConn: bufferedConn{Conn: conn, r: brw.Reader}, tlsState: requestTLSState(r)})
	return true
}

// retryKey marks the context of a connection served by retries.
type retryKey struct{}

// retryConn is a connection kept open after a 407, preserving the TLS
// ConnectionState so TLS 1.3 ExportKeyingMaterial stays available on retry.
type retryConn struct {
	bufferedConn
	tlsState *tls.ConnectionState
}

// retryListener yields connections kept open after a 407 to the server.
type retryListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func (l *retryListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *retryListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *retryListener) Addr() net.Addr { return retryAddr{} }

// hand passes c to Accept, or closes it once the listener is closed.
func (l *retryListener) hand(c net.Conn) {
	select {
	case l.conns <- c:
	case <-l.done:
		c.Close()
	}
}

type retryAddr struct{}

func (retryAddr) Network() string { return "retry" }
func (retryAddr) String() string  { return "retry" }

// connectRefusalKinds are the kinds telemetry counts a 407 by, by refusalReason.
var connectRefusalKinds = map[string]string{
	"source_cidrs":     counters.RefusalTokenAddress,
	"first_use_locked": counters.RefusalFirstUseLocked,
	"key_proof":        counters.RefusalKeyProof,
	"expired":          counters.RefusalTokenExpired,
	"token":            counters.RefusalTokenUnknown,
}

// refusalReason names a 407's refusal in the log.
func refusalReason(refusal string) string {
	switch refusal {
	case addressRefusal:
		return "source_cidrs"
	case firstUseRefusal:
		return "first_use_locked"
	case keyProofRefusal:
		return "key_proof"
	}
	if strings.HasPrefix(refusal, expiredPrefix) {
		return "expired"
	}
	return "token"
}

// authenticate checks Proxy-Authorization: Basic {agent id}:{capability token}.
// The username must equal the token's agent id (D50). A token whose agent id
// and secret match but which expired gets its expiry and the next step
// (C179); any other mismatch gets tokenRefusal, which tells a guesser
// nothing. A token that waits for its first use is bound to addr here, once
// its secret and agent id match and only while its record verifies, so while
// the vault is unlocked (C159). It returns the 407's refusal, or "" when the
// token is accepted.
func (p *Proxy) authenticate(h http.Header, addr netip.Addr) (store.Token, string, []byte, string, string) {
	refuse := func(refusal string) (store.Token, string, []byte, string, string) {
		return store.Token{}, "", nil, "", refusal
	}
	vals := h.Values("Proxy-Authorization")
	if len(vals) != 1 {
		return refuse(tokenRefusal)
	}
	scheme, enc, ok := strings.Cut(vals[0], " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return refuse(tokenRefusal)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(enc))
	if err != nil {
		return refuse(tokenRefusal)
	}
	user, pass, ok := strings.Cut(string(raw), ":")
	if !ok {
		return refuse(tokenRefusal)
	}
	// Local session attribution encodes an untrusted display_hint after '+'
	// and optional non-forwarder request options after '~' in the proxy
	// username: <agent_id>[+<label>][~h=<ms>,r=<ms>,n=<ntk_...>] (docs/design/jwt-trust.md §4).
	userBase, _, _ := strings.Cut(user, "~")
	agentUser, rawLabel, hasLabel := strings.Cut(userBase, "+")
	sessionHint := ""
	if hasLabel {
		sessionHint = store.SanitizeDisplayHint(rawLabel)
	}
	id, secret, err := store.ParseToken(pass)
	if err != nil {
		if p.cfg.Canaries != nil {
			p.cfg.Canaries.IncUnknownToken()
		}
		return refuse(tokenRefusal)
	}
	if p.cfg.CanaryDecoys != nil {
		if entry, matched, shouldAlert := p.cfg.CanaryDecoys.MatchTokenDecoy(pass); matched {
			if shouldAlert {
				p.cfg.CanaryDecoys.RecordDecoyHit(entry, addr.String(), "", nil)
			}
			return refuse(tokenRefusal)
		}
	}
	tok, verified, err := p.cfg.Tokens.Token(id)
	if err != nil || tok.ID != id || !strings.EqualFold(agentUser, tok.AgentID) || !tok.SecretMatches(secret) {
		if p.cfg.Canaries != nil {
			p.cfg.Canaries.IncUnknownToken()
		}
		return refuse(tokenRefusal)
	}
	if !tok.Authenticates(secret, p.cfg.Now()) {
		if p.cfg.Canaries != nil {
			p.cfg.Canaries.IncExpiredToken()
		}
		return refuse(expiredMessage(tok.ExpiresAt))
	}
	if tok.BindFirstUse {
		if !verified {
			if p.cfg.Canaries != nil {
				p.cfg.Canaries.IncFirstUseLocked()
			}
			return refuse(firstUseRefusal)
		}
		if tok, err = p.cfg.Tokens.Bind(id, addr); err != nil {
			p.log.Warn("first-use bind failed", "token", id, "err", err)
			return refuse(tokenRefusal)
		}
	}
	if !tok.Accepts(secret, p.cfg.Now(), addr) {
		if p.cfg.Canaries != nil && !tok.BindFirstUse && len(tok.SourceCIDRs) > 0 {
			sourceKey := tok.ID
			if pfx, err := store.FirstUsePrefix(addr); err == nil {
				sourceKey = tok.ID + ":" + pfx.String()
			}
			p.cfg.Canaries.RecordAnomaly("anomaly.source_cidr", "proxy_connect", tok.CanonicalAgentID(), tok.ID, sourceKey, addr.String())
		}
		return refuse(addressRefusal)
	}
	return tok, id, secret, sessionHint, ""
}

// verifiedToken re-checks the session's token for one request on a terminated
// connection. It requires an open window and a record MAC that verified (D48).
func (p *Proxy) verifiedToken(s *session) (store.Token, error) {
	if !p.cfg.Vault.Unlocked() || s.window.isClosed() {
		return store.Token{}, ErrVaultLocked
	}
	return p.sessionToken(s, true)
}

// sessionToken re-checks the session's token: known, not expired, not
// revoked and from its address, and its record MAC while the vault is
// unlocked. With verify, the MAC must have verified, so a locked vault
// fails; without, a locked vault checks what a CONNECT checks then, for a
// request that opens no credential (D48).
func (p *Proxy) sessionToken(s *session, verify bool) (store.Token, error) {
	tok, verified, err := p.cfg.Tokens.Token(s.tokenID)
	if err != nil {
		return store.Token{}, errors.New("machine token unknown or its record does not verify")
	}
	if verify && !verified {
		return store.Token{}, ErrVaultLocked
	}
	if tok.ID == s.tokenID && tok.SecretMatches(s.secret) && !p.cfg.Now().Before(tok.ExpiresAt) {
		return store.Token{}, tokenExpiredError{tok.ExpiresAt}
	}
	if tok.ID != s.tokenID || !tok.Accepts(s.secret, p.cfg.Now(), s.addr) {
		return store.Token{}, errors.New("machine token expired or revoked")
	}
	if len(tok.PublicKey) > 0 && (!s.keyProofVerified || !bytes.Equal(s.keyProofPubKey, tok.PublicKey)) {
		return store.Token{}, errors.New("machine token requires its enrolled machine key")
	}
	if !s.sessionExpiresAt.IsZero() && !p.cfg.Now().Before(s.sessionExpiresAt) {
		return store.Token{}, tokenExpiredError{s.sessionExpiresAt}
	}
	return effectiveToken(tok, s.allowedCredIDs), nil
}

// sessionBlockedUntil checks whether agentID is blocked on the whole machine,
// on s.instanceID (or its group), or on any ancestor session s spawned from.
func (p *Proxy) sessionBlockedUntil(agentID string, s *session) (until time.Time, ok bool) {
	if p.cfg.Blocks == nil {
		return time.Time{}, false
	}
	if u, blocked := p.cfg.Blocks.Until(agentID, s.instanceID); blocked {
		until, ok = u, true
	}
	for _, anc := range s.ancestorInstances {
		if u, blocked := p.cfg.Blocks.Until(agentID, anc); blocked && (!ok || u.After(until)) {
			until, ok = u, true
		}
	}
	return until, ok
}

// tokenExpiredError is verifiedToken's error for a token that expired after
// its connection opened (C179).
type tokenExpiredError struct{ at time.Time }

func (e tokenExpiredError) Error() string { return "machine token expired" }

func remoteAddr(s string) netip.Addr {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

// agentAddr is the capability-token connection's peer IP, unmapped, without
// port or zone: agent_addr and X-Scro-Agent-Addr (D114).
func (s *session) agentAddr() string {
	return s.addr.WithZone("").String()
}

// newSession parses the CONNECT authority and routes it for tok. A host a
// credential with a gate or ask rules names is terminated for every token.
// Any other credentialed host, and a host of the Google or the Azure host
// table or either token host, is terminated only for a token that may use a
// credential naming it; for any other token it is a blind tunnel, as before
// such a credential was stored
// (docs/design/google-cloud.md §3). A Key Vault host is terminated for a
// token with any azure credential (session.unnamedVault).
func (p *Proxy) newSession(authority string, tok store.Token) (*session, error) {
	return p.newSessionWithScope(authority, tok, false, false)
}

func (p *Proxy) newSessionWithScope(authority string, tok store.Token, ephemeral, isSubsession bool) (*session, error) {
	name, port, err := net.SplitHostPort(undotted(authority))
	if err != nil || name == "" {
		return nil, errors.New("CONNECT target must be host:port")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return nil, errors.New("CONNECT port must be a number from 1 to 65535")
	}
	name = strings.ToLower(name)
	s := &session{name: name, host: net.JoinHostPort(name, port), urlHost: name, caller: caller{ephemeral: ephemeral, isSubsession: isSubsession}}
	if port != "443" {
		s.urlHost = net.JoinHostPort(name, port)
	}
	canonical, err := allowlist.CanonicalHost(net.JoinHostPort(name, port))
	if err != nil {
		return s, nil
	}
	s.host = canonical
	if s.urlHost == pgbroker.VirtualHost {
		s.route = routePG
		return s, nil
	}
	if s.urlHost == sshbroker.VirtualHost {
		s.route = routeSSH
		return s, nil
	}
	if p.agentHost != "" && canonical == p.agentHost {
		s.route = routeAgent
		return s, nil
	}
	// A credential stored on a Google Workspace host before that gate covered
	// it keeps the host terminated when it has ask rules.
	byToken := gcp.IsToken(s.urlHost) || gcp.IsSearchConsole(s.urlHost) || azure.IsToken(s.urlHost) || workspace.IsHost(s.urlHost) &&
		!slices.ContainsFunc(p.namingHost(canonical), func(c store.Credential) bool { return c.Gate != workspace.Gate && gatesRequests(c) })
	if _, ok := gcp.Lookup(s.urlHost); ok {
		byToken = true
	}
	azureRow, onAzure := azure.Lookup(s.urlHost)
	byToken = byToken || onAzure
	if p.tokenReaches(tok, canonical) || !byToken && p.hostGatesRequests(canonical) {
		s.route = routeCredentialed
		if row, ok := sigv4.Lookup(s.urlHost); ok {
			s.aws = &row
		}
		if row, ok := gcp.Lookup(s.urlHost); ok {
			s.gcp = &row
		}
		s.googleToken = gcp.IsToken(s.urlHost)
		s.searchConsole = gcp.IsSearchConsole(s.urlHost)
		s.workspace = workspace.IsHost(s.urlHost) &&
			slices.ContainsFunc(p.namingHost(canonical), func(c store.Credential) bool { return c.Gate == workspace.Gate && tok.MayUse(c.ID) })
		if onAzure {
			s.azure = &azureRow
		}
		s.azureToken = azure.IsToken(s.urlHost)
		s.cloudflare = s.urlHost == cloudflare.Host
		if row, ok := sigv4.LookupR2(s.urlHost); ok {
			s.r2 = &row
		}
		s.npm = s.urlHost == npm.Host
		s.railway = s.urlHost == railway.Host
		s.fly = fly.IsHost(s.urlHost)
		s.hetzner = hetzner.IsHost(s.urlHost)
		s.slack = slack.IsHost(s.urlHost)
		s.polar = polar.IsHost(s.urlHost)
		hostCreds := p.namingHost(canonical)
		s.ssbroker = slices.ContainsFunc(hostCreds, func(c store.Credential) bool { return c.Gate == ssbroker.Gate })
		s.mcp = slices.ContainsFunc(hostCreds, func(c store.Credential) bool { return c.Gate == mcp.Gate })
		s.mcpOAuth = slices.ContainsFunc(hostCreds, func(c store.Credential) bool {
			return c.Gate == mcp.Gate && slices.ContainsFunc(c.Inject, func(in store.Injection) bool {
				return in.Scheme == store.SchemeMCPOAuth
			})
		})
		return s, nil
	}
	if azureRow.Vault != "" && len(p.azureCredentials(tok)) > 0 {
		s.route = routeCredentialed
		s.azure, s.unnamedVault = &azureRow, true
		return s, nil
	}
	if gcp.IsGoogleAPIsHost(s.urlHost) && len(p.gcpCredentials(tok)) > 0 {
		s.route = routeCredentialed
		s.unlistedGoogle = true
		return s, nil
	}
	if !s.ephemeral && !s.isSubsession && p.oauth != nil && p.oauth.Intents.Has(tok.ID, canonical) {
		s.route = routeMCPEnroll
		s.mcp = true
		s.mcpOAuth = true
	}
	return s, nil
}

// DropGoogleTokens zeroes and drops every Google access token the proxy
// process holds. The server calls it when the vault's window closes.
func (p *Proxy) DropGoogleTokens() { p.google.Clear() }

// GoogleToken returns the Google access token for c, whose secret is secret,
// a Google root, and the root's secret members for the scrub. It returns
// ErrVaultLocked when the window closed.
func (p *Proxy) GoogleToken(ctx context.Context, c store.Credential, secret []byte) ([]byte, [][]byte, error) {
	token, secrets, kind := p.googleToken(ctx, c, secret)
	if token == nil && kind == p.lockedRefusal() {
		return nil, nil, ErrVaultLocked
	}
	if token == nil {
		return nil, nil, errors.New(refusals[kind].reason)
	}
	return token, secrets, nil
}

// ForgetGoogleToken drops c's Google access token if it is still token, since
// Google refused it.
func (p *Proxy) ForgetGoogleToken(c store.Credential, token []byte) {
	p.google.Forget(googleTokenKey(c), token)
}

// DropAzureTokens zeroes and drops every Entra access token the proxy process
// holds. The server calls it when the vault's window closes.
func (p *Proxy) DropAzureTokens() { p.azure.Clear() }

// DropMCPSchemas clears all passively observed MCP tools/list inputSchema
// hashes. The server calls it when the vault's window closes.
func (p *Proxy) DropMCPSchemas() { p.mcpSchemas.Clear() }

// EvictRedactor immediately removes and zeroes (once unreferenced) every
// cached compiled Redactor for credID. Called after credential replace,
// delete, or rule updates.
func (p *Proxy) EvictRedactor(credID string) {
	if p.redactorCache != nil {
		p.redactorCache.evictCredential(credID)
	}
}

// tokenReaches reports whether tok may use a credential whose allow or ask
// rules name host.
func (p *Proxy) tokenReaches(tok store.Token, host string) bool {
	return slices.ContainsFunc(p.namingHost(host), func(c store.Credential) bool { return tok.MayUse(c.ID) })
}

// undotted drops the dot that ends a fully qualified name from host, a name
// with an optional port: "api.github.com." and "api.github.com" are one host.
func undotted(host string) string {
	name, port, ok := strings.Cut(host, ":")
	name = strings.TrimSuffix(name, ".")
	if !ok {
		return name
	}
	return name + ":" + port
}

// hostGatesRequests reports whether a credential whose allow rules name host
// carries a gate or ask rules: scro gates requests there, so the host is
// terminated for every token.
func (p *Proxy) hostGatesRequests(host string) bool {
	return slices.ContainsFunc(p.namingHost(host), gatesRequests)
}

// gatesRequests reports whether c carries a gate, or ask rules, which the
// generic gate decides.
func gatesRequests(c store.Credential) bool { return c.Gate != "" || len(c.Ask) > 0 }

// namingHost returns the stored credentials whose allow or ask rules name host.
func (p *Proxy) namingHost(host string) []store.Credential {
	var out []store.Credential
	for _, c := range p.cfg.Credentials.Credentials() {
		matches := func(r allowlist.Rule) bool {
			h, err := allowlist.CanonicalHost(r.Host)
			return err == nil && h == host
		}
		if slices.ContainsFunc(c.Allow, matches) || slices.ContainsFunc(c.Ask, matches) {
			out = append(out, c)
		}
	}
	return out
}

// bufferedConn reads first from the bytes the CONNECT parser buffered.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }
