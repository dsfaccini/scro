// Package config turns environment variables into the proxy process's typed settings.
//
// Server settings are environment variables only (DECISIONS.md D2). Parse takes
// the environment as a slice, so it does no I/O. No error message contains a
// variable's value and no String output contains a secret, so a secret never
// reaches a log.
package config

import (
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/attestation"
	"github.com/dsfaccini/scro/proxy/internal/azure"
	"github.com/dsfaccini/scro/proxy/internal/claim"
	"github.com/dsfaccini/scro/proxy/internal/hetzner"
	"github.com/dsfaccini/scro/proxy/internal/llm"
	"github.com/dsfaccini/scro/proxy/internal/polar"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/railway"
	"github.com/dsfaccini/scro/proxy/internal/route"
	"github.com/dsfaccini/scro/proxy/internal/sigv4"
	"github.com/dsfaccini/scro/proxy/internal/slack"
	"github.com/dsfaccini/scro/proxy/internal/uds"
)

const (
	prefix     = "SCRO_PROXY_"
	gatePrefix = "SCRO_PROXY_GATE_"
	// oldPrefix is every name before cram became scro (C147). Parse refuses
	// each, so an old setting such as CRAM_PROXY_SELF_ADDRS never goes unread.
	oldPrefix = "CRAM_"

	// MinSeamSecretLen is the shortest accepted seam secret, in bytes.
	MinSeamSecretLen      = 32
	maxDataDirWaitTimeout = 10 * time.Minute
	// DefaultFetchGetPerMinute is a gate's fetch budget when
	// SCRO_PROXY_GATE_{ID}_FETCH_GET_PER_MINUTE is unset (D117), but the gate
	// railway's, railway.FetchPerMinute. The gate cloudflare's too: one
	// call's zone lookup and 50 DNS record lookups fit, and Cloudflare's 1,200
	// requests per 5 minutes, which the person's agents and dashboard share,
	// stay theirs (docs/design/cloudflare.md §8.4).
	DefaultFetchGetPerMinute = 60

	// MinBodyPreviewLimit is the smallest configurable request-body preview cap
	// in bytes (4 KiB), rejecting accidental unitless small numbers.
	MinBodyPreviewLimit = 4 << 10
	// MaxBodyPreviewLimit is the largest configurable request-body preview cap
	// in bytes (4 MiB), bounding authorize call memory on both proxy and gate.
	MaxBodyPreviewLimit = 4 << 20
)

// Config is the proxy process's server settings.
type Config struct {
	DataDir string
	// DataDirWaitTimeout requires DataDir to be writable on its mount before serve starts.
	DataDirWaitTimeout time.Duration
	// DataDirMountPoint names the late mount if it is above DataDir.
	DataDirMountPoint string
	ProxyAddr         string
	AdminAddr         string
	// HostedClaim enables hosted setup and binds the initial link.
	HostedClaim *claim.Link `json:"-"`
	// HostedClaimSocket exposes the local provisioner interface.
	HostedClaimSocket bool
	// HostedClaimSocketPath overrides the Unix socket path for hosted claims.
	// When empty, the socket lives at <DataDir>/claim.sock (mode 0600).
	// When set, its parent directory must be mode 0750 owned by the proxy UID
	// and the socket is created with mode 0660.
	HostedClaimSocketPath string
	// FetchAddr is the fetch listener, meant for the compose-internal network
	// (D43). It defaults to loopback; a compose file sets ":8082" (D99). Empty
	// when FetchUnixSocket is set.
	FetchAddr string
	// FetchUnixSocket is the private Unix domain socket path for the fetch
	// listener (SCRO_PROXY_FETCH_SOCKET), mutually exclusive with an explicit
	// SCRO_PROXY_FETCH_ADDR. When set, FetchAddr is empty and no TCP fetch
	// listener is bound.
	FetchUnixSocket string
	// BlockedEndpoints are local IP:port endpoints (SCRO_PROXY_BLOCKED_ENDPOINTS)
	// that proxy, fetch, and hint upstream dialers refuse to connect to, even on
	// credentialed routes (e.g. a co-located gate process loopback listener).
	BlockedEndpoints []netip.AddrPort
	// AdminTLSCert and AdminTLSKey are file paths; both set makes the admin
	// listener terminate TLS itself (D42). Both empty means plain HTTP.
	AdminTLSCert string
	AdminTLSKey  string
	// UpstreamCAFile is SCRO_PROXY_UPSTREAM_CA_FILE: an optional PEM bundle of
	// custom root CAs appended to the system pool for upstream TLS connections.
	UpstreamCAFile string
	// UpstreamProxyURL is SCRO_PROXY_UPSTREAM_PROXY_URL: an optional outbound
	// corporate HTTP/HTTPS proxy URL for upstream requests. Credentials inside
	// userinfo are stripped from every String/log/error output.
	UpstreamProxyURL *url.URL
	// UpstreamProxyRemoteDNS is SCRO_PROXY_UPSTREAM_PROXY_REMOTE_DNS=1: a name
	// local DNS cannot answer goes to the upstream proxy as a hostname CONNECT.
	// Off by default.
	UpstreamProxyRemoteDNS bool
	// JWKSAllowCIDRs is SCRO_PROXY_JWKS_ALLOW_CIDRS: explicit IPv4/IPv6 CIDRs
	// permitted strictly for OIDC discovery and JWKS fetches. Never widens
	// general upstream, webhook, or MCP OAuth SSRF checks.
	JWKSAllowCIDRs []netip.Prefix
	// AdminPlaintextPrivateNetwork is SCRO_PROXY_VAULT_PLAINTEXT=private-network:
	// a plain-HTTP vault listener on a non-loopback address is allowed, for a
	// reverse proxy on a private network (D81). It still answers only loopback
	// and private peers (D98).
	AdminPlaintextPrivateNetwork bool
	// ProxyTLS makes the proxy listener speak TLS with a proxy CA certificate.
	ProxyTLS bool
	// RequireProxyProtocolV2 requires every incoming TCP connection on the
	// proxy listener to arrive from TrustedRouters and begin with a valid
	// PROXY protocol v2 header. Off by default.
	RequireProxyProtocolV2 bool
	// TrustedRouters are the router peer IPs/CIDRs permitted to send PROXY
	// protocol v2 headers when RequireProxyProtocolV2 is true.
	TrustedRouters []netip.Prefix
	// ProxyHosts are the proxy hosts, the names agent machines give the proxy
	// listener in HTTPS_PROXY, which its leaf for a client without SNI names:
	// SCRO_PROXY_PROXY_HOSTS, else the vault origin's host. Nil with
	// SCRO_PROXY_PROXY_TLS=false.
	ProxyHosts []string
	// ProxyPublicPort is the port agent machines give the proxy listener in
	// HTTPS_PROXY, SCRO_PROXY_PROXY_PORT, where a platform's TCP proxy maps
	// another public port to it, such as Railway's; 0 when unset.
	ProxyPublicPort int
	// SelfAddrs are this VM's own public addresses, from SCRO_PROXY_SELF_ADDRS. A
	// blind tunnel never reaches them, on any port (D100). Behind NAT they are
	// not interface addresses.
	SelfAddrs []netip.Prefix
	// EgressIPs are the public addresses and CIDR prefixes SCRO_EGRESS_IPS
	// names, in its order; nil when unset. Read them through VaultEgressIPs.
	EgressIPs []string
	// AdminOrigin is the vault page origin WebAuthn checks, e.g. https://vault.example.com.
	AdminOrigin string
	// RPID is the WebAuthn relying party id: exactly the admin origin's host (D41).
	RPID string
	// UIOrigin is the gate process's UI origin, from SCRO_PROXY_UI_ORIGIN; ""
	// when unset. Its host is never the vault host or below it
	// (docs/design/ui-merge.md §5).
	UIOrigin string
	// VaultTrustedProxy is SCRO_PROXY_VAULT_TRUSTED_PROXY, the reverse proxy in
	// front of the vault listener: from this peer only, the vault listener takes
	// the client address from the rightmost X-Forwarded-For entry
	// (docs/seam.md §5). A loopback or private address, unmapped; the zero
	// Addr when unset.
	VaultTrustedProxy netip.Addr
	// VaultPrivateApprovalPeers is the configured direct TLS peer range
	// allowed to open approval links without a read cookie.
	VaultPrivateApprovalPeers netip.Prefix
	// GateTimeout bounds an authorize call and an agent host call.
	GateTimeout time.Duration
	// BodyPreviewLimit is SCRO_PROXY_BODY_PREVIEW_LIMIT: the proxy-wide default
	// request-body preview cap in bytes (0 means the built-in 64 KiB default;
	// github and azure keep at least 1 MiB unless explicitly overridden per gate).
	BodyPreviewLimit int
	// MaxWindow caps the unlock duration (D51).
	MaxWindow time.Duration
	// MaxTokenTTL caps a capability token's ttl_s (D50).
	MaxTokenTTL time.Duration
	// TokenSetCredentials allows token.set_credentials, credential.set_tokens
	// and a credential.add that names tokens: true unless
	// SCRO_PROXY_TOKEN_SET_CREDENTIALS=off (D135).
	TokenSetCredentials bool
	// PasskeyOffers turns on the passkey offer routes of the vault listener:
	// true only with SCRO_PROXY_PASSKEY_OFFERS=on, for a canary box, never in
	// production (docs/design/ui-merge.md §8).
	PasskeyOffers bool
	// BreachCanaries enables opt-in breach-detection canaries, calibrated
	// CONNECT anomaly incidents, canary outbox events, and Vault canary UI:
	// true only with SCRO_PROXY_BREACH_CANARIES=on.
	BreachCanaries bool
	// PGBroker enables the built-in named PostgreSQL operations MCP broker on
	// pg.scro.agent: true only with SCRO_PROXY_PG_BROKER=on (default off).
	PGBroker bool
	// SSHBroker serves ssh.scro.agent, where a machine's SSH agent asks for a
	// login with a vaulted SSH key: false only with SCRO_PROXY_SSH_BROKER=off.
	SSHBroker bool
	// BlockBlindSSH refuses SSH through a blind tunnel for every machine, not
	// only one that holds an SSH key: true only with SCRO_PROXY_BLOCK_BLIND_SSH=on.
	BlockBlindSSH bool
	// SSHApproverFloor, when non-empty, enforces a minimum approver
	// requirement inside scro-proxy (stricter of this floor and the target):
	// SCRO_PROXY_SSH_APPROVER_FLOOR=any_passkey|ios_if_paired|ios_required.
	SSHApproverFloor string
	// GateProcess is the gate process every gate runs in. Nil without
	// SCRO_PROXY_GATE_URL or SCRO_PROXY_GATE_SOCKET: a request that would use a
	// credential with a gate then fails closed.
	GateProcess *GateProcess
	// GatesFile is SCRO_PROXY_GATES_FILE: an env-format file holding the
	// SCRO_PROXY_GATE_* fetch lists, reloaded on SIGHUP (Q7). Empty when unset.
	GatesFile string
	// FencePath is SCRO_PROXY_FENCE_PATH: external-custody Fence JSON path
	// strictly outside DataDir enabling R21 known-device confirmation.
	FencePath string
	// AdmissionKeyFile is SCRO_PROXY_ADMISSION_KEY_FILE: host-only 32-byte
	// secret shared with scro-ingress-fence for X-Scro-Admission-Ack.
	AdmissionKeyFile string
	// AttestationIntermediate and AttestationRoot are optional PEM/DER paths
	// supplying AMD intermediate and root certificates when /dev/sev-guest
	// returns only the VLEK leaf certificate. Both must be set together.
	AttestationIntermediate string
	AttestationRoot         string
	// AttestationSettingsSHA256 is the lowercase 64-hex SHA-256 digest of the
	// canonical validated hosted Settings bound into SEV-SNP REPORT_DATA.
	AttestationSettingsSHA256 string
	// AttestationVaultCert and AttestationUICert are paths to public leaf TLS
	// certificate files (never private keys) whose DER SPKI SHA-256 digests are
	// bound into SEV-SNP REPORT_DATA.
	AttestationVaultCert string
	AttestationUICert    string
	// AttestationAzureSKRURL, AttestationAzureMAAEndpoint, and
	// AttestationAzureCCEPolicyFile configure the Azure ACI SKR sidecar
	// attestation provider. All three must be set together along with
	// AttestationSettingsSHA256, AttestationVaultCert, and AttestationUICert.
	// AttestationIntermediate and AttestationRoot remain optional fallback CAs.
	AttestationAzureSKRURL        string
	AttestationAzureMAAEndpoint   string
	AttestationAzureCCEPolicyFile string
	// Gates holds one entry per gate some preset names (presets.Gates()),
	// keyed by gate id, whether or not a gate process is configured.
	Gates map[string]Gate
}

// GateProcess is the gate process from SCRO_PROXY_GATE_URL or
// SCRO_PROXY_GATE_SOCKET, SCRO_PROXY_SEAM_SECRET or
// SCRO_PROXY_SEAM_SECRET_FILE, and SCRO_PROXY_AGENT_HOST.
type GateProcess struct {
	// URL is the gate process's base URL; the proxy process calls
	// {URL}/v1/authorize and forwards agent host calls to {URL}/v1/agent/.
	// When UnixSocket is set, URL is http://gate.invalid (empty Path).
	URL *url.URL
	// UnixSocket is the private Unix domain socket path for the gate process
	// (SCRO_PROXY_GATE_SOCKET). When set, all gate traffic dials this socket
	// only with zero TCP fallback.
	UnixSocket string
	// SeamSecret authenticates the proxy process to the gate process and the
	// gate process to /v1/fetch, and keys the agent signature.
	SeamSecret     Secret
	seamSecretFile string
	// AgentHost is the agent host, as "name:port". Empty means none.
	AgentHost string
}

// HasSeamSecretFile reports whether SCRO_PROXY_SEAM_SECRET_FILE names the
// seam secret's file.
func (p GateProcess) HasSeamSecretFile() bool { return p.seamSecretFile != "" }

func (p GateProcess) String() string {
	if p.UnixSocket != "" {
		return fmt.Sprintf("{unix_socket=%s seam_secret=%s agent_host=%s}", p.UnixSocket, p.SeamSecret, p.AgentHost)
	}
	return fmt.Sprintf("{url=%s seam_secret=%s agent_host=%s}", p.URL, p.SeamSecret, p.AgentHost)
}

func (p GateProcess) GoString() string { return p.String() }

// Gate is one gate's read-through fetch settings, from
// SCRO_PROXY_GATE_{ID}_FETCH_QUERIES, _FETCH_PATHS, _FETCH_OPERATIONS,
// _FETCH_SUBRESOURCES and _FETCH_GET_PER_MINUTE.
type Gate struct {
	// ID is the gate id a credential carries.
	ID string
	// FetchQueries holds the lowercase hex SHA-256 of each GraphQL query a fetch
	// POST may send. Empty rejects every fetch POST. Never set for the gate aws.
	FetchQueries map[string]struct{}
	// FetchPaths are the path globs a fetch GET path must match (D47).
	// Empty rejects every fetch GET. For the gate aws each is
	// {service model}:{glob}, the service model a rest-json one
	// (docs/design/aws-proxy.md §9).
	FetchPaths []string
	// FetchOperations holds the operations an operation fetch may name, as
	// {service model}:{Operation}, each past the floor of
	// sigv4.CheckFetchOperation. The gate aws only.
	FetchOperations map[string]struct{}
	// FetchSubresources are the S3 subresources a fetch GET may name, each on
	// sigv4.FetchSubresources. The gate aws only.
	FetchSubresources []string
	// FetchGetPerMinute is the fetch budget: the fetch GETs, and for the gate
	// aws the operation fetches and for the gate railway the GraphQL POSTs
	// too, the gate may make in a burst, refilled at this many a minute
	// (D117). At least 1.
	FetchGetPerMinute int
	// BodyPreviewLimit is SCRO_PROXY_GATE_{ID}_BODY_PREVIEW_LIMIT: an explicit
	// per-gate request-body preview cap in bytes (0 means unset).
	BodyPreviewLimit int
}

// Secret holds a value that must never be printed. Every fmt verb, JSON and
// slog print a redaction marker.
type Secret struct{ value string }

const redacted = "[redacted]"

// Reveal returns the secret value. Call it only where the value is used.
func (s Secret) Reveal() string { return s.value }

func (Secret) String() string               { return redacted }
func (Secret) GoString() string             { return redacted }
func (Secret) Format(f fmt.State, _ rune)   { _, _ = f.Write([]byte(redacted)) }
func (Secret) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }
func (Secret) MarshalText() ([]byte, error) { return []byte(redacted), nil }
func (Secret) LogValue() slog.Value         { return slog.StringValue(redacted) }

// AllowsFetchQuery reports whether a fetch POST whose GraphQL query hashes to
// sha256Hex (lowercase hex) is allowed.
func (g Gate) AllowsFetchQuery(sha256Hex string) bool {
	_, ok := g.FetchQueries[sha256Hex]
	return ok
}

// AllowsFetchOperation reports whether an operation fetch may name the
// operation, {service model}:{Operation}.
func (g Gate) AllowsFetchOperation(operation string) bool {
	_, ok := g.FetchOperations[operation]
	return ok
}

// String prints the config with every secret redacted.
func (c Config) String() string {
	var b strings.Builder
	self := make([]string, len(c.SelfAddrs))
	for i, p := range c.SelfAddrs {
		self[i] = p.String()
	}
	trusted := ""
	if c.VaultTrustedProxy.IsValid() {
		trusted = c.VaultTrustedProxy.String()
	}
	routers := make([]string, len(c.TrustedRouters))
	for i, p := range c.TrustedRouters {
		routers[i] = p.String()
	}
	if c.DataDirWaitTimeout > 0 {
		fmt.Fprintf(&b, "data_dir_wait_timeout=%s", c.DataDirWaitTimeout)
	} else {
		fmt.Fprintf(&b, "data_dir=%s", c.DataDir)
	}
	fmt.Fprintf(&b, " proxy_addr=%s vault_addr=%s fetch_addr=%s vault_tls=%t vault_plaintext_private_network=%t proxy_tls=%t require_proxy_protocol_v2=%t trusted_routers=%s proxy_hosts=%s self_addrs=%s vault_origin=%s rp_id=%s ui_origin=%s vault_trusted_proxy=%s gate_timeout=%s max_window=%s max_token_ttl=%s token_set_credentials=%t passkey_offers=%t breach_canaries=%t pg_broker=%t ssh_broker=%t block_blind_ssh=%t",
		c.ProxyAddr, c.AdminAddr, c.FetchAddr, c.AdminTLSCert != "", c.AdminPlaintextPrivateNetwork, c.ProxyTLS, c.RequireProxyProtocolV2, strings.Join(routers, ","), strings.Join(c.ProxyHosts, ","), strings.Join(self, ","), c.AdminOrigin, c.RPID, c.UIOrigin, trusted, c.GateTimeout, c.MaxWindow, c.MaxTokenTTL, c.TokenSetCredentials, c.PasskeyOffers, c.BreachCanaries, c.PGBroker, c.SSHBroker, c.BlockBlindSSH)
	if c.SSHApproverFloor != "" {
		fmt.Fprintf(&b, " ssh_approver_floor=%s", c.SSHApproverFloor)
	}
	if c.FetchUnixSocket != "" {
		fmt.Fprintf(&b, " fetch_unix_socket=%s", c.FetchUnixSocket)
	}
	if len(c.BlockedEndpoints) > 0 {
		eps := make([]string, len(c.BlockedEndpoints))
		for i, ap := range c.BlockedEndpoints {
			eps[i] = ap.String()
		}
		fmt.Fprintf(&b, " blocked_endpoints=%s", strings.Join(eps, ","))
	}
	if c.BodyPreviewLimit > 0 {
		fmt.Fprintf(&b, " body_preview_limit=%d", c.BodyPreviewLimit)
	}
	if p := c.GateProcess; p != nil {
		fmt.Fprintf(&b, " gate_process=%s", p)
	} else {
		b.WriteString(" gate_process=none")
	}
	if c.GatesFile != "" {
		fmt.Fprintf(&b, " gates_file=%s", c.GatesFile)
	}
	if c.UpstreamCAFile != "" {
		fmt.Fprintf(&b, " upstream_ca_file=%s", c.UpstreamCAFile)
	}
	if c.UpstreamProxyURL != nil {
		fmt.Fprintf(&b, " upstream_proxy_url=%s", c.RedactedUpstreamProxyURL())
	}
	if c.UpstreamProxyRemoteDNS {
		b.WriteString(" upstream_proxy_remote_dns=true")
	}
	if len(c.JWKSAllowCIDRs) > 0 {
		cidrs := make([]string, len(c.JWKSAllowCIDRs))
		for i, p := range c.JWKSAllowCIDRs {
			cidrs[i] = p.String()
		}
		fmt.Fprintf(&b, " jwks_allow_cidrs=%s", strings.Join(cidrs, ","))
	}
	ids := make([]string, 0, len(c.Gates))
	for id := range c.Gates {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		g := c.Gates[id]
		if g.BodyPreviewLimit > 0 {
			fmt.Fprintf(&b, " gate[%s]={fetch_queries=%d fetch_paths=%d fetch_operations=%d fetch_subresources=%d fetch_get_per_minute=%d body_preview_limit=%d}",
				id, len(g.FetchQueries), len(g.FetchPaths), len(g.FetchOperations), len(g.FetchSubresources), g.FetchGetPerMinute, g.BodyPreviewLimit)
		} else {
			fmt.Fprintf(&b, " gate[%s]={fetch_queries=%d fetch_paths=%d fetch_operations=%d fetch_subresources=%d fetch_get_per_minute=%d}",
				id, len(g.FetchQueries), len(g.FetchPaths), len(g.FetchOperations), len(g.FetchSubresources), g.FetchGetPerMinute)
		}
	}
	return b.String()
}

// RedactedUpstreamProxyURL returns UpstreamProxyURL with any embedded
// userinfo stripped so credentials never reach logs, errors, or summaries.
func (c Config) RedactedUpstreamProxyURL() string {
	return RedactProxyURL(c.UpstreamProxyURL)
}

// RedactProxyURL formats u with its User, query, and fragment cleared. It returns "" for nil.
func RedactProxyURL(u *url.URL) string {
	if u == nil {
		return ""
	}
	cp := *u
	cp.User = nil
	cp.RawQuery = ""
	cp.ForceQuery = false
	cp.Fragment = ""
	return cp.String()
}

// GoString prints the same as String, so %#v redacts too.
func (c Config) GoString() string { return c.String() }

// ProxyPort is the port agent machines dial, which the setup lines name:
// SCRO_PROXY_PROXY_PORT, else the port of ProxyAddr, which Parse checked; 0
// when neither holds one.
func (c Config) ProxyPort() int {
	if c.ProxyPublicPort != 0 {
		return c.ProxyPublicPort
	}
	_, port, err := net.SplitHostPort(c.ProxyAddr)
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		return 0
	}
	return n
}

// Parse reads the proxy process settings from environ, a list of "KEY=value" entries
// such as os.Environ(). It rejects unknown SCRO_PROXY_ variables, every CRAM_
// variable, duplicates and invalid values, and reports every problem it finds.
func Parse(environ []string) (Config, error) {
	env := map[string]string{}
	var errs []error
	for _, kv := range environ {
		k, v, ok := strings.Cut(kv, "=")
		if ok && strings.HasPrefix(k, oldPrefix) {
			errs = append(errs, fmt.Errorf("%s: an old name, refused since cram became scro; set SCRO_%s instead", k, strings.TrimPrefix(k, oldPrefix)))
			continue
		}
		if !ok || (!strings.HasPrefix(k, prefix) && k != egressIPsVar) {
			continue
		}
		if _, dup := env[k]; dup {
			errs = append(errs, fmt.Errorf("%s: set more than once", k))
			continue
		}
		env[k] = v
	}
	lookup := func(k string) (string, bool) {
		v, ok := env[k]
		delete(env, k)
		return v, ok
	}
	get := func(k, def string) string {
		if v, ok := lookup(k); ok {
			return v
		}
		return def
	}
	fail := func(k string, err error) { errs = append(errs, fmt.Errorf("%s: %w", k, err)) }

	var c Config
	var err error
	if c.DataDir, err = parseDataDir(get("SCRO_PROXY_DATA_DIR", "/data")); err != nil {
		fail("SCRO_PROXY_DATA_DIR", err)
	}
	if c.DataDirWaitTimeout, err = time.ParseDuration(get("SCRO_PROXY_DATA_DIR_WAIT_TIMEOUT", "0")); err != nil || c.DataDirWaitTimeout < 0 || c.DataDirWaitTimeout > maxDataDirWaitTimeout {
		fail("SCRO_PROXY_DATA_DIR_WAIT_TIMEOUT", errors.New("must be a duration from 0 to 10m"))
	}
	if mountPoint, set := lookup("SCRO_PROXY_DATA_DIR_MOUNT_POINT"); set {
		c.DataDirMountPoint, err = parseDataDir(mountPoint)
		rel, relErr := filepath.Rel(c.DataDirMountPoint, c.DataDir)
		switch {
		case c.DataDirWaitTimeout <= 0:
			fail("SCRO_PROXY_DATA_DIR_MOUNT_POINT", errors.New("requires a positive SCRO_PROXY_DATA_DIR_WAIT_TIMEOUT"))
		case err != nil:
			fail("SCRO_PROXY_DATA_DIR_MOUNT_POINT", err)
		case relErr != nil || !filepath.IsLocal(rel):
			fail("SCRO_PROXY_DATA_DIR_MOUNT_POINT", errors.New("must contain SCRO_PROXY_DATA_DIR"))
		}
	}
	hosted := get("SCRO_PROXY_HOSTED_CLAIM", "off")
	claimHash, hasClaimHash := lookup("SCRO_PROXY_HOSTED_CLAIM_HASH")
	claimOperation, hasClaimOperation := lookup("SCRO_PROXY_HOSTED_CLAIM_OPERATION")
	claimExpiry, hasClaimExpiry := lookup("SCRO_PROXY_HOSTED_CLAIM_EXPIRES_AT")
	switch hosted {
	case "on":
		expiry, _ := time.Parse(time.RFC3339, claimExpiry)
		link := claim.Link{OperationID: claimOperation, Hash: claimHash, ExpiresAt: expiry}
		if !link.Valid() {
			fail("SCRO_PROXY_HOSTED_CLAIM", errors.New("requires a valid claim hash, operation ID and RFC3339 expiry"))
		}
		c.HostedClaim = &link
	case "off":
		if hasClaimHash || hasClaimOperation || hasClaimExpiry {
			fail("SCRO_PROXY_HOSTED_CLAIM", errors.New("must be on when claim settings are present"))
		}
	default:
		fail("SCRO_PROXY_HOSTED_CLAIM", errors.New("must be on or off"))
	}
	switch get("SCRO_PROXY_HOSTED_CLAIM_SOCKET", "off") {
	case "on":
		if c.HostedClaim == nil {
			fail("SCRO_PROXY_HOSTED_CLAIM_SOCKET", errors.New("requires hosted claim setup"))
		}
		c.HostedClaimSocket = true
	case "off":
	default:
		fail("SCRO_PROXY_HOSTED_CLAIM_SOCKET", errors.New("must be on or off"))
	}
	if v, ok := lookup("SCRO_PROXY_HOSTED_CLAIM_SOCKET_PATH"); ok {
		switch {
		case !c.HostedClaimSocket:
			fail("SCRO_PROXY_HOSTED_CLAIM_SOCKET_PATH", errors.New("requires SCRO_PROXY_HOSTED_CLAIM_SOCKET=on"))
		case !filepath.IsAbs(v) || strings.HasSuffix(v, "/"):
			fail("SCRO_PROXY_HOSTED_CLAIM_SOCKET_PATH", errors.New("must be an absolute socket file path"))
		default:
			cleaned := filepath.Clean(v)
			if cleaned == "/" || filepath.Base(cleaned) == "." || filepath.Base(cleaned) == "/" {
				fail("SCRO_PROXY_HOSTED_CLAIM_SOCKET_PATH", errors.New("must name a socket file inside a directory"))
			} else {
				c.HostedClaimSocketPath = cleaned
			}
		}
	}
	if c.ProxyAddr, err = parseAddr(get("SCRO_PROXY_PROXY_ADDR", ":8080")); err != nil {
		fail("SCRO_PROXY_PROXY_ADDR", err)
	}
	if c.AdminAddr, err = parseAddr(get("SCRO_PROXY_VAULT_ADDR", ":8081")); err != nil {
		fail("SCRO_PROXY_VAULT_ADDR", err)
	}
	fetchAddr, hasFetchAddr := lookup("SCRO_PROXY_FETCH_ADDR")
	fetchSock, hasFetchSock := lookup("SCRO_PROXY_FETCH_SOCKET")
	switch {
	case hasFetchAddr && hasFetchSock:
		fail("SCRO_PROXY_FETCH_SOCKET", errors.New("mutually exclusive with SCRO_PROXY_FETCH_ADDR"))
	case hasFetchSock:
		if c.FetchUnixSocket, err = uds.ValidateSocketPath(fetchSock); err != nil {
			fail("SCRO_PROXY_FETCH_SOCKET", err)
		}
		c.FetchAddr = ""
	case hasFetchAddr:
		if c.FetchAddr, err = parseAddr(fetchAddr); err != nil {
			fail("SCRO_PROXY_FETCH_ADDR", err)
		}
	default:
		c.FetchAddr = "127.0.0.1:8082"
	}
	if c.BlockedEndpoints, err = parseBlockedEndpoints(get("SCRO_PROXY_BLOCKED_ENDPOINTS", "")); err != nil {
		fail("SCRO_PROXY_BLOCKED_ENDPOINTS", err)
	}
	c.AdminTLSCert, c.AdminTLSKey = get("SCRO_PROXY_VAULT_TLS_CERT", ""), get("SCRO_PROXY_VAULT_TLS_KEY", "")
	if (c.AdminTLSCert == "") != (c.AdminTLSKey == "") {
		fail("SCRO_PROXY_VAULT_TLS_CERT", errors.New("SCRO_PROXY_VAULT_TLS_CERT and SCRO_PROXY_VAULT_TLS_KEY must be set together"))
	}
	switch v := get("SCRO_PROXY_VAULT_PLAINTEXT", ""); v {
	case "":
	case "private-network":
		c.AdminPlaintextPrivateNetwork = true
	default:
		fail("SCRO_PROXY_VAULT_PLAINTEXT", errors.New("must be private-network or unset"))
	}
	if c.ProxyTLS, err = strconv.ParseBool(get("SCRO_PROXY_PROXY_TLS", "true")); err != nil {
		fail("SCRO_PROXY_PROXY_TLS", errors.New("must be true or false"))
	}
	rawRouters, hasRouters := lookup("SCRO_PROXY_TRUSTED_ROUTERS")
	switch get("SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2", "off") {
	case "on":
		c.RequireProxyProtocolV2 = true
		if !hasRouters {
			fail("SCRO_PROXY_TRUSTED_ROUTERS", errors.New("must be set when SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2=on"))
		} else if c.TrustedRouters, err = parseTrustedRouters(rawRouters); err != nil {
			fail("SCRO_PROXY_TRUSTED_ROUTERS", err)
		}
	case "off":
		if hasRouters {
			fail("SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2", errors.New("must be on when SCRO_PROXY_TRUSTED_ROUTERS is set"))
		}
	default:
		fail("SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2", errors.New("must be on or off"))
	}
	if c.SelfAddrs, err = parseSelfAddrs(get("SCRO_PROXY_SELF_ADDRS", "")); err != nil {
		fail("SCRO_PROXY_SELF_ADDRS", err)
	}
	if c.EgressIPs, err = parseEgressIPs(get(egressIPsVar, "")); err != nil {
		fail(egressIPsVar, err)
	}
	if c.AdminOrigin, c.RPID, err = parseOrigin(get("SCRO_PROXY_VAULT_ORIGIN", "")); err != nil {
		fail("SCRO_PROXY_VAULT_ORIGIN", err)
	}
	if v, ok := lookup("SCRO_PROXY_PROXY_HOSTS"); ok {
		if c.ProxyHosts, err = parseProxyHosts(v, c.ProxyTLS); err != nil {
			fail("SCRO_PROXY_PROXY_HOSTS", err)
		}
	} else if c.ProxyTLS && c.RPID != "" {
		c.ProxyHosts = []string{c.RPID}
	}
	if v, ok := lookup("SCRO_PROXY_PROXY_PORT"); ok {
		if n, err := strconv.Atoi(v); err != nil || n < 1 || n > 65535 {
			fail("SCRO_PROXY_PROXY_PORT", errors.New("must be a port number from 1 to 65535"))
		} else {
			c.ProxyPublicPort = n
		}
	}
	if v, ok := lookup("SCRO_PROXY_UI_ORIGIN"); ok {
		if c.UIOrigin, err = parseUIOrigin(v, c.RPID); err != nil {
			fail("SCRO_PROXY_UI_ORIGIN", err)
		}
	}
	if v, ok := lookup("SCRO_PROXY_VAULT_TRUSTED_PROXY"); ok {
		if c.VaultTrustedProxy, err = parseTrustedProxy(v); err != nil {
			fail("SCRO_PROXY_VAULT_TRUSTED_PROXY", err)
		}
	}
	if v := get("SCRO_PROXY_VAULT_PRIVATE_APPROVAL_CIDR", ""); v != "" {
		if c.VaultPrivateApprovalPeers, err = parsePrivateApprovalCIDR(v); err != nil {
			fail("SCRO_PROXY_VAULT_PRIVATE_APPROVAL_CIDR", err)
		}
	}
	if v, ok := lookup("SCRO_PROXY_ATTESTATION_INTERMEDIATE"); ok {
		if c.AttestationIntermediate, err = parseDataDir(v); err != nil {
			fail("SCRO_PROXY_ATTESTATION_INTERMEDIATE", err)
		}
	}
	if v, ok := lookup("SCRO_PROXY_ATTESTATION_ROOT"); ok {
		if c.AttestationRoot, err = parseDataDir(v); err != nil {
			fail("SCRO_PROXY_ATTESTATION_ROOT", err)
		}
	}
	if (c.AttestationIntermediate == "") != (c.AttestationRoot == "") {
		fail("SCRO_PROXY_ATTESTATION_INTERMEDIATE", errors.New("SCRO_PROXY_ATTESTATION_INTERMEDIATE and SCRO_PROXY_ATTESTATION_ROOT must be set together"))
	}
	if v, ok := lookup("SCRO_PROXY_ATTESTATION_SETTINGS_SHA256"); ok {
		if !isLowerHex64(v) {
			fail("SCRO_PROXY_ATTESTATION_SETTINGS_SHA256", errors.New("must be a 64-character lowercase hex SHA-256 digest"))
		} else {
			c.AttestationSettingsSHA256 = v
		}
	}
	if v, ok := lookup("SCRO_PROXY_ATTESTATION_VAULT_CERT"); ok {
		if c.AttestationVaultCert, err = parseDataDir(v); err != nil {
			fail("SCRO_PROXY_ATTESTATION_VAULT_CERT", err)
		}
	}
	if v, ok := lookup("SCRO_PROXY_ATTESTATION_UI_CERT"); ok {
		if c.AttestationUICert, err = parseDataDir(v); err != nil {
			fail("SCRO_PROXY_ATTESTATION_UI_CERT", err)
		}
	}
	if (c.AttestationVaultCert == "") != (c.AttestationUICert == "") {
		fail("SCRO_PROXY_ATTESTATION_VAULT_CERT", errors.New("SCRO_PROXY_ATTESTATION_VAULT_CERT and SCRO_PROXY_ATTESTATION_UI_CERT must be set together"))
	}
	azureSKRURL, hasAzureSKR := lookup("SCRO_PROXY_ATTESTATION_AZURE_SKR_URL")
	azureMAA, hasAzureMAA := lookup("SCRO_PROXY_ATTESTATION_AZURE_MAA_ENDPOINT")
	azurePolicy, hasAzurePolicy := lookup("SCRO_PROXY_ATTESTATION_AZURE_CCE_POLICY_FILE")
	if hasAzureSKR {
		if c.AttestationAzureSKRURL, err = attestation.ValidateSKREndpoint(azureSKRURL); err != nil {
			fail("SCRO_PROXY_ATTESTATION_AZURE_SKR_URL", err)
		}
	}
	if hasAzureMAA {
		if c.AttestationAzureMAAEndpoint, err = attestation.ValidateMAAEndpoint(azureMAA); err != nil {
			fail("SCRO_PROXY_ATTESTATION_AZURE_MAA_ENDPOINT", err)
		}
	}
	if hasAzurePolicy {
		if c.AttestationAzureCCEPolicyFile, err = parseDataDir(azurePolicy); err != nil {
			fail("SCRO_PROXY_ATTESTATION_AZURE_CCE_POLICY_FILE", err)
		}
	}
	if (hasAzureSKR || hasAzureMAA || hasAzurePolicy) && !(hasAzureSKR && hasAzureMAA && hasAzurePolicy) {
		fail("SCRO_PROXY_ATTESTATION_AZURE_SKR_URL", errors.New("SCRO_PROXY_ATTESTATION_AZURE_SKR_URL, SCRO_PROXY_ATTESTATION_AZURE_MAA_ENDPOINT, and SCRO_PROXY_ATTESTATION_AZURE_CCE_POLICY_FILE must be set together"))
	}
	if hasAzureSKR && hasAzureMAA && hasAzurePolicy {
		if c.AttestationSettingsSHA256 == "" {
			fail("SCRO_PROXY_ATTESTATION_SETTINGS_SHA256", errors.New("must be set when Azure SKR attestation is configured"))
		}
		if c.AttestationVaultCert == "" || c.AttestationUICert == "" {
			fail("SCRO_PROXY_ATTESTATION_VAULT_CERT", errors.New("SCRO_PROXY_ATTESTATION_VAULT_CERT and SCRO_PROXY_ATTESTATION_UI_CERT must be set when Azure SKR attestation is configured"))
		}
	}
	if c.GateTimeout, err = parsePositiveDuration(get("SCRO_PROXY_GATE_TIMEOUT", "120s")); err != nil {
		fail("SCRO_PROXY_GATE_TIMEOUT", err)
	}
	if v, ok := lookup("SCRO_PROXY_BODY_PREVIEW_LIMIT"); ok && v != "" {
		if c.BodyPreviewLimit, err = parseBodyPreviewLimit(v); err != nil {
			fail("SCRO_PROXY_BODY_PREVIEW_LIMIT", err)
		}
	}
	if c.MaxWindow, err = parsePositiveDuration(get("SCRO_PROXY_MAX_WINDOW", "168h")); err != nil {
		fail("SCRO_PROXY_MAX_WINDOW", err)
	}
	if c.MaxTokenTTL, err = parsePositiveDuration(get("SCRO_PROXY_MAX_TOKEN_TTL", "720h")); err != nil {
		fail("SCRO_PROXY_MAX_TOKEN_TTL", err)
	}
	switch get("SCRO_PROXY_TOKEN_SET_CREDENTIALS", "on") {
	case "on":
		c.TokenSetCredentials = true
	case "off":
	default:
		fail("SCRO_PROXY_TOKEN_SET_CREDENTIALS", errors.New("must be on or off"))
	}
	switch get("SCRO_PROXY_PASSKEY_OFFERS", "off") {
	case "on":
		c.PasskeyOffers = true
	case "off":
	default:
		fail("SCRO_PROXY_PASSKEY_OFFERS", errors.New("must be on or off"))
	}
	switch get("SCRO_PROXY_BREACH_CANARIES", "off") {
	case "on":
		c.BreachCanaries = true
	case "", "off":
	default:
		fail("SCRO_PROXY_BREACH_CANARIES", errors.New("must be on or off"))
	}
	switch get("SCRO_PROXY_PG_BROKER", "off") {
	case "on":
		c.PGBroker = true
	case "", "off":
	default:
		fail("SCRO_PROXY_PG_BROKER", errors.New("must be on or off"))
	}
	switch get("SCRO_PROXY_SSH_BROKER", "on") {
	case "", "on":
		c.SSHBroker = true
	case "off":
	default:
		fail("SCRO_PROXY_SSH_BROKER", errors.New("must be on or off"))
	}
	switch get("SCRO_PROXY_BLOCK_BLIND_SSH", "off") {
	case "on":
		c.BlockBlindSSH = true
	case "", "off":
	default:
		fail("SCRO_PROXY_BLOCK_BLIND_SSH", errors.New("must be on or off"))
	}
	switch v := get("SCRO_PROXY_SSH_APPROVER_FLOOR", ""); v {
	case "":
	case "any_passkey", "ios_if_paired", "ios_required":
		c.SSHApproverFloor = v
	default:
		fail("SCRO_PROXY_SSH_APPROVER_FLOOR", errors.New("must be any_passkey, ios_if_paired or ios_required"))
	}
	if v, ok := lookup("SCRO_PROXY_GATES_FILE"); ok {
		if c.GatesFile, err = parseDataDir(v); err != nil {
			fail("SCRO_PROXY_GATES_FILE", err)
		}
	}
	if v, ok := lookup("SCRO_PROXY_FENCE_PATH"); ok {
		if c.FencePath, err = parseDataDir(v); err != nil {
			fail("SCRO_PROXY_FENCE_PATH", err)
		}
	}
	if v, ok := lookup("SCRO_PROXY_ADMISSION_KEY_FILE"); ok {
		if c.AdmissionKeyFile, err = parseDataDir(v); err != nil {
			fail("SCRO_PROXY_ADMISSION_KEY_FILE", err)
		}
	}
	if v, ok := lookup("SCRO_PROXY_UPSTREAM_CA_FILE"); ok {
		if c.UpstreamCAFile, err = parseDataDir(v); err != nil {
			fail("SCRO_PROXY_UPSTREAM_CA_FILE", err)
		}
	}
	if v, ok := lookup("SCRO_PROXY_UPSTREAM_PROXY_URL"); ok {
		if c.UpstreamProxyURL, err = parseUpstreamProxyURL(v); err != nil {
			fail("SCRO_PROXY_UPSTREAM_PROXY_URL", err)
		}
	}
	switch get("SCRO_PROXY_UPSTREAM_PROXY_REMOTE_DNS", "") {
	case "", "0":
	case "1":
		c.UpstreamProxyRemoteDNS = true
		if err := c.CheckUpstreamRemoteDNS(); err != nil {
			errs = append(errs, err)
		}
	default:
		fail("SCRO_PROXY_UPSTREAM_PROXY_REMOTE_DNS", errors.New("must be 1, 0 or unset"))
	}
	if v, ok := lookup("SCRO_PROXY_JWKS_ALLOW_CIDRS"); ok {
		if c.JWKSAllowCIDRs, err = parseJWKSAllowCIDRs(v); err != nil {
			fail("SCRO_PROXY_JWKS_ALLOW_CIDRS", err)
		}
	}
	var gateErrs []error
	c.GateProcess, gateErrs = parseGateProcess(lookup)
	errs = append(errs, gateErrs...)
	if c.GatesFile != "" {
		var bad []string
		for k := range env {
			if strings.HasPrefix(k, gatePrefix) {
				bad = append(bad, k)
			}
		}
		sort.Strings(bad)
		for _, k := range bad {
			errs = append(errs, fmt.Errorf("%s: set either SCRO_PROXY_GATES_FILE or SCRO_PROXY_GATE_* variables, not both", k))
			delete(env, k)
		}
	}
	c.Gates, err = parseGates(env)
	if err != nil {
		errs = append(errs, err)
	}
	if err := errors.Join(errs...); err != nil {
		return Config{}, err
	}
	return c, nil
}

func parseDataDir(v string) (string, error) {
	if !filepath.IsAbs(v) {
		return "", errors.New("must be an absolute path")
	}
	return filepath.Clean(v), nil
}

// parseUpstreamProxyURL validates an outbound corporate HTTP/HTTPS proxy URL.
// Error messages never echo the input value or embedded credentials.
func parseUpstreamProxyURL(v string) (*url.URL, error) {
	if v == "" {
		return nil, errors.New("must be an http or https URL with a host")
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] == 0x7f {
			return nil, errors.New("must not contain control characters")
		}
	}
	if strings.TrimSpace(v) != v {
		return nil, errors.New("must not start or end with whitespace")
	}
	u, err := url.Parse(v)
	if err != nil || u.Opaque != "" {
		return nil, errors.New("must be a valid http or https URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, errors.New("scheme must be http or https")
	}
	if u.Host == "" || u.Hostname() == "" {
		return nil, errors.New("must include a host")
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return nil, errors.New("port must be a number from 1 to 65535")
		}
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("must not contain a path, query or fragment")
	}
	u.Scheme = scheme
	u.Path = ""
	u.RawPath = ""
	return u, nil
}

var jwksAllowedBlocks = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("fc00::/7"),
}

// parseJWKSAllowCIDRs parses a comma-separated list of canonical IPv4/IPv6 CIDR
// prefixes strictly for OIDC discovery and JWKS fetches. It restricts entries
// to private/internal address space (RFC 1918, RFC 6598, RFC 4193) and rejects
// wildcards, loopback, link-local, IMDS, cloud-internal, broad public prefixes,
// unspecified, multicast, mapped IPv4, zoned addresses, and host bits set.
func parseJWKSAllowCIDRs(v string) ([]netip.Prefix, error) {
	if v == "" {
		return nil, errors.New("must be one or more comma-separated CIDR prefixes")
	}
	items := strings.Split(v, ",")
	out := make([]netip.Prefix, 0, len(items))
	for i, raw := range items {
		item := strings.TrimSpace(raw)
		if item == "" {
			return nil, fmt.Errorf("item %d must be a CIDR prefix such as 10.20.0.0/16 or fd00:1::/48", i)
		}
		p, err := netip.ParsePrefix(item)
		if err != nil {
			return nil, fmt.Errorf("item %d must be a CIDR prefix such as 10.20.0.0/16 or fd00:1::/48", i)
		}
		if err := validateTrustedRouterPrefix(p, i); err != nil {
			return nil, err
		}
		allowed := false
		for _, block := range jwksAllowedBlocks {
			if p.Addr().Is4() == block.Addr().Is4() && p.Bits() >= block.Bits() && block.Contains(p.Addr()) {
				allowed = true
				break
			}
		}
		if !allowed {
			return nil, fmt.Errorf("item %d must fall inside private/internal space (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, or fc00::/7)", i)
		}
		out = append(out, p)
	}
	return out, nil
}

func isLowerHex64(v string) bool {
	if len(v) != 64 {
		return false
	}
	_, err := hex.DecodeString(v)
	return err == nil && strings.ToLower(v) == v
}

func parseAddr(v string) (string, error) {
	_, port, err := net.SplitHostPort(v)
	if err != nil {
		return "", errors.New("must be host:port or :port")
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", errors.New("port must be a number from 1 to 65535")
	}
	return v, nil
}

// parseSelfAddrs reads a comma-separated list of IP addresses and CIDR
// prefixes. A prefix must have no host bits set, and an IPv4 address or prefix
// must be written as IPv4: tunnel addresses are compared unmapped.
func parseSelfAddrs(v string) ([]netip.Prefix, error) {
	if v == "" {
		return nil, nil
	}
	var out []netip.Prefix
	for i, item := range strings.Split(v, ",") {
		p, err := netip.ParsePrefix(item)
		if err != nil {
			a, aerr := netip.ParseAddr(item)
			if aerr != nil || a.Zone() != "" {
				return nil, fmt.Errorf("item %d must be an IP address or a CIDR prefix such as 203.0.113.7 or 2001:db8::/64", i)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if p.Addr().Is4In6() {
			return nil, fmt.Errorf("item %d must write an IPv4 address as IPv4", i)
		}
		if p != p.Masked() {
			return nil, fmt.Errorf("item %d has bits set past its prefix length", i)
		}
		out = append(out, p)
	}
	return out, nil
}

// parseProxyHosts reads SCRO_PROXY_PROXY_HOSTS: 1 to 8 DNS host names, comma
// separated, each lower case with labels of 1 to 63 of a-z, 0-9 and '-' that
// neither start nor end with '-', at most 253 characters, a single label
// allowed. No IP address, which the leaf names already, no port, wildcard,
// trailing dot or scheme, and none twice. Only while the proxy listener
// serves TLS.
func parseProxyHosts(v string, proxyTLS bool) ([]string, error) {
	if !proxyTLS {
		return nil, errors.New("set only while the proxy listener serves TLS")
	}
	if v == "" {
		return nil, errors.New("must be 1 to 8 host names, comma-separated, such as you-proxy.fly.dev")
	}
	items := strings.Split(v, ",")
	if len(items) > 8 {
		return nil, errors.New("must be at most 8 host names")
	}
	for i, h := range items {
		if _, err := netip.ParseAddr(h); err == nil {
			return nil, fmt.Errorf("item %d is an IP address: the leaf names the proxy listener's address already", i)
		}
		if !HostName(h) {
			return nil, fmt.Errorf("item %d must be a host name in lower case, such as you-proxy.fly.dev, with no port, wildcard, trailing dot or scheme", i)
		}
		if slices.Contains(items[:i], h) {
			return nil, fmt.Errorf("item %d repeats an earlier one", i)
		}
	}
	return items, nil
}

// HostName reports whether h is a DNS host name in lower case: labels of 1 to
// 63 of a-z, 0-9 and '-' that neither start nor end with '-', joined by '.',
// at most 253 characters in all.
func HostName(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			if ch := label[i]; !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
				return false
			}
		}
	}
	return true
}

// parseTrustedRouters reads SCRO_PROXY_TRUSTED_ROUTERS: a non-empty
// comma-separated list of exact router IP addresses or CIDR prefixes, refusing
// wildcard (0.0.0.0/0, ::/0), unspecified, multicast, mapped IPv4, zoned, or
// non-canonical prefixes.
func parseTrustedRouters(v string) ([]netip.Prefix, error) {
	if v == "" {
		return nil, errors.New("must be one or more router IP addresses or CIDR prefixes, comma-separated")
	}
	var out []netip.Prefix
	for i, item := range strings.Split(v, ",") {
		p, err := netip.ParsePrefix(item)
		if err != nil {
			a, aerr := netip.ParseAddr(item)
			if aerr != nil || a.Zone() != "" {
				return nil, fmt.Errorf("item %d must be an IP address or a CIDR prefix such as 10.0.0.10 or 10.0.0.0/30", i)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if err := validateTrustedRouterPrefix(p, i); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// ValidateTrustedRouters checks that when PROXY protocol v2 is required,
// routers is non-empty and contains no wildcard, unspecified, multicast,
// mapped IPv4, zoned, or non-canonical prefixes.
func ValidateTrustedRouters(require bool, routers []netip.Prefix) error {
	if !require {
		if len(routers) > 0 {
			return errors.New("SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2: must be on when SCRO_PROXY_TRUSTED_ROUTERS is set")
		}
		return nil
	}
	if len(routers) == 0 {
		return errors.New("SCRO_PROXY_TRUSTED_ROUTERS: must be set when SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2=on")
	}
	for i, p := range routers {
		if err := validateTrustedRouterPrefix(p, i); err != nil {
			return fmt.Errorf("SCRO_PROXY_TRUSTED_ROUTERS: %w", err)
		}
	}
	return nil
}

func validateTrustedRouterPrefix(p netip.Prefix, i int) error {
	if !p.IsValid() || p.Addr().Zone() != "" {
		return fmt.Errorf("item %d must be a valid IP address or CIDR prefix without a zone", i)
	}
	if p.Addr().Is4In6() {
		return fmt.Errorf("item %d must write an IPv4 address as IPv4", i)
	}
	if p != p.Masked() {
		return fmt.Errorf("item %d has bits set past its prefix length", i)
	}
	if p.Bits() == 0 {
		return fmt.Errorf("item %d must not be a wildcard prefix (0.0.0.0/0 or ::/0)", i)
	}
	if p.Addr().IsUnspecified() {
		return fmt.Errorf("item %d must not be an unspecified address or prefix", i)
	}
	if p.Addr().IsMulticast() {
		return fmt.Errorf("item %d must not be a multicast address or prefix", i)
	}
	return nil
}

// CheckUpstreamRemoteDNS returns an error when remote DNS is on without an
// upstream proxy, or beside SCRO_PROXY_BLOCKED_ENDPOINTS: an endpoint check
// needs the address, which only the upstream proxy knows.
func (c Config) CheckUpstreamRemoteDNS() error {
	if !c.UpstreamProxyRemoteDNS {
		return nil
	}
	if c.UpstreamProxyURL == nil {
		return errors.New("SCRO_PROXY_UPSTREAM_PROXY_REMOTE_DNS: requires SCRO_PROXY_UPSTREAM_PROXY_URL")
	}
	if len(c.BlockedEndpoints) > 0 {
		return errors.New("SCRO_PROXY_UPSTREAM_PROXY_REMOTE_DNS: cannot be combined with SCRO_PROXY_BLOCKED_ENDPOINTS")
	}
	return nil
}

// CheckAdminTransport returns an error when the vault listener would serve
// plain HTTP on an address that is not loopback without
// SCRO_PROXY_VAULT_PLAINTEXT=private-network: the unlock request carries the
// vault key (D81).
func (c Config) CheckAdminTransport() error {
	if c.VaultPrivateApprovalPeers.IsValid() && (c.AdminTLSCert == "" || c.VaultTrustedProxy.IsValid() || c.AdminPlaintextPrivateNetwork) {
		return errors.New("SCRO_PROXY_VAULT_PRIVATE_APPROVAL_CIDR requires direct TLS on the vault listener")
	}
	if c.AdminTLSCert != "" || c.AdminPlaintextPrivateNetwork {
		return nil
	}
	host, _, err := net.SplitHostPort(c.AdminAddr)
	if err == nil {
		if a, err := netip.ParseAddr(host); err == nil && a.Unmap().IsLoopback() {
			return nil
		}
	}
	return errors.New("SCRO_PROXY_VAULT_ADDR: a plain-HTTP vault listener must bind a loopback address; set SCRO_PROXY_VAULT_TLS_CERT and SCRO_PROXY_VAULT_TLS_KEY, or SCRO_PROXY_VAULT_PLAINTEXT=private-network behind a reverse proxy on a private network")
}

func parsePrivateApprovalCIDR(v string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(v)
	if err == nil {
		for _, block := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"} {
			private := netip.MustParsePrefix(block)
			if prefix.Bits() >= private.Bits() && private.Contains(prefix.Addr()) {
				return prefix.Masked(), nil
			}
		}
	}
	return netip.Prefix{}, errors.New("must be a CIDR inside RFC 1918, RFC 6598 or RFC 4193 address space")
}

// parseOrigin accepts an https origin whose host is a DNS name. It returns the
// origin and the RP id, which is exactly that host: a parent-domain RP id or
// localhost would let any other page on that RP id request assertions (D41).
func parseOrigin(v string) (string, string, error) {
	if v == "" {
		return "", "", errors.New("must be set, e.g. https://vault.example.com")
	}
	u, err := url.Parse(v)
	if err != nil || u.Host == "" || u.Opaque != "" {
		return "", "", errors.New("must be an origin such as https://vault.example.com")
	}
	if u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", "", errors.New("must be scheme://host[:port] with no user, path, query or fragment")
	}
	if u.Scheme != "https" {
		return "", "", errors.New("scheme must be https")
	}
	host := strings.ToLower(u.Hostname())
	if _, err := netip.ParseAddr(host); err == nil || host == "localhost" || strings.HasSuffix(host, ".localhost") || !strings.Contains(host, ".") {
		return "", "", errors.New("host must be a dedicated DNS name, not localhost, an IP address or a single label")
	}
	return "https://" + strings.ToLower(u.Host), host, nil
}

// parseUIOrigin accepts the gate process's UI origin: https, or http on a
// loopback host. Its host must not be rpID, the vault host, nor end in "."
// plus rpID: a page there could claim the vault's RP ID and ask the person's
// passkeys for assertions and PRF output (docs/design/ui-merge.md §5). An
// empty rpID, a vault origin that did not parse, skips that check.
func parseUIOrigin(v, rpID string) (string, error) {
	u, err := url.Parse(v)
	if err != nil || u.Host == "" || u.Opaque != "" {
		return "", errors.New("must be an origin such as https://scro.example.com")
	}
	if u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", errors.New("must be scheme://host[:port] with no user, path, query or fragment")
	}
	host := strings.ToLower(u.Hostname())
	switch u.Scheme {
	case "https":
	case "http":
		if !loopbackHost(host) && host != "scro-gate.localhost" {
			return "", errors.New("scheme must be https, or http on a loopback host")
		}
	default:
		return "", errors.New("scheme must be https, or http on a loopback host")
	}
	// A trailing dot names the same DNS name.
	if bare := strings.TrimSuffix(host, "."); rpID != "" && (bare == rpID || strings.HasSuffix(bare, "."+rpID)) {
		return "", errors.New("host must not be the vault host or a name below it: a page there could claim the vault's RP ID")
	}
	return u.Scheme + "://" + strings.ToLower(u.Host), nil
}

// parseTrustedProxy accepts one IP address, without a zone, that is loopback
// or private (RFC 1918, RFC 4193, or their IPv4-mapped forms): the reverse
// proxy on this host or its private network. A public address could be anyone
// on the internet, whose X-Forwarded-For would then name any address.
func parseTrustedProxy(v string) (netip.Addr, error) {
	a, err := netip.ParseAddr(v)
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, errors.New("must be one IP address such as 172.30.0.10, with no port, prefix or zone")
	}
	a = a.Unmap()
	if !a.IsLoopback() && !a.IsPrivate() {
		return netip.Addr{}, errors.New("must be a loopback or private address: the reverse proxy on this host or its private network")
	}
	return a, nil
}

// loopbackHost reports whether host is localhost or a loopback address.
func loopbackHost(host string) bool {
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Unmap().IsLoopback()
	}
	return host == "localhost"
}

func parsePositiveDuration(v string) (time.Duration, error) {
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 0, errors.New("must be a positive duration such as 120s")
	}
	return d, nil
}

// parseBlockedEndpoints reads a comma-separated list of IP:port literals.
// IPv4-mapped IPv6 addresses are unmapped for consistent matching.
func parseBlockedEndpoints(v string) ([]netip.AddrPort, error) {
	if v == "" {
		return nil, nil
	}
	var out []netip.AddrPort
	for i, item := range strings.Split(v, ",") {
		ap, err := netip.ParseAddrPort(item)
		if err != nil || ap.Addr().Zone() != "" || ap.Port() == 0 {
			return nil, fmt.Errorf("item %d must be an IP:port literal such as 127.0.0.1:3000 or [::1]:3000", i)
		}
		out = append(out, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
	}
	return out, nil
}

// parseGateProcess consumes the gate URL or Unix socket, seam secret source and agent host.
func parseGateProcess(lookup func(string) (string, bool)) (*GateProcess, []error) {
	rawURL, hasURL := lookup("SCRO_PROXY_GATE_URL")
	rawSock, hasSock := lookup("SCRO_PROXY_GATE_SOCKET")
	secret, hasSecret := lookup("SCRO_PROXY_SEAM_SECRET")
	secretFile, hasSecretFile := lookup("SCRO_PROXY_SEAM_SECRET_FILE")
	agentHost, hasAgentHost := lookup("SCRO_PROXY_AGENT_HOST")
	var errs []error
	if hasURL && hasSock {
		errs = append(errs, errors.New("SCRO_PROXY_GATE_SOCKET: mutually exclusive with SCRO_PROXY_GATE_URL"))
		return nil, errs
	}
	if !hasURL && !hasSock {
		if hasSecret {
			errs = append(errs, errors.New("SCRO_PROXY_SEAM_SECRET: set only with SCRO_PROXY_GATE_URL or SCRO_PROXY_GATE_SOCKET"))
		}
		if hasSecretFile {
			errs = append(errs, errors.New("SCRO_PROXY_SEAM_SECRET_FILE: set only with SCRO_PROXY_GATE_URL or SCRO_PROXY_GATE_SOCKET"))
		}
		if hasAgentHost {
			errs = append(errs, errors.New("SCRO_PROXY_AGENT_HOST: set only with SCRO_PROXY_GATE_URL or SCRO_PROXY_GATE_SOCKET"))
		}
		return nil, errs
	}
	p := &GateProcess{}
	var err error
	if hasSock {
		if p.UnixSocket, err = uds.ValidateSocketPath(rawSock); err != nil {
			errs = append(errs, fmt.Errorf("SCRO_PROXY_GATE_SOCKET: %w", err))
		}
		p.URL = &url.URL{Scheme: "http", Host: "gate.invalid"}
	} else if p.URL, err = parseGateURL(rawURL); err != nil {
		errs = append(errs, fmt.Errorf("SCRO_PROXY_GATE_URL: %w", err))
	}
	switch {
	case hasSecretFile && hasSecret:
		errs = append(errs, errors.New("SCRO_PROXY_SEAM_SECRET and SCRO_PROXY_SEAM_SECRET_FILE are mutually exclusive"))
	case hasSecretFile:
		if p.seamSecretFile, err = parseDataDir(secretFile); err != nil {
			errs = append(errs, fmt.Errorf("SCRO_PROXY_SEAM_SECRET_FILE: %w", err))
		}
	default:
		if p.SeamSecret, err = parseSeamSecret(secret); err != nil {
			errs = append(errs, fmt.Errorf("SCRO_PROXY_SEAM_SECRET: %w", err))
		}
	}
	if hasAgentHost {
		if p.AgentHost, err = parseAgentHost(agentHost); err != nil {
			errs = append(errs, fmt.Errorf("SCRO_PROXY_AGENT_HOST: %w", err))
		}
	}
	return p, errs
}

// gateSuffixes are matched longest first so "_DASHBOARD_URL" wins over
// "_URL".
var gateSuffixes = []string{"_FETCH_GET_PER_MINUTE", "_BODY_PREVIEW_LIMIT", "_FETCH_SUBRESOURCES", "_FETCH_OPERATIONS", "_DASHBOARD_URL", "_FETCH_QUERIES", "_FETCH_PATHS", "_AGENT_HOST", "_SECRET", "_URL"}

// retiredGateSuffixes are the per-gate settings that one gate process
// replaced, each with what to set instead.
var retiredGateSuffixes = map[string]string{
	"_URL":           "no longer read; set SCRO_PROXY_GATE_URL, the one gate process every gate runs in",
	"_SECRET":        "no longer read; set SCRO_PROXY_SEAM_SECRET, the one seam secret",
	"_AGENT_HOST":    "no longer read; set SCRO_PROXY_AGENT_HOST, the one agent host",
	"_DASHBOARD_URL": "no longer read and has no replacement; the vault page links no gate dashboard, so remove it",
}

// parseGates reads SCRO_PROXY_GATE_{ID}_{FETCH_QUERIES,FETCH_PATHS,FETCH_GET_PER_MINUTE}
// and, for the gate aws, _FETCH_OPERATIONS and _FETCH_SUBRESOURCES from the
// variables Parse has not consumed, for each gate some preset names; {ID} is
// the gate id in uppercase. A gate no preset names, a retired per-gate
// setting and any other SCRO_PROXY_ variable are errors (D32), and so is an
// AWS fetch list entry past the floor of docs/design/aws-proxy.md §9, a
// _FETCH_QUERIES for the gate aws and an AWS list for another gate, and either
// of the first two for the gate slack, whose lookups are fixed (slack.IsLookup).
func parseGates(env map[string]string) (map[string]Gate, error) {
	known := slices.Compact(slices.Sorted(slices.Values(append(presets.Gates(), route.Gate, llm.Gate))))
	byID := map[string]map[string]string{}
	var errs []error
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		rest, ok := strings.CutPrefix(k, gatePrefix)
		if !ok {
			errs = append(errs, fmt.Errorf("%s: unknown variable", k))
			continue
		}
		var name, suffix string
		for _, s := range gateSuffixes {
			if n, ok := strings.CutSuffix(rest, s); ok {
				name, suffix = n, s
				break
			}
		}
		if suffix == "" {
			errs = append(errs, fmt.Errorf("%s: unknown variable", k))
			continue
		}
		if why, retired := retiredGateSuffixes[suffix]; retired {
			errs = append(errs, fmt.Errorf("%s: %s", k, why))
			continue
		}
		if !validGateName(name) {
			errs = append(errs, fmt.Errorf("%s: the gate id in the name must be uppercase letters and digits", k))
			continue
		}
		id := strings.ToLower(name)
		if !slices.Contains(known, id) {
			errs = append(errs, fmt.Errorf("%s: no preset names the gate %s; the gates are %s", k, id, strings.Join(known, ", ")))
			continue
		}
		if byID[id] == nil {
			byID[id] = map[string]string{}
		}
		byID[id][suffix] = env[k]
	}

	out := map[string]Gate{}
	for _, id := range known {
		vars := byID[id]
		key := func(suffix string) string { return gatePrefix + strings.ToUpper(id) + suffix }
		g := Gate{ID: id, FetchGetPerMinute: DefaultFetchGetPerMinute}
		if id == railway.Gate {
			g.FetchGetPerMinute = railway.FetchPerMinute
		}
		var err error
		if g.FetchQueries, err = parseFetchQueries(vars["_FETCH_QUERIES"]); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", key("_FETCH_QUERIES"), err))
		}
		aws := id == sigv4.Gate
		if g.FetchPaths, err = parseFetchPaths(vars["_FETCH_PATHS"], aws); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", key("_FETCH_PATHS"), err))
		} else if len(g.FetchPaths) == 0 {
			if _, set := vars["_FETCH_PATHS"]; !set {
				switch id {
				case route.Gate:
					g.FetchPaths = slices.Clone(route.DefaultFetchPaths)
				case azure.Gate:
					g.FetchPaths = slices.Clone(azure.DefaultFetchPaths)
				case hetzner.Gate:
					g.FetchPaths = slices.Clone(hetzner.DefaultFetchPaths)
				case polar.Gate:
					g.FetchPaths = slices.Clone(polar.DefaultFetchPaths)
				}
			}
		}
		for _, suffix := range []string{"_FETCH_OPERATIONS", "_FETCH_SUBRESOURCES"} {
			if _, set := vars[suffix]; set && !aws {
				errs = append(errs, fmt.Errorf("%s: only the gate aws takes it", key(suffix)))
			}
		}
		for _, suffix := range []string{"_FETCH_QUERIES", "_FETCH_PATHS"} {
			if _, set := vars[suffix]; set && id == slack.Gate {
				errs = append(errs, fmt.Errorf("%s: the gate slack takes no fetch list; its lookups are fixed", key(suffix)))
			}
		}
		if _, set := vars["_FETCH_QUERIES"]; set && aws {
			errs = append(errs, fmt.Errorf("%s: the gate aws takes no fetch queries; an AWS fetch POST names an operation on %s", key("_FETCH_QUERIES"), key("_FETCH_OPERATIONS")))
		}
		if g.FetchOperations, err = parseFetchOperations(vars["_FETCH_OPERATIONS"]); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", key("_FETCH_OPERATIONS"), err))
		}
		if g.FetchSubresources, err = parseFetchSubresources(vars["_FETCH_SUBRESOURCES"]); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", key("_FETCH_SUBRESOURCES"), err))
		}
		if v, ok := vars["_FETCH_GET_PER_MINUTE"]; ok {
			if g.FetchGetPerMinute, err = parseFetchGetPerMinute(v); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", key("_FETCH_GET_PER_MINUTE"), err))
			}
		}
		if v, ok := vars["_BODY_PREVIEW_LIMIT"]; ok && v != "" {
			if g.BodyPreviewLimit, err = parseBodyPreviewLimit(v); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", key("_BODY_PREVIEW_LIMIT"), err))
			}
		}
		out[id] = g
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return out, nil
}

func validGateName(n string) bool {
	if n == "" {
		return false
	}
	for i := 0; i < len(n); i++ {
		if !(n[i] >= 'A' && n[i] <= 'Z' || n[i] >= '0' && n[i] <= '9') {
			return false
		}
	}
	return true
}

func parseGateURL(v string) (*url.URL, error) {
	u, err := url.Parse(v)
	if err != nil || u.Host == "" || u.Opaque != "" {
		return nil, errors.New("must be an absolute http or https URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("scheme must be http or https")
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("must not contain user info, a query or a fragment")
	}
	if u.Scheme == "http" && !privateHost(u.Hostname()) {
		return nil, errors.New("http is allowed only for a loopback, private, single-label or .internal host; the seam secret would cross the network in clear text")
	}
	u.Path = strings.TrimSuffix(u.Path, "/")
	u.RawPath = ""
	return u, nil
}

func parseSeamSecret(v string) (Secret, error) {
	if len(v) < MinSeamSecretLen {
		return Secret{}, fmt.Errorf("must be set and at least %d bytes", MinSeamSecretLen)
	}
	if strings.TrimSpace(v) != v {
		return Secret{}, errors.New("must not start or end with whitespace")
	}
	return Secret{value: v}, nil
}

func parseAgentHost(v string) (string, error) {
	if v != strings.ToLower(v) {
		return "", errors.New("must be lowercase")
	}
	h, err := allowlist.CanonicalHost(v)
	if err != nil {
		return "", fmt.Errorf("must be a host name with an optional port: %w", err)
	}
	return h, nil
}

func parseFetchQueries(v string) (map[string]struct{}, error) {
	set := map[string]struct{}{}
	if v == "" {
		return set, nil
	}
	for i, h := range strings.Split(v, ",") {
		if len(h) != 64 || h != strings.ToLower(h) {
			return nil, fmt.Errorf("item %d must be 64 lowercase hex characters", i)
		}
		if _, err := hex.DecodeString(h); err != nil {
			return nil, fmt.Errorf("item %d must be 64 lowercase hex characters", i)
		}
		set[h] = struct{}{}
	}
	return set, nil
}

// privateHost reports whether host is a single-label name (a compose service),
// a name under internal, the top-level domain reserved for private networks
// (a Railway or Fly.io service), localhost, or a loopback or private address.
func privateHost(host string) bool {
	if a, err := netip.ParseAddr(host); err == nil {
		a = a.Unmap()
		return a.IsLoopback() || a.IsPrivate()
	}
	return host == "localhost" || !strings.Contains(host, ".") || strings.HasSuffix(strings.ToLower(host), ".internal")
}

func parseFetchGetPerMinute(v string) (int, error) {
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		return 0, errors.New("must be an integer of at least 1")
	}
	return n, nil
}

// parseBodyPreviewLimit parses a byte-size setting in [MinBodyPreviewLimit,
// MaxBodyPreviewLimit]. Accepts decimal bytes ("262144") or binary unit
// suffixes "B", "KiB" or "MiB" (case-insensitive, e.g. "256KiB", "2MiB").
func parseBodyPreviewLimit(v string) (int, error) {
	const help = "must be a byte size from 4KiB (4096) to 4MiB (4194304), such as 256KiB, 1MiB or 262144"
	if v == "" {
		return 0, errors.New(help)
	}
	lower := strings.ToLower(v)
	var mult int64 = 1
	numStr := lower
	switch {
	case strings.HasSuffix(lower, "mib"):
		mult = 1 << 20
		numStr = strings.TrimSuffix(lower, "mib")
	case strings.HasSuffix(lower, "kib"):
		mult = 1 << 10
		numStr = strings.TrimSuffix(lower, "kib")
	case strings.HasSuffix(lower, "b"):
		numStr = strings.TrimSuffix(lower, "b")
	}
	if numStr == "" {
		return 0, errors.New(help)
	}
	for i := 0; i < len(numStr); i++ {
		if numStr[i] < '0' || numStr[i] > '9' {
			return 0, errors.New(help)
		}
	}
	n, err := strconv.ParseInt(numStr, 10, 64)
	if err != nil || n <= 0 || n > int64(MaxBodyPreviewLimit)/mult {
		return 0, errors.New(help)
	}
	bytes := n * mult
	if bytes < MinBodyPreviewLimit || bytes > MaxBodyPreviewLimit {
		return 0, errors.New(help)
	}
	return int(bytes), nil
}

// parseFetchPaths reads a comma-separated list of path globs; with aws each
// is {service model}:{glob}, the service model a rest-json one of the sigv4
// host table.
func parseFetchPaths(v string, aws bool) ([]string, error) {
	if v == "" {
		return nil, nil
	}
	var paths []string
	for i, p := range strings.Split(v, ",") {
		glob := p
		if aws {
			model, rest, ok := strings.Cut(p, ":")
			if !ok {
				return nil, fmt.Errorf("item %d must be {service model}:{glob} such as bedrock:/logging/modelinvocations", i)
			}
			if err := sigv4.CheckFetchPathModel(model); err != nil {
				return nil, fmt.Errorf("item %d: %w", i, err)
			}
			glob = rest
		}
		if err := allowlist.Validate(allowlist.Rule{Host: "fetch.invalid", Methods: []string{"GET"}, Path: glob}); err != nil {
			return nil, fmt.Errorf("item %d must be a path glob such as /repos/*/*/pulls/*", i)
		}
		paths = append(paths, p)
	}
	return paths, nil
}

// parseFetchOperations reads a comma-separated list of operations,
// {service model}:{Operation}, each past the floor (sigv4.CheckFetchOperation).
func parseFetchOperations(v string) (map[string]struct{}, error) {
	set := map[string]struct{}{}
	if v == "" {
		return set, nil
	}
	for i, op := range strings.Split(v, ",") {
		if err := sigv4.CheckFetchOperation(op); err != nil {
			return nil, fmt.Errorf("item %d: %w", i, err)
		}
		set[op] = struct{}{}
	}
	return set, nil
}

// parseFetchSubresources reads a comma-separated list of S3 subresources,
// each on sigv4.FetchSubresources.
func parseFetchSubresources(v string) ([]string, error) {
	if v == "" {
		return nil, nil
	}
	var out []string
	for i, name := range strings.Split(v, ",") {
		if err := sigv4.CheckFetchSubresource(name); err != nil {
			return nil, fmt.Errorf("item %d: %w", i, err)
		}
		out = append(out, name)
	}
	return out, nil
}
