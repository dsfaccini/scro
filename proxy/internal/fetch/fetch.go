// Package fetch is the proxy process's fetch listener: POST /v1/fetch, a read a
// gate makes with a vaulted credential (docs/ARCHITECTURE.md "Gate and
// read-through fetch"; for the AWS gate, docs/design/aws-proxy.md §9),
// GET /v1/passkeys, the passkey read (docs/seam.md §4),
// GET /v1/vault-state, the vault state read (docs/seam.md §7),
// GET /v1/credentials, the credential read (docs/seam.md §8),
// GET /v1/token-expiries, the token expiry read (docs/seam.md §9),
// GET /v1/counters, the counter read (docs/seam.md "Counter read"), and
// GET /v1/request-records/{request_id}, the request record read
// (docs/seam.md §11).
//
// Every error path denies the request and never attaches a credential.
package fetch

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/audit"
	"github.com/dsfaccini/scro/proxy/internal/azure"
	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/proxy"
	"github.com/dsfaccini/scro/proxy/internal/railway"
	"github.com/dsfaccini/scro/proxy/internal/redact"
	"github.com/dsfaccini/scro/proxy/internal/route"
	"github.com/dsfaccini/scro/proxy/internal/sigv4"
	"github.com/dsfaccini/scro/proxy/internal/slack"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/workspace"
)

// Path is the one route the fetch listener serves.
const Path = "/v1/fetch"

// accountID is an AWS account id: 12 ASCII digits.
var accountID = regexp.MustCompile(`^[0-9]{12}$`)

const (
	// MaxRequestBytes bounds the fetch request body, envelope included.
	MaxRequestBytes = 1 << 20
	// DefaultMaxResponseBytes bounds the upstream response body.
	DefaultMaxResponseBytes = 8 << 20
	// DefaultTimeout bounds one upstream round trip, body included.
	DefaultTimeout = 60 * time.Second
	// userAgent is sent upstream; GitHub refuses API requests without one.
	userAgent = "scro"
)

// Credentials lists the stored credential records. Records are not MAC-checked
// here; Vault.OpenSecret checks them before any secret leaves the vault.
type Credentials interface {
	Credentials() []store.Credential
}

// RetiredCredentials reports whether a credential id was retired by
// credential.delete. Optional on Credentials.
type RetiredCredentials interface {
	IsCredentialRetired(id string) bool
}

// Vault opens secrets.
type Vault interface {
	// OpenSecret checks the credential's record MAC and returns its secret. It
	// returns proxy.ErrVaultLocked when no window is open and another error
	// when the record MAC fails or the ciphertext does not open. The handler
	// zeroes the returned slice when the request is done.
	OpenSecret(c store.Credential) ([]byte, error)
}

// Audit appends audit records; *audit.Log implements it.
type Audit interface {
	Append(audit.Entry) error
}

// GoogleTokens gets Google access tokens; *proxy.Proxy implements it, so a
// fetch and an agent's request share one token.
type GoogleTokens interface {
	// GoogleToken returns the access token for c, whose secret is secret,
	// and the root's secret members for the scrub. The caller clears both. It
	// returns proxy.ErrVaultLocked when the window closed.
	GoogleToken(ctx context.Context, c store.Credential, secret []byte) ([]byte, [][]byte, error)
	// ForgetGoogleToken drops a token Google refused.
	ForgetGoogleToken(c store.Credential, token []byte)
}

// DialFunc dials "host:port" for an upstream connection.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// Config wires the handler. Credentials, Tokens, Vault, Audit, Passkeys,
// VaultStates and Requests are required.
type Config struct {
	Credentials Credentials
	// Tokens serves GET /v1/token-expiries.
	Tokens Tokens
	// Notices serves GET /v1/notices; nil, without an agent host, serves an
	// empty list.
	Notices Notices
	// PasskeyOffers adds the passkey offer to GET /v1/notices; nil adds none.
	PasskeyOffers PasskeyOffers
	// MachineOffers adds waiting machine enrollment offers to GET /v1/notices; nil adds none.
	MachineOffers MachineOffers
	Vault         Vault
	// Passkeys serves GET /v1/passkeys.
	Passkeys Passkeys
	// VaultStates serves GET /v1/vault-state.
	VaultStates VaultStates
	// Requests serves GET /v1/request-records/{request_id}.
	Requests RequestRecords
	// Audit receives one fetch.get or fetch.call record per fetch charged to
	// the fetch budget, before the secret is opened (D118).
	Audit Audit
	// SeamSecret is the bearer the gate process sends; the zero value, for no
	// gate process, refuses every request.
	SeamSecret config.Secret
	// Gates are keyed by gate id, as in config.Config. Each needs a
	// FetchGetPerMinute of at least 1.
	Gates map[string]config.Gate
	// Now drives the fetch budget and the audit record time; nil means time.Now.
	Now func() time.Time
	// MaxResponseBytes bounds the upstream response body; 0 means DefaultMaxResponseBytes.
	MaxResponseBytes int64
	// Timeout bounds one upstream round trip; 0 means DefaultTimeout.
	Timeout time.Duration
	// Logger receives one line per request; nil means slog.Default().
	Logger *slog.Logger

	// UpstreamRoots verifies upstream TLS; nil means the system roots.
	UpstreamRoots *x509.CertPool
	// Dial dials upstream "host:port"; nil means a net.Dialer with a 10 s timeout.
	Dial DialFunc
	// Resolver resolves upstream host names when checking BlockedEndpoints; nil
	// uses net.DefaultResolver when Dial is nil.
	Resolver proxy.Resolver
	// BlockedEndpoints refuses connections to local scro service endpoints.
	BlockedEndpoints *proxy.EndpointBlocker
	// OnUpstream, if set, records the upstream HTTP status seen for a credential.
	OnUpstream func(credentialID, stamp string, status int)
	// DevicesSeam serves R21 /v1/devices/* and /v1/security-events seam routes.
	DevicesSeam DevicesSeam
	// GoogleTokens exchanges a Google root for a fetch of the gate
	// googleworkspace; nil refuses every such fetch.
	GoogleTokens GoogleTokens
	// CanaryEvents serves GET /v1/canary-events with seam bearer auth.
	CanaryEvents CanaryEvents
	// AzureTokens gets the access token of a fetch of the gate azure; nil
	// refuses each one.
	AzureTokens AzureTokens
	// Counters serves GET /v1/counters; nil answers 404.
	Counters CounterSource
	// PGTargets serves GET /v1/pg-targets with seam bearer auth.
	PGTargets PGTargets
	// SSHTargets serves GET /v1/ssh-targets with seam bearer auth.
	SSHTargets SSHTargets
	// RedactorBudget bounds concurrent compiled Redactor memory; nil defaults
	// to redact.DefaultBudgetBytes.
	RedactorBudget *redact.Budget
}

// AzureTokens exchanges an Azure root for an access token.
type AzureTokens interface {
	// AzureToken returns the access token for host of cred, whose opened
	// secret is an Azure root, and the root's members to scrub. The caller
	// clears both. It returns proxy.ErrVaultLocked when the window closed.
	AzureToken(ctx context.Context, cred store.Credential, host string, secret []byte) ([]byte, [][]byte, error)
}

// Handler serves POST /v1/fetch, GET /v1/passkeys, GET /v1/vault-state,
// GET /v1/credentials, GET /v1/token-expiries and
// GET /v1/request-records/{request_id}.
// Create it with New.
type Handler struct {
	cfg       Config
	log       *slog.Logger
	upstream  *http.Client
	budget    *budget
	redactors *redact.Budget
	// clock bounds round trips across machine sleep; nil means the system
	// clock. Only tests set it.
	clock vault.Clock

	gatesMu sync.RWMutex
	gates   map[string]config.Gate
}

// New checks cfg and returns a handler.
func New(cfg Config) (*Handler, error) {
	if cfg.Credentials == nil || cfg.Tokens == nil || cfg.Vault == nil || cfg.Audit == nil || cfg.Passkeys == nil || cfg.VaultStates == nil || cfg.Requests == nil {
		return nil, errors.New("fetch: Credentials, Tokens, Vault, Audit, Passkeys, VaultStates and Requests are required")
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().Round(0) }
	}
	perMinute := map[string]int{}
	for id, g := range cfg.Gates {
		if g.FetchGetPerMinute < 1 {
			return nil, fmt.Errorf("fetch: gate %s has no fetch budget", id)
		}
		perMinute[id] = g.FetchGetPerMinute
	}
	if cfg.MaxResponseBytes <= 0 {
		cfg.MaxResponseBytes = DefaultMaxResponseBytes
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	customDial := cfg.Dial != nil
	if cfg.Dial == nil {
		d := &net.Dialer{Timeout: 10 * time.Second}
		cfg.Dial = d.DialContext
	}
	dial := cfg.Dial
	if cfg.BlockedEndpoints != nil {
		resolver := cfg.Resolver
		if resolver == nil && !customDial {
			resolver = net.DefaultResolver
		}
		dial = cfg.BlockedEndpoints.DialContext(cfg.Dial, resolver)
	}
	if cfg.RedactorBudget == nil {
		cfg.RedactorBudget = redact.NewBudget(redact.DefaultBudgetBytes)
	}
	return &Handler{
		cfg:       cfg,
		log:       cfg.Logger,
		budget:    newBudget(perMinute, cfg.Now()),
		redactors: cfg.RedactorBudget,
		gates:     maps.Clone(cfg.Gates),
		upstream: &http.Client{
			Transport: &http.Transport{
				DialContext:         dial,
				TLSClientConfig:     &tls.Config{RootCAs: cfg.UpstreamRoots, MinVersion: tls.VersionTLS12},
				TLSHandshakeTimeout: 10 * time.Second,
				IdleConnTimeout:     90 * time.Second,
				MaxIdleConnsPerHost: 4,
				ForceAttemptHTTP2:   true,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// request is the decoded fetch request.
type request struct {
	credentialID string
	method       string
	url          string
	body         []byte
	// amzTarget is x_amz_target, which the envelope carries exactly for a
	// json protocol host of the sigv4 host table; hasAmzTarget says it did.
	amzTarget    string
	hasAmzTarget bool
	// expectedOwner is expected_bucket_owner, an account id the S3
	// subresource GET sends as X-Amz-Expected-Bucket-Owner; "" for none.
	expectedOwner string
}

// awsShape is what a fetch to a host of the sigv4 host table names, for its
// audit record and log line: an operation fetch's operation,
// {service model}:{Operation}, or an S3 GET's subresource. A rest-json GET
// names neither.
type awsShape struct {
	operation, subresource string
}

// response is the fetch response body.
type response struct {
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	BodyB64 string            `json:"body_b64"`
	// CredentialStamp is the credential stamp of the record whose secret
	// the fetch attached (docs/seam.md §2).
	CredentialStamp string `json:"credential_stamp"`
}

// responseHeaders are the upstream response header names a fetch returns.
var responseHeaders = []string{
	"content-type",
	"etag",
	"last-modified",
	"link",
	"location",
	"retry-after",
	"x-amz-request-id",
	"x-amzn-errortype",
	"x-amzn-requestid",
	"x-github-request-id",
	"x-ratelimit-limit",
	"x-ratelimit-remaining",
	"x-ratelimit-reset",
	"x-ratelimit-resource",
	"x-ratelimit-used",
}

// logLine is the one log line per request. It never carries a query string,
// a header value, a body or a secret, so neither an AWS fetch's operation nor
// its subresource, which the audit record holds.
type logLine struct {
	gate, credential, method, host, path string
}

// ReloadGates atomically swaps the fetch lists and updates per-gate fetch
// budgets (SIGHUP reload, Q7). A map with an invalid budget is refused and the
// previous lists stay in place.
func (h *Handler) ReloadGates(gates map[string]config.Gate) error {
	perMinute := make(map[string]int, len(gates))
	for id, g := range gates {
		if g.FetchGetPerMinute < 1 {
			return fmt.Errorf("fetch: gate %s has no fetch budget", id)
		}
		perMinute[id] = g.FetchGetPerMinute
	}
	h.gatesMu.Lock()
	h.gates = maps.Clone(gates)
	h.gatesMu.Unlock()
	h.budget.update(perMinute, h.cfg.Now())
	return nil
}

func (h *Handler) gateConfig(id string) (config.Gate, bool) {
	h.gatesMu.RLock()
	g, ok := h.gates[id]
	h.gatesMu.RUnlock()
	return g, ok
}

// ServeHTTP answers POST /v1/fetch, GET /v1/passkeys, GET /v1/credentials,
// GET /v1/vault-state, GET /v1/token-expiries and
// GET /v1/request-records/{request_id}. Each check that fails denies a fetch
// before the secret is opened.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, RequestRecordsPath) {
		h.serveRequestRecord(w, r)
		return
	}
	switch r.URL.Path {
	case PasskeysPath:
		h.servePasskeys(w, r)
		return
	case VaultStatePath:
		h.serveVaultState(w, r)
		return
	case CredentialsPath:
		h.serveCredentials(w, r)
		return
	case PGTargetsPath:
		h.servePGTargets(w, r)
		return
	case SSHTargetsPath:
		h.serveSSHTargets(w, r)
		return
	case TokenExpiriesPath:
		h.serveTokenExpiries(w, r)
		return
	case NoticesPath:
		h.serveNotices(w, r)
		return
	case SecurityEventsPath:
		h.serveSecurityEvents(w, r)
		return
	case CountersPath:
		h.serveCounters(w, r)
		return
	case CanaryEventsPath:
		h.serveCanaryEvents(w, r)
		return
	case DeviceRevocationsPath:
		h.serveDeviceRevocations(w, r)
		return
	case DeviceAuthorizeRequestPath:
		h.serveDeviceSeamPOST(w, r, DevicesSeam.SeamAuthorizeRequest)
		return
	case DeviceCheckLivePath:
		h.serveDeviceSeamPOST(w, r, DevicesSeam.SeamCheckLive)
		return
	case DeviceCheckLiveCommitPath:
		h.serveDeviceSeamPOST(w, r, DevicesSeam.SeamCheckLiveCommit)
		return
	case DeviceCheckOrdinaryNotify:
		h.serveDeviceSeamPOST(w, r, DevicesSeam.SeamCheckOrdinaryNotify)
		return
	case DeviceCommitAuthorizePath:
		h.serveDeviceSeamPOST(w, r, DevicesSeam.SeamCommitAuthorize)
		return
	case DeviceCommitAuthScopedDeny:
		h.serveDeviceSeamPOST(w, r, DevicesSeam.SeamCommitAuthorizeScopedDeny)
		return
	case DeviceCommitStatusPath:
		h.serveDeviceSeamPOST(w, r, DevicesSeam.SeamCommitStatus)
		return
	case DeviceCommitAbortIfAbsent:
		h.serveDeviceSeamPOST(w, r, DevicesSeam.SeamCommitAbortIfAbsent)
		return
	case DeviceCommitResolveSeq1Path:
		h.serveDeviceSeamPOST(w, r, DevicesSeam.SeamCommitResolveSeq1)
		return
	case DeviceCommitAckedPath:
		h.serveDeviceSeamPOST(w, r, DevicesSeam.SeamCommitAcked)
		return
	case DeviceCommitReconcilePath:
		h.serveDeviceSeamPOST(w, r, DevicesSeam.SeamCommitReconcile)
		return
	case DeviceSessionEndPath:
		h.serveDeviceSeamPOST(w, r, DevicesSeam.SeamSessionEnd)
		return
	case DeviceSignoutEverywherePath:
		h.serveDeviceSeamPOST(w, r, DevicesSeam.SeamSignoutEverywhere)
		return
	}
	var l logLine
	if r.URL.Path != Path {
		h.fail(w, l, http.StatusNotFound, "not found", "")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		h.fail(w, l, http.StatusMethodNotAllowed, "method not allowed", "")
		return
	}
	if !h.authenticate(r.Header.Get("Authorization")) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="scro"`)
		h.fail(w, l, http.StatusUnauthorized, "unauthorized", "bearer is not the seam secret")
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxRequestBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			h.fail(w, l, http.StatusRequestEntityTooLarge, "request too large", "")
		} else {
			h.fail(w, l, http.StatusBadRequest, "malformed request", "")
		}
		return
	}
	req, err := decodeRequest(raw)
	if err != nil {
		h.fail(w, l, http.StatusBadRequest, err.Error(), "")
		return
	}
	l.credential, l.method = req.credentialID, req.method
	cred, ok := h.credential(req.credentialID)
	if !ok {
		if h.isRetired(req.credentialID) {
			h.failCode(w, l, http.StatusForbidden, "credential_retired", "forbidden", "credential retired")
		} else {
			h.failCode(w, l, http.StatusForbidden, "credential_unknown", "forbidden", "credential unknown")
		}
		return
	}
	gateID := cred.Gate
	if gateID == "" && len(cred.Ask) > 0 {
		gateID = route.Gate
	}
	if gateID == "" {
		h.failCode(w, l, http.StatusForbidden, "credential_without_gate", "forbidden", "credential without a gate")
		return
	}
	l.gate = gateID
	g, ok := h.gateConfig(gateID)
	if !ok {
		h.failCode(w, l, http.StatusForbidden, "gate_not_configured", "forbidden", "no preset names the credential's gate")
		return
	}
	u, host, err := parseURL(req.url)
	if err != nil {
		h.fail(w, l, http.StatusBadRequest, err.Error(), "")
		return
	}
	l.host, l.path = host, u.EscapedPath()
	row, onTable := sigv4.Lookup(host)
	// As on the proxy listener (docs/design/aws-proxy.md §4): a host of the
	// sigv4 host table takes only a credential with the gate aws whose every
	// injection is sigv4, and no other host takes one with the gate aws.
	if !proxy.FitsHost(cred, onTable) {
		h.failCode(w, l, http.StatusForbidden, "allowlist_refused", "a host of the sigv4 host table takes only a credential with the gate aws and sigv4 injections, and no other host takes one with the gate aws", "")
		return
	}
	if req.hasAmzTarget != (onTable && row.Protocol == sigv4.ProtocolJSON) {
		h.fail(w, l, http.StatusBadRequest, "x_amz_target is set exactly for a json protocol host", "")
		return
	}
	var aws *sigv4.Row
	var shape awsShape
	var status int
	var code, msg string
	if onTable {
		aws = &row
		shape, status, code, msg = checkAWS(req, u, host, row, cred, g)
	} else {
		var query string
		if gateID == slack.Gate {
			status, code, msg = checkSlack(req, u, host, cred)
		} else {
			query, status, code, msg = checkPolicy(req, u, host, cred, gateID, g)
		}
		// The gate railway's lookups are GraphQL POSTs, recorded by the
		// SHA-256 of their query (docs/design/railway.md §8.3).
		if query != "" && gateID == railway.Gate {
			shape.operation = "graphql:" + query
		}
	}
	if status != 0 {
		h.failCode(w, l, status, code, msg, "")
		return
	}
	if req.expectedOwner != "" && shape.subresource == "" {
		h.fail(w, l, http.StatusBadRequest, "expected_bucket_owner goes only on an S3 subresource GET", "")
		return
	}
	inj, err := proxy.InjectionFor(cred, host)
	if err != nil {
		h.failCode(w, l, http.StatusForbidden, "allowlist_refused", err.Error(), "")
		return
	}
	// The gate gcp makes no read-through fetch: its secret is a Google root,
	// never a value to attach (docs/design/google-cloud.md §2). A fetch of the
	// gates googleworkspace and azure attaches the access token its root is
	// exchanged for.
	workspaceToken := inj.Scheme == store.SchemeGoogleOAuth && gateID == workspace.Gate && h.cfg.GoogleTokens != nil
	azureToken := inj.Scheme == store.SchemeAzureOAuth && h.cfg.AzureTokens != nil
	if inj.Scheme == store.SchemeGoogleOAuth && !workspaceToken || inj.Scheme == store.SchemeAzureOAuth && !azureToken || inj.Scheme == store.SchemeMCPOAuth {
		h.failCode(w, l, http.StatusForbidden, "allowlist_refused", "an oauth credential takes no read-through fetch", "")
		return
	}
	if (inj.Scheme == store.SchemeSigV4) != onTable {
		h.failCode(w, l, http.StatusForbidden, "allowlist_refused", "a sigv4 injection signs only for a host of the sigv4 host table, and such a host takes no other", "")
		return
	}
	// Every AWS fetch is charged and recorded, POST included: an operation
	// fetch reads account configuration (amends D117, D118). So is every
	// fetch of the gate railway, whose lookups are all POSTs against
	// Railway's hourly limit, which the person's own CLI shares
	// (docs/design/railway.md §8.3).
	if req.method == http.MethodGet || onTable || gateID == railway.Gate {
		now := h.cfg.Now()
		if ok, wait, paused := h.budget.take(gateID, now); !ok {
			w.Header().Set("Retry-After", strconv.FormatInt(retryAfterSeconds(wait), 10))
			msg := "fetch GET budget exhausted"
			if paused {
				msg = "fetch paused: the upstream rate limit is under the floor"
			}
			h.failCode(w, l, http.StatusTooManyRequests, "budget_spent", msg, "")
			return
		}
		var e audit.Entry
		if shape.operation != "" {
			e, err = audit.FetchCall(now, gateID, cred.ID, host, shape.operation)
		} else {
			e, err = audit.FetchGet(now, gateID, cred.ID, host, l.path, shape.subresource)
		}
		if err == nil {
			err = h.cfg.Audit.Append(e)
		}
		if err != nil {
			h.fail(w, l, http.StatusServiceUnavailable, "audit log unavailable", "audit append failed: "+err.Error())
			return
		}
	}
	secret, err := h.cfg.Vault.OpenSecret(cred)
	defer clear(secret)
	if errors.Is(err, proxy.ErrVaultLocked) {
		h.failCode(w, l, http.StatusServiceUnavailable, "vault_locked", "vault locked", "")
		return
	}
	if err != nil {
		h.fail(w, l, http.StatusServiceUnavailable, "credential unavailable", "")
		return
	}
	// The stamp of the record just opened, not a fresh read of the store.
	stamp := cred.Stamp()
	attach, rootSecrets := secret, [][]byte(nil)
	if workspaceToken || azureToken {
		status, msg := http.StatusBadGateway, "could not get an access token"
		if workspaceToken {
			status, msg = http.StatusServiceUnavailable, "credential unavailable"
			attach, rootSecrets, err = h.cfg.GoogleTokens.GoogleToken(r.Context(), cred, secret)
		} else {
			attach, rootSecrets, err = h.cfg.AzureTokens.AzureToken(r.Context(), cred, u.Host, secret)
		}
		defer clear(attach)
		defer func() {
			for _, f := range rootSecrets {
				clear(f)
			}
		}()
		if errors.Is(err, proxy.ErrVaultLocked) {
			h.failCode(w, l, http.StatusServiceUnavailable, "vault_locked", "vault locked", "")
			return
		}
		if err != nil {
			h.fail(w, l, status, msg, err.Error())
			return
		}
	}
	resp, status, msg, detail := h.roundTrip(r.Context(), req, u, aws, inj, attach, rootSecrets)
	if workspaceToken && resp.Status == http.StatusUnauthorized {
		h.cfg.GoogleTokens.ForgetGoogleToken(cred, attach)
	}
	if status != 0 {
		h.fail(w, l, status, msg, detail)
		return
	}
	if h.cfg.OnUpstream != nil {
		h.cfg.OnUpstream(cred.ID, stamp, resp.Status)
	}
	// Railway's limit is the person's: under its floor the gate's fetches
	// stop until the window resets, and this answer still goes back.
	if gateID == railway.Gate {
		if until, stop := railway.Pause(resp.Status, resp.Headers, h.cfg.Now()); stop {
			h.budget.pause(gateID, until)
		}
	}
	resp.CredentialStamp = stamp
	body, err := json.Marshal(resp)
	if err != nil {
		h.fail(w, l, http.StatusInternalServerError, "internal error", "")
		return
	}
	h.logLine(r.Context(), l, resp.Status, "")
	writeJSON(w, http.StatusOK, body)
}

// authenticate reports whether the bearer value is the seam secret, compared
// in constant time. Without a seam secret nothing authenticates.
func (h *Handler) authenticate(header string) bool {
	scheme, value, ok := strings.Cut(header, " ")
	secret := h.cfg.SeamSecret.Reveal()
	if !ok || !strings.EqualFold(scheme, "Bearer") || value == "" || secret == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(value), []byte(secret)) == 1
}

// credential returns the one credential with this id.
func (h *Handler) credential(id string) (store.Credential, bool) {
	var found []store.Credential
	for _, c := range h.cfg.Credentials.Credentials() {
		if c.ID == id {
			found = append(found, c)
		}
	}
	if len(found) != 1 {
		return store.Credential{}, false
	}
	return found[0], true
}

func (h *Handler) isRetired(id string) bool {
	if r, ok := h.cfg.Credentials.(RetiredCredentials); ok {
		return r.IsCredentialRetired(id)
	}
	return false
}

// decodeRequest decodes {credential_id, method, url, body_b64, x_amz_target,
// expected_bucket_owner} strictly.
func decodeRequest(raw []byte) (request, error) {
	v, err := decodeStrict(raw)
	if err != nil {
		return request{}, errors.New("request is not strict JSON")
	}
	obj, ok := v.(jsonObject)
	if !ok {
		return request{}, errors.New("request is not a JSON object")
	}
	var req request
	for key, val := range obj {
		switch key {
		case "credential_id", "method", "url", "body_b64", "x_amz_target", "expected_bucket_owner":
		default:
			return request{}, errors.New("request has an unknown field")
		}
		s, ok := val.(jsonString)
		if !ok {
			return request{}, errors.New("request fields must be strings")
		}
		switch key {
		case "credential_id":
			req.credentialID = string(s)
		case "method":
			req.method = string(s)
		case "url":
			req.url = string(s)
		case "body_b64":
			if req.body, err = base64.RawURLEncoding.Strict().DecodeString(string(s)); err != nil {
				return request{}, errors.New("body_b64 is not base64url without padding")
			}
		case "x_amz_target":
			req.amzTarget, req.hasAmzTarget = string(s), true
		case "expected_bucket_owner":
			if !accountID.MatchString(string(s)) {
				return request{}, errors.New("expected_bucket_owner is not 12 ASCII digits")
			}
			req.expectedOwner = string(s)
		}
	}
	if req.credentialID == "" || req.method == "" || req.url == "" {
		return request{}, errors.New("request needs credential_id, method and url")
	}
	return req, nil
}

// parseURL accepts an absolute https URL that re-serializes to exactly raw and
// returns it with its canonical host.
func parseURL(raw string) (*url.URL, string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.Fragment != "" ||
		!strings.HasPrefix(u.EscapedPath(), "/") || u.String() != raw {
		return nil, "", errors.New("url must be an absolute https URL in normal form")
	}
	host, err := allowlist.CanonicalHost(u.Host)
	if err != nil {
		return nil, "", errors.New("url host refused")
	}
	return u, host, nil
}

// graphQLPath is the one path a fetch POST off the sigv4 host table goes to
// for gate: Railway's public API, /graphql/v2, for the gate railway, and
// /graphql for every other gate (docs/design/railway.md §8.3).
func graphQLPath(gate string) string {
	if gate == railway.Gate {
		return railway.GraphQLPath
	}
	return "/graphql"
}

// checkPolicy returns a non-zero status, a refusal code and a reason when the
// fetch is refused (docs/ARCHITECTURE.md "Gate and read-through fetch"), and
// for a fetch POST the lowercase hex SHA-256 of its query.
func checkPolicy(req request, u *url.URL, host string, cred store.Credential, gateID string, g config.Gate) (string, int, string, string) {
	target := u.RequestURI()
	queryHash := ""
	gqlPath := graphQLPath(gateID)
	switch {
	// The gate googleworkspace makes two lookups, one with a fixed query, so
	// each is checked as a whole URL.
	case gateID == workspace.Gate:
		if len(req.body) > 0 || !workspace.Lookup(req.method, u) {
			return "", http.StatusForbidden, "fetch_path_refused", "a fetch for the gate googleworkspace is the GET of one Drive file with supportsAllDrives=true or of one Calendar event"
		}
	case req.method == http.MethodGet:
		if len(req.body) > 0 {
			return "", http.StatusBadRequest, "", "a fetch GET carries no body"
		}
		// D116: the globs match the path alone, so a query would pass unchecked.
		// Azure's API needs api-version, so the gate azure's lookups are checked
		// whole, query included.
		if gateID == azure.Gate {
			if u.Host != azure.ARMHost || !azure.FetchAllowed(u.EscapedPath(), u.RawQuery) {
				return "", http.StatusForbidden, "fetch_path_refused", "the gate azure reads a subscription, a role definition or a resource group's resources, with one api-version"
			}
		} else if u.RawQuery != "" || u.ForceQuery {
			return "", http.StatusForbidden, "fetch_path_refused", "a fetch GET URL carries no query string"
		}
		// Deny-rule matching also catches /graphql.json and other suffixes (D31).
		anyPath := []allowlist.Rule{{Host: host, Methods: []string{"*"}, Path: "/**"}}
		graphQL := []allowlist.Rule{{Host: host, Methods: []string{"*"}, Path: "/graphql"}, {Host: host, Methods: []string{"*"}, Path: gqlPath}}
		if !allowlist.Match(allowlist.Request{Method: req.method, Host: host, Path: target}, anyPath, graphQL).Allowed {
			return "", http.StatusForbidden, "fetch_path_refused", "fetch GET to " + gqlPath + " is refused"
		}
		var fetchPaths []allowlist.Rule
		for _, p := range g.FetchPaths {
			fetchPaths = append(fetchPaths, allowlist.Rule{Host: host, Methods: []string{http.MethodGet}, Path: p})
		}
		if !allowlist.Match(allowlist.Request{Method: req.method, Host: host, Path: target}, fetchPaths, nil).Allowed {
			return "", http.StatusForbidden, "fetch_path_refused", "path is not in the gate's fetch paths"
		}
	case req.method == http.MethodPost:
		if gateID == route.Gate {
			return "", http.StatusForbidden, "fetch_path_refused", "the generic gate makes GET lookups only"
		}
		if u.RawQuery != "" || u.ForceQuery {
			return "", http.StatusForbidden, "fetch_path_refused", "a fetch POST URL carries no query string"
		}
		graphQL := []allowlist.Rule{{Host: host, Methods: []string{http.MethodPost}, Path: gqlPath}}
		if !allowlist.Match(allowlist.Request{Method: req.method, Host: host, Path: target}, graphQL, nil).Allowed {
			return "", http.StatusForbidden, "fetch_path_refused", "a fetch POST goes only to " + gqlPath
		}
		query, err := graphQLQuery(req.body)
		if err != nil {
			return "", http.StatusBadRequest, "", err.Error()
		}
		sum := sha256.Sum256([]byte(query))
		queryHash = hex.EncodeToString(sum[:])
		if !g.AllowsFetchQuery(queryHash) {
			return "", http.StatusForbidden, "fetch_query_refused", "query is not in the gate's fetch queries"
		}
	default:
		return "", http.StatusForbidden, "fetch_path_refused", "method must be GET or POST"
	}
	d := allowlist.Match(allowlist.Request{Method: req.method, Host: host, Path: target}, cred.Allow, cred.Deny)
	if !d.Allowed {
		return "", http.StatusForbidden, "allowlist_refused", "credential allowlist refuses the request: " + d.Reason
	}
	return queryHash, 0, "", ""
}

// checkSlack returns a non-zero status, a refusal code and a reason when a
// fetch of the gate slack is refused. The gate's lookups take arguments, so
// they are a closed list of URLs (slack.IsLookup) in place of fetch paths,
// which match the path alone (amends D116).
func checkSlack(req request, u *url.URL, host string, cred store.Credential) (int, string, string) {
	if req.method != http.MethodGet {
		return http.StatusForbidden, "fetch_path_refused", "the gate slack makes GET lookups only"
	}
	if len(req.body) > 0 {
		return http.StatusBadRequest, "", "a fetch GET carries no body"
	}
	if !slack.IsLookup(u) {
		return http.StatusForbidden, "fetch_path_refused", "the URL is not one of the gate slack's lookups"
	}
	d := allowlist.Match(allowlist.Request{Method: req.method, Host: host, Path: u.RequestURI()}, cred.Allow, cred.Deny)
	if !d.Allowed {
		return http.StatusForbidden, "allowlist_refused", "credential allowlist refuses the request: " + d.Reason
	}
	return 0, "", ""
}

// checkAWS returns what a fetch to a host of the sigv4 host table names, or a
// non-zero status, a refusal code and a reason when it is refused
// (docs/design/aws-proxy.md §9). The shape follows the host's row, and each
// names its service model: an operation fetch, POST / to a query or json host;
// a GET whose path matches the gate's paths for a rest-json service model; or
// an S3 GET whose query is one subresource of the gate's list, with no object
// key but for acl. The floor (sigv4.CheckFetchOperation, CheckFetchSubresource)
// is checked again here, whatever the configuration says.
func checkAWS(req request, u *url.URL, host string, row sigv4.Row, cred store.Credential, g config.Gate) (awsShape, int, string, string) {
	// The signer signs the URL's own host, which must be the table's.
	if u.Host != strings.TrimSuffix(host, ":443") {
		return awsShape{}, http.StatusBadRequest, "", "an AWS fetch URL must name its host in lowercase with no port"
	}
	hasQuery := u.RawQuery != "" || u.ForceQuery
	var shape awsShape
	switch row.Protocol {
	case sigv4.ProtocolQuery, sigv4.ProtocolJSON:
		if req.method != http.MethodPost {
			return awsShape{}, http.StatusForbidden, "fetch_path_refused", "a fetch to a query or json protocol host must be a POST, an operation fetch"
		}
		if u.EscapedPath() != "/" || hasQuery {
			return awsShape{}, http.StatusForbidden, "fetch_path_refused", "an operation fetch goes to / with no query string"
		}
		var op string
		var err error
		if row.Protocol == sigv4.ProtocolQuery {
			op, err = formAction(req.body, row.APIVersion)
		} else {
			op, err = jsonOperation(req.amzTarget, req.body, row.TargetPrefix)
		}
		if err != nil {
			return awsShape{}, http.StatusBadRequest, "", err.Error()
		}
		shape.operation = row.ServiceModel + ":" + op
		if !g.AllowsFetchOperation(shape.operation) || sigv4.CheckFetchOperation(shape.operation) != nil {
			return awsShape{}, http.StatusForbidden, "fetch_query_refused", "operation is not in the gate's fetch operations"
		}
	case sigv4.ProtocolRestJSON, sigv4.ProtocolRestXML:
		if req.method != http.MethodGet {
			return awsShape{}, http.StatusForbidden, "fetch_path_refused", "a fetch to a rest-json or rest-xml host must be a GET"
		}
		if len(req.body) > 0 {
			return awsShape{}, http.StatusBadRequest, "", "a fetch GET carries no body"
		}
		if row.Protocol == sigv4.ProtocolRestJSON {
			// D116: the globs match the path alone.
			if hasQuery {
				return awsShape{}, http.StatusForbidden, "fetch_path_refused", "a fetch GET URL carries no query string"
			}
			var fetchPaths []allowlist.Rule
			for _, p := range g.FetchPaths {
				if model, glob, _ := strings.Cut(p, ":"); model == row.ServiceModel {
					fetchPaths = append(fetchPaths, allowlist.Rule{Host: host, Methods: []string{http.MethodGet}, Path: glob})
				}
			}
			if !allowlist.Match(allowlist.Request{Method: req.method, Host: host, Path: u.EscapedPath()}, fetchPaths, nil).Allowed {
				return awsShape{}, http.StatusForbidden, "fetch_path_refused", "path is not in the gate's fetch paths for " + row.ServiceModel
			}
			break
		}
		// Amends D116 for this shape alone: the whole query is one key of a
		// closed list.
		if !slices.Contains(g.FetchSubresources, u.RawQuery) || sigv4.CheckFetchSubresource(u.RawQuery) != nil {
			return awsShape{}, http.StatusForbidden, "fetch_path_refused", "an S3 fetch GET URL's query must be one subresource of the gate's fetch subresources"
		}
		bucket, key, _ := sigv4.BucketAndKey(u)
		if bucket == "" || key != "" && !sigv4.SubresourceTakesKey(u.RawQuery) {
			return awsShape{}, http.StatusForbidden, "fetch_path_refused", "an S3 fetch GET must name a bucket, and an object key only for acl"
		}
		if sigv4.ReservedBucket(u.Host, u.EscapedPath()) {
			return awsShape{}, http.StatusForbidden, "fetch_path_refused", "the bucket name ends with a suffix S3 reserves for another kind of resource"
		}
		shape.subresource = u.RawQuery
	default:
		return awsShape{}, http.StatusForbidden, "fetch_path_refused", "the host's protocol has no fetch shape"
	}
	if sigv4.CheckTarget(u) != nil {
		return awsShape{}, http.StatusBadRequest, "", "the URL has no single canonical form to sign"
	}
	d := allowlist.Match(allowlist.Request{Method: req.method, Host: host, Path: u.RequestURI()}, cred.Allow, cred.Deny)
	if !d.Allowed {
		return awsShape{}, http.StatusForbidden, "allowlist_refused", "credential allowlist refuses the request: " + d.Reason
	}
	return shape, 0, "", ""
}

// formAction returns the Action of a Query protocol form body that is strict
// (docs/design/aws-proxy.md §9): "&"-separated name=value pairs whose names
// hold only the unreserved characters A-Z a-z 0-9 - . _ ~, raw, and whose
// values hold those and %XX escapes, so no raw "+"; each name once, in any
// case; exactly one Action and one Version equal to version. Other parameters
// are free. A name takes no escape: one that decodes outside ASCII, to a
// control character or a space, such as Act%C4%B1on, could fold to Action
// where a server compares names as Unicode.
func formAction(body []byte, version string) (string, error) {
	errForm := errors.New("body is not a strict form with one Action and the host's Version")
	if len(body) == 0 {
		return "", errForm
	}
	seen := map[string]bool{}
	var action string
	var hasVersion bool
	for _, pair := range strings.Split(string(body), "&") {
		n, v, ok := strings.Cut(pair, "=")
		if !ok {
			return "", errForm
		}
		value, err := formUnescape(v)
		if err != nil || !unreservedName(n) || seen[strings.ToLower(n)] {
			return "", errForm
		}
		seen[strings.ToLower(n)] = true
		switch n {
		case "Action":
			action = value
		case "Version":
			hasVersion = value == version
		}
	}
	if action == "" || !hasVersion {
		return "", errForm
	}
	return action, nil
}

// formUnescape decodes s, a form value, which may hold only the unreserved
// characters and %XX escapes.
func formUnescape(s string) (string, error) {
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case unreserved(c):
		case c == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]):
			i += 2
		default:
			return "", errors.New("a form value holds a byte that is neither unreserved nor a %XX escape")
		}
	}
	return url.PathUnescape(s)
}

// unreservedName reports whether s, a form name, is non-empty and holds only
// raw unreserved characters.
func unreservedName(s string) bool {
	for i := 0; i < len(s); i++ {
		if !unreserved(s[i]) {
			return false
		}
	}
	return s != ""
}

func unreserved(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~'
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// jsonOperation returns the operation x_amz_target names, which must be
// {target prefix}.{Operation} for the host's row, after checking that body is
// a strict JSON object (D40's decoder). Its members are free.
func jsonOperation(target string, body []byte, prefix string) (string, error) {
	op, ok := strings.CutPrefix(target, prefix+".")
	if !ok || op == "" {
		return "", errors.New("x_amz_target is not {target prefix}.{Operation} for the host")
	}
	v, err := decodeStrict(body)
	if err != nil {
		return "", errors.New("body is not strict JSON")
	}
	if _, ok := v.(jsonObject); !ok {
		return "", errors.New("body is not a JSON object")
	}
	return op, nil
}

// graphQLQuery returns the query of a GraphQL request body: a JSON object with
// exactly the case-sensitive keys query (string, required), variables (object
// or null) and operationName (string or null), decoded strictly (D40).
func graphQLQuery(body []byte) (string, error) {
	v, err := decodeStrict(body)
	if err != nil {
		return "", errors.New("body is not strict JSON")
	}
	obj, ok := v.(jsonObject)
	if !ok {
		return "", errors.New("body is not a JSON object")
	}
	for key, val := range obj {
		switch key {
		case "query":
		case "variables":
			_, isObject := val.(jsonObject)
			_, isNull := val.(jsonNull)
			if !isObject && !isNull {
				return "", errors.New("body variables is not an object")
			}
		case "operationName":
			_, isString := val.(jsonString)
			_, isNull := val.(jsonNull)
			if !isString && !isNull {
				return "", errors.New("body operationName is not a string")
			}
		default:
			return "", errors.New("body has a key other than query, variables and operationName")
		}
	}
	q, ok := obj["query"].(jsonString)
	if !ok {
		return "", errors.New("body has no string query")
	}
	return string(q), nil
}

// roundTrip sends one upstream request with secret attached and returns
// the scrubbed result, or a non-zero status and a message on failure. aws is
// the row of the sigv4 host table for the URL's host, nil off the table: it
// sets the content type and X-Amz-Target, and on the rows the mint guard
// checks, an answer that is partial or carries a new credential is withheld
// (docs/design/aws-proxy.md §8). rootSecrets, the members of the root an
// access token was exchanged from, are scrubbed too.
func (h *Handler) roundTrip(ctx context.Context, req request, u *url.URL, aws *sigv4.Row, inj store.Injection, secret []byte, rootSecrets [][]byte) (response, int, string, string) {
	ctx, cancel := vault.WithSuspendTimeout(ctx, h.clock, h.cfg.Timeout)
	defer cancel()
	var body io.Reader
	if len(req.body) > 0 {
		body = bytes.NewReader(req.body)
	}
	out, err := http.NewRequestWithContext(ctx, req.method, req.url, body)
	if err != nil || out.URL.RequestURI() != u.RequestURI() {
		return response{}, http.StatusBadRequest, "url cannot be reproduced exactly", ""
	}
	out.Header = http.Header{"User-Agent": {userAgent}}
	switch {
	case aws == nil && req.method == http.MethodPost:
		out.Header.Set("Content-Type", "application/json")
	case aws != nil && aws.Protocol == sigv4.ProtocolQuery:
		out.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	case aws != nil && aws.Protocol == sigv4.ProtocolJSON:
		out.Header.Set("Content-Type", "application/x-amz-json-"+aws.JSONVersion)
		out.Header.Set("X-Amz-Target", req.amzTarget)
	}
	// Inject signs it with every other header.
	if req.expectedOwner != "" {
		out.Header.Set("X-Amz-Expected-Bucket-Owner", req.expectedOwner)
	}
	signature, err := proxy.Inject(out, inj, secret, h.cfg.Now())
	if err != nil {
		return response{}, http.StatusServiceUnavailable, "injection failed", ""
	}
	forms, spec := proxy.WireSpec(inj, secret, signature)
	if len(rootSecrets) > 0 {
		spec.Seeds = append(spec.Seeds, rootSecrets...)
		forms = append(forms, rootSecrets...)
	}
	defer func() {
		for _, f := range forms {
			clear(f)
		}
	}()
	red, releaseRed, err := h.redactors.Compile(ctx, spec, []byte(proxy.Redacted))
	if err != nil {
		return response{}, http.StatusServiceUnavailable, "the proxy process holds as many active secret redactors as it may at once; send the request again in a minute", err.Error()
	}
	defer releaseRed()
	resp, err := h.upstream.Do(out)
	if err != nil {
		return response{}, http.StatusBadGateway, "upstream request failed", upstreamError(err, red)
	}
	defer resp.Body.Close()
	// The mint guard reads only whole answers (C64).
	guarded := aws != nil && aws.MintGuarded()
	if guarded && (resp.StatusCode == http.StatusPartialContent || len(resp.Header.Values("Content-Range")) > 0) {
		return response{}, http.StatusBadGateway, "upstream answer withheld", "mint guard: partial answer, upstream status " + strconv.Itoa(resp.StatusCode)
	}
	// D84: the transport decodes only the gzip it asked for; anything still
	// encoded would pass the scrub unread.
	if len(resp.Header.Values("Content-Encoding")) > 0 {
		return response{}, http.StatusBadGateway, "upstream response has a content encoding the proxy process cannot scrub", ""
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, h.cfg.MaxResponseBytes+1))
	if err != nil {
		return response{}, http.StatusBadGateway, "upstream request failed", upstreamError(err, red)
	}
	if int64(len(data)) > h.cfg.MaxResponseBytes {
		return response{}, http.StatusBadGateway, "upstream response too large", ""
	}
	if guarded {
		if m := sigv4.MintMarker(data); m != "" {
			clear(data)
			return response{}, http.StatusBadGateway, "upstream answer withheld", "mint guard: marker " + m
		}
	}
	if inj.Scheme == store.SchemeAzureOAuth {
		if m := azure.MintMember(data); m != "" {
			clear(data)
			return response{}, http.StatusBadGateway, "upstream answer withheld", "mint guard: member " + m
		}
	}
	return response{
		Status:  resp.StatusCode,
		Headers: filterHeaders(resp.Header, red),
		BodyB64: base64.RawURLEncoding.EncodeToString(red.RedactBytes(data)),
	}, 0, "", ""
}

// filterHeaders keeps the response header names in responseHeaders, joins
// repeated fields with ", " and scrubs every match from red in every value.
func filterHeaders(h http.Header, red *redact.Redactor) map[string]string {
	out := map[string]string{}
	for _, name := range responseHeaders {
		vals := h.Values(name)
		if len(vals) == 0 {
			continue
		}
		out[name] = red.RedactString(strings.Join(vals, ", "))
	}
	return out
}

// upstreamError describes a transport error without the URL it carries.
func upstreamError(err error, red *redact.Redactor) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	return red.RedactString(err.Error())
}

func (h *Handler) logLine(ctx context.Context, l logLine, status int, reason string) {
	attrs := []slog.Attr{
		slog.String("gate", l.gate), slog.String("credential", l.credential),
		slog.String("method", l.method), slog.String("host", l.host), slog.String("path", l.path),
		slog.Int("status", status),
	}
	if reason != "" {
		attrs = append(attrs, slog.String("reason", reason))
	}
	h.log.LogAttrs(ctx, slog.LevelInfo, "fetch", attrs...)
}

// fail logs and answers an error. msg goes to the caller and the log; detail
// goes only to the log.
func (h *Handler) fail(w http.ResponseWriter, l logLine, status int, msg, detail string) {
	h.failCode(w, l, status, "", msg, detail)
}

// failCode logs and answers an error with an optional machine code for the
// authenticated gate process.
func (h *Handler) failCode(w http.ResponseWriter, l logLine, status int, code, msg, detail string) {
	reason := msg
	if detail != "" {
		reason = detail
	}
	h.logLine(context.Background(), l, status, reason)
	body, err := json.Marshal(errorBody{Error: msg, Code: code})
	if err != nil {
		status, body = http.StatusInternalServerError, []byte(`{"error":"internal error"}`)
	}
	writeJSON(w, status, body)
}

type errorBody struct {
	Error string `json:"error"`
	Code  string `json:"code,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	w.Write(append(body, '\n'))
}
