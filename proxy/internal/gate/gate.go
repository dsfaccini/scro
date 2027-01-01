// Package gate is the proxy process's client for the gate process: the
// authorize call (docs/seam.md §1, docs/formats.md "Request hash") and the
// relay (§5).
//
// Every failure is an error. The caller denies the request on any error and never
// attaches a credential.
package gate

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/dsfaccini/scro/proxy/internal/azure"
	"github.com/dsfaccini/scro/proxy/internal/cloudflare"
	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/fly"
	"github.com/dsfaccini/scro/proxy/internal/hetzner"
	"github.com/dsfaccini/scro/proxy/internal/mcp"
	"github.com/dsfaccini/scro/proxy/internal/npm"
	"github.com/dsfaccini/scro/proxy/internal/polar"
	"github.com/dsfaccini/scro/proxy/internal/railway"
	"github.com/dsfaccini/scro/proxy/internal/requests"
	"github.com/dsfaccini/scro/proxy/internal/sigv4"
	"github.com/dsfaccini/scro/proxy/internal/slack"
	"github.com/dsfaccini/scro/proxy/internal/ssbroker"
	"github.com/dsfaccini/scro/proxy/internal/uds"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/workspace"
)

// BodyPreviewLimit is how many leading body bytes the authorize call carries
// by default, on every gate but github, azure and ssbroker.
const BodyPreviewLimit = 64 << 10

// GitHubBodyPreviewLimit is the github gate's default preview. It holds
// GitHub's longest text bodies whole, such as a release's 125,000 characters
// of notes even with every character JSON-escaped to 6 bytes, since the gate
// refuses a cut body but on git and release asset uploads.
const GitHubBodyPreviewLimit = 1 << 20

// AzureBodyPreviewLimit is the azure gate's default preview. It holds the ARM
// template of most deployments whole; the gate refuses a cut one, which could
// hide a resource.
const AzureBodyPreviewLimit = 1 << 20

// SSBrokerBodyPreviewLimit is the ssbroker gate's default preview. A peer
// directory holds about 5 KiB of post-quantum public keys per machine; the
// gate refuses a cut one, which could hide a machine.
const SSBrokerBodyPreviewLimit = 1 << 20

// MinBodyPreviewLimit is the smallest configurable request-body preview cap
// (4 KiB): minBodyPreviewLimit in gate/packages/core.
const MinBodyPreviewLimit = config.MinBodyPreviewLimit

// MaxBodyPreviewLimit is the largest configurable request-body preview cap
// (4 MiB): maxBodyPreviewLimit in gate/packages/core.
const MaxBodyPreviewLimit = config.MaxBodyPreviewLimit

// PreviewLimits configures the request-body preview cap for authorize calls.
// Default overrides the 64 KiB base default (github and azure keep at least
// 1 MiB unless overridden in PerGate); PerGate overrides one gate explicitly.
type PreviewLimits struct {
	Default int
	PerGate map[string]int
}

// ValidatePreviewLimit reports whether n is within [MinBodyPreviewLimit, MaxBodyPreviewLimit].
func ValidatePreviewLimit(n int) error {
	if n < MinBodyPreviewLimit || n > MaxBodyPreviewLimit {
		return fmt.Errorf("body preview limit %d must be between %d and %d bytes", n, MinBodyPreviewLimit, MaxBodyPreviewLimit)
	}
	return nil
}

// Validate checks every configured limit in p. Zero values mean unset.
func (p PreviewLimits) Validate() error {
	if p.Default != 0 {
		if err := ValidatePreviewLimit(p.Default); err != nil {
			return err
		}
	}
	for id, n := range p.PerGate {
		if n == 0 {
			continue
		}
		if err := ValidatePreviewLimit(n); err != nil {
			return fmt.Errorf("gate %s: %w", id, err)
		}
	}
	return nil
}

// Clone returns a copy of p with its PerGate map cloned.
func (p PreviewLimits) Clone() PreviewLimits {
	return PreviewLimits{Default: p.Default, PerGate: maps.Clone(p.PerGate)}
}

// Overrides are the keys, "default" or a gate id on gates, whose own setting
// moves the preview cap away from its built-in value.
func (p PreviewLimits) Overrides(gates []string) map[string]bool {
	out := map[string]bool{}
	if p.Default != 0 && p.Default != BodyPreviewLimit {
		out["default"] = true
	}
	for _, id := range gates {
		if n := p.PerGate[id]; n != 0 && n != (PreviewLimits{}).Limit(id) {
			out[id] = true
		}
	}
	return out
}

// Limit returns the effective preview cap in bytes for gate under p:
// resolveBodyPreviewLimit in gate/packages/core.
func (p PreviewLimits) Limit(gate string) int {
	if n := p.PerGate[gate]; n > 0 {
		return n
	}
	base := BodyPreviewLimit
	if p.Default > 0 {
		base = p.Default
	}
	switch gate {
	case "github":
		if base < GitHubBodyPreviewLimit {
			return GitHubBodyPreviewLimit
		}
		return base
	case azure.Gate:
		if base < AzureBodyPreviewLimit {
			return AzureBodyPreviewLimit
		}
		return base
	case ssbroker.Gate:
		if base < SSBrokerBodyPreviewLimit {
			return SSBrokerBodyPreviewLimit
		}
		return base
	}
	return base
}

// FormatPreviewLimit formats a byte limit for refusal messages ("64 KiB",
// "1 MiB", or "<N> bytes"), matching formatBodyPreviewLimit in gate/packages/core.
func FormatPreviewLimit(bytes int) string {
	switch {
	case bytes%(1<<20) == 0:
		return fmt.Sprintf("%d MiB", bytes/(1<<20))
	case bytes%(1<<10) == 0:
		return fmt.Sprintf("%d KiB", bytes/(1<<10))
	default:
		return fmt.Sprintf("%d bytes", bytes)
	}
}

// PreviewLimitsFromConfig builds PreviewLimits from proxy config settings.
func PreviewLimitsFromConfig(defaultLimit int, gates map[string]config.Gate) PreviewLimits {
	var perGate map[string]int
	for id, g := range gates {
		if g.BodyPreviewLimit > 0 {
			if perGate == nil {
				perGate = map[string]int{}
			}
			perGate[id] = g.BodyPreviewLimit
		}
	}
	return PreviewLimits{Default: defaultLimit, PerGate: perGate}
}

// PreviewLimit is the built-in default preview cap for gate:
// bodyPreviewLimitOf in gate/packages/core.
func PreviewLimit(gate string) int {
	return PreviewLimits{}.Limit(gate)
}

// maxResponseBytes bounds the authorize response; a deny body is relayed to the agent.
const maxResponseBytes = 1 << 20

// DefaultWorkspaceID is the solo-mode workspace identifier when unset.
const DefaultWorkspaceID = "default"

// Actor carries optional proxy-verified caller identity metadata forwarded to
// the gate process. Excluded from request_hash and omitted on wire when nil.
type Actor struct {
	PrincipalID string   `json:"principal_id,omitempty"`
	Subject     string   `json:"subject,omitempty"`
	Issuer      string   `json:"issuer,omitempty"`
	Groups      []string `json:"groups,omitempty"`
	AuthMethod  string   `json:"auth_method,omitempty"`
}

// ValidateWorkspaceID checks an optional workspace_id wire value. Empty is valid.
func ValidateWorkspaceID(id string) error {
	if id == "" {
		return nil
	}
	if len(id) > 64 {
		return errors.New("workspace_id exceeds 64 bytes")
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-'
		if !ok {
			return fmt.Errorf("workspace_id contains invalid byte %q", c)
		}
	}
	return nil
}

func hasDisallowedActorRune(s string) bool {
	if !utf8.ValidString(s) {
		return true
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) ||
			unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) ||
			unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) ||
			unicode.Is(unicode.Cs, r) {
			return true
		}
	}
	return false
}

// Validate checks optional Actor fields against strict length and character bounds.
func (a *Actor) Validate() error {
	if a == nil {
		return nil
	}
	if a.PrincipalID != "" {
		if len(a.PrincipalID) > 128 {
			return errors.New("actor.principal_id exceeds 128 bytes")
		}
		for i := 0; i < len(a.PrincipalID); i++ {
			c := a.PrincipalID[i]
			ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
				c == '.' || c == '_' || c == ':' || c == '@' || c == '+' || c == '-'
			if !ok {
				return fmt.Errorf("actor.principal_id contains invalid byte %q", c)
			}
		}
	}
	for name, val := range map[string]string{
		"actor.subject":     a.Subject,
		"actor.issuer":      a.Issuer,
		"actor.auth_method": a.AuthMethod,
	} {
		if len(val) > 256 {
			return fmt.Errorf("%s exceeds 256 bytes", name)
		}
		if hasDisallowedActorRune(val) {
			return fmt.Errorf("%s contains invalid UTF-8 or disallowed control/invisible character", name)
		}
	}
	if len(a.Groups) > 64 {
		return errors.New("actor.groups exceeds 64 entries")
	}
	for _, g := range a.Groups {
		if g == "" || len(g) > 128 {
			return errors.New("actor.groups entry must be 1 to 128 bytes")
		}
		if hasDisallowedActorRune(g) {
			return errors.New("actor.groups entry contains invalid UTF-8 or disallowed control/invisible character")
		}
	}
	return nil
}

// Request is one request the proxy is about to send upstream.
type Request struct {
	RequestID string
	// Gate is the gate id the candidates share; the gate process routes on it.
	Gate    string
	AgentID string
	// InstanceID is the proxy-verified immutable instance identity under
	// AgentID (jwt:<trust_id>:<key>, docs/design/jwt-trust.md §3); empty for
	// capability tokens from token.mint.
	InstanceID string
	// WorkspaceID is the optional logical workspace id (defaults to "default"
	// when omitted). Excluded from request_hash and omitted on wire when empty.
	WorkspaceID string
	// Actor carries optional proxy-verified caller identity metadata.
	// Excluded from request_hash and omitted on wire when nil.
	Actor *Actor
	// DisplayHint is sanitized untrusted display text (WAG nickname,
	// sandbox_name, or local session label); never matched by policy rules.
	DisplayHint string
	// AgentAddr is the capability-token connection's peer IP, unmapped, no
	// port (D114).
	AgentAddr string
	// CredentialIDs are the candidate credentials, sorted, at least one;
	// several only when they form one credential group (D106).
	CredentialIDs []string
	// CredentialStamps maps each candidate to its credential stamp
	// (store.Credential.Stamp), taken from the record the proxy opens if the
	// gate picks it.
	CredentialStamps map[string]string
	Method           string
	// URL is the exact upstream URL, https://{host}{request-target}.
	URL string
	// Headers holds the forwarded headers and the gate's declared headers,
	// lowercase name to value.
	Headers map[string]string
	// Body is the full buffered request body; nil on a stream route.
	Body []byte
	// BodyPreview replaces the leading-byte preview when non-nil (used by
	// Gate: "mcp" for structurally trimmed JSON-RPC previews <= limit).
	BodyPreview []byte
	// BodyPreviewLimit pins the preview cap in bytes snapshotted by the caller
	// (e.g. MCP preview preparation and stdio framing) so a concurrent SIGHUP
	// reload cannot change the limit between preparation and Authorize. Zero
	// uses Client.PreviewLimit(Gate).
	BodyPreviewLimit int
	// BodyStreamed marks a call on a stream route (internal/streamroute): the
	// proxy process asks before it reads the body and streams it upstream on
	// allow, so the call carries no body and no body SHA-256, and the
	// request hash takes StreamedBodySHA256 in its place.
	BodyStreamed bool
	// SigV4 is the row of the sigv4 host table for the URL's host, nil for a
	// host off the table. The call carries its Signing, and a deny must take
	// its protocol's shape (checkAWSDeny).
	SigV4 *sigv4.Row
	// AskRule is the formatted ask rule that matched when Gate is "route";
	// empty for every other call.
	AskRule string
	// MCPSchemaSHA256 is the passively observed canonical inputSchema SHA-256
	// for a tools/call on Gate: "mcp"; excluded from request_hash.
	MCPSchemaSHA256 string
	// MCPTrimmedFields lists the string leaves trimmed out of BodyPreview on
	// Gate: "mcp"; excluded from request_hash (body_sha256 commits to raw Body).
	MCPTrimmedFields []mcp.TrimmedField
	// GoogleAccount is the account the candidate of the gate googleworkspace
	// signed in as; "" for every other call and when the candidates' accounts
	// differ. It is excluded from request_hash.
	GoogleAccount string
	// Mail is the mail preview of a call of the gate googleworkspace that
	// carries a message, nil for every other call. It takes the place of the
	// body preview; body_sha256 still covers the whole body. It is excluded
	// from request_hash.
	Mail *workspace.Mail
	// HoldMillis overrides the gate's inline proxy hold duration in ms when
	// non-nil (clamped on the gate to [0 .. module.holdMillis]). Excluded from
	// request_hash and request records.
	HoldMillis *int
	// ReplyTimeoutMillis overrides the approval's Ask agent reply timeout in ms
	// when non-nil (clamped on the gate to [0 .. orgMaxReplyTimeout]). Excluded
	// from request_hash and request records.
	ReplyTimeoutMillis *int
	// AgentNote is an optional untrusted creation-time note or staged ntk_...
	// token for the gate UI only. Excluded from request_hash and request
	// records so agent text never reaches the vault page.
	AgentNote string
}

// Decision is the gate's answer. An allow names the candidate to attach;
// a deny carries the response the agent gets.
type Decision struct {
	Allow        bool
	CredentialID string
	Status       int
	ContentType  string
	Body         []byte
	// PendingApproval is a deny's pending_approval: a pending approval names
	// this call. The proxy process reads it only to order its request table.
	PendingApproval bool
	// CreatedIDPath is an allow's created_id_path: where the service's answer
	// holds the id of what this create makes. The proxy process then reports
	// that id (ReportCreateOutcome). Empty on any other call.
	CreatedIDPath []string
}

// Recorder keeps the request record of each authorize call, for the vault
// page (docs/seam.md §5); *requests.Table implements it. Held comes as the
// call goes out, Answered once it returns, with what it returned.
type Recorder interface {
	Held(requests.Record)
	Answered(requestID string, o requests.Outcome) error
}

// Client calls the gate process. It is safe for concurrent use.
type Client struct {
	endpoint string
	secret   config.Secret
	timeout  time.Duration
	clock    vault.Clock
	http     *http.Client
	records  Recorder
	// bodyKey keys each record's body HMAC.
	bodyKey []byte
	// limits holds the effective configurable preview limits; nil means defaults.
	limits atomic.Pointer[PreviewLimits]
}

// SetPreviewLimits replaces the client's configurable body preview limits
// atomically after validating them.
func (c *Client) SetPreviewLimits(limits PreviewLimits) error {
	if err := limits.Validate(); err != nil {
		return err
	}
	copied := limits.Clone()
	c.limits.Store(&copied)
	return nil
}

// PreviewLimit returns the client's effective body preview cap for gate.
func (c *Client) PreviewLimit(gate string) int {
	if c != nil {
		if p := c.limits.Load(); p != nil {
			return p.Limit(gate)
		}
	}
	return PreviewLimit(gate)
}

// GateIdleTimeout is how long a connection to the gate process may sit idle
// before the proxy process closes it. It stays below the gate's keep-alive
// timeout (gate/apps/web/src/server.ts): a call sent on a connection the gate
// is closing is reset, the transport does not resend a POST, and the request
// gets a 503.
const GateIdleTimeout = 2 * time.Second

// GateTransport returns a transport for TCP calls to the gate process.
func GateTransport() *http.Transport {
	return &http.Transport{IdleConnTimeout: GateIdleTimeout}
}

// GateTransportFor returns a transport for calls to the gate process p. When
// p.UnixSocket is set, it dials only that Unix domain socket with zero TCP
// fallback, validating directory mode/owner, socket type/mode/owner, and peer
// EUID on every connection.
func GateTransportFor(p config.GateProcess) *http.Transport {
	if p.UnixSocket != "" {
		sockPath := p.UnixSocket
		return &http.Transport{
			IdleConnTimeout: GateIdleTimeout,
			Proxy:           nil,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return uds.DialContext(ctx, sockPath)
			},
		}
	}
	return GateTransport()
}

// New returns a client for the gate process p. timeout bounds each call. hc
// carries the transport; nil uses GateTransportFor(p), which ignores proxy
// environment variables and dials only p.UnixSocket when set. records keeps
// each call's request record; nil keeps none. The client never follows a
// redirect.
func New(p config.GateProcess, timeout time.Duration, hc *http.Client, records Recorder) *Client {
	var c http.Client
	if hc != nil {
		c = *hc
	} else {
		c.Transport = GateTransportFor(p)
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	u := *p.URL
	u.Path += "/v1/authorize"
	u.RawPath = ""
	return &Client{endpoint: u.String(), secret: p.SeamSecret, timeout: timeout, http: &c, records: records, bodyKey: BodyKey(p.SeamSecret.Reveal())}
}

type wireRequest struct {
	RequestID     string   `json:"request_id"`
	Gate          string   `json:"gate"`
	AgentID       string   `json:"agent_id"`
	InstanceID    string   `json:"instance_id,omitempty"`
	WorkspaceID   string   `json:"workspace_id,omitempty"`
	Actor         *Actor   `json:"actor,omitempty"`
	DisplayHint   string   `json:"display_hint,omitempty"`
	AgentAddr     string   `json:"agent_addr"`
	CredentialIDs []string `json:"credential_ids"`
	// CredentialStamps is not part of request_hash: it never goes upstream.
	CredentialStamps map[string]string `json:"credential_stamps"`
	Method           string            `json:"method"`
	URL              string            `json:"url"`
	Headers          map[string]string `json:"headers"`
	BodyB64          string            `json:"body_b64"`
	BodyTruncated    bool              `json:"body_truncated"`
	BodySHA256       string            `json:"body_sha256"`
	BodyStreamed     bool              `json:"body_streamed"`
	// BodyPreviewLimit is the effective preview cap in bytes when configured
	// away from the gate's built-in default; omitted at the default. Not part
	// of request_hash.
	BodyPreviewLimit int `json:"body_preview_limit,omitempty"`
	// Signing is null off the sigv4 host table.
	Signing *sigv4.Signing `json:"signing"`
	// AskRule is omitted unless set by a credential's ask rule.
	AskRule string `json:"ask_rule,omitempty"`
	// MCPSchemaSHA256 is omitted unless observed for a tools/call on Gate: "mcp".
	MCPSchemaSHA256 string `json:"mcp_schema_sha256,omitempty"`
	// MCPTrimmedFields is omitted unless string leaves were trimmed on Gate: "mcp".
	MCPTrimmedFields []mcp.TrimmedField `json:"mcp_trimmed_fields,omitempty"`
	// GoogleAccount and Mail are omitted off the gate googleworkspace.
	GoogleAccount string          `json:"google_account,omitempty"`
	Mail          *workspace.Mail `json:"mail,omitempty"`
	// Per-request approval communication options; excluded from request_hash and request records.
	HoldMillis         *int   `json:"hold_millis,omitempty"`
	ReplyTimeoutMillis *int   `json:"reply_timeout_millis,omitempty"`
	AgentNote          string `json:"agent_note,omitempty"`
}

type wireResponse struct {
	Decision     string  `json:"decision"`
	CredentialID string  `json:"credential_id"`
	RequestHash  string  `json:"request_hash"`
	Status       int     `json:"status"`
	ContentType  string  `json:"content_type"`
	Body         *string `json:"body"`
	// CreatedIDPath is optional: a gate built before it sends none.
	CreatedIDPath []string `json:"created_id_path"`
}

// Authorize makes one authorize call. It returns an error for a call without a
// gate, a candidate or exactly one credential stamp per candidate, and for a
// timeout, a transport error, a non-200 status, a body that does not parse, an
// unknown decision, an allow whose credential_id is not one of
// r.CredentialIDs, an allow whose request hash differs from RequestHash over r
// and that credential_id, an allow that carries pending_approval, a deny
// without a boolean pending_approval, a deny whose status is neither 400 to
// 599 nor 200 in one of the deny shapes (checkDeny200), and, for a call on the
// sigv4 host table, a deny outside its protocol's shape (checkAWSDeny), for a
// call of the gates gcp and googleworkspace, a deny outside Google's shape
// (checkGoogleDeny), for
// a call of the gate cloudflare, a deny outside Cloudflare's envelope
// (checkCloudflareDeny), for a call of the gate railway, a deny outside the
// shape the Railway CLI prints on its route (checkRailwayDeny), for a call of
// the gate fly, a deny outside the shape flyctl prints on its route
// (checkFlyDeny), for a call of the gate hetzner, a deny outside Hetzner
// Cloud's v1 error envelope (checkHetznerDeny), for a call of the gate slack,
// a deny outside the Web API's error shape (checkSlackDeny), for a call of the
// gate polar, a deny outside Polar's error shape (checkPolarDeny), and for a
// call of the gate mcp, a deny outside the JSON-RPC 2.0 shapes (checkMCPDeny).
func (c *Client) Authorize(ctx context.Context, r Request) (d Decision, err error) {
	if r.Gate == "" {
		return Decision{}, errors.New("authorize call: no gate")
	}
	if len(r.CredentialIDs) == 0 {
		return Decision{}, errors.New("authorize call: no candidate credential")
	}
	if len(r.CredentialStamps) != len(r.CredentialIDs) || slices.ContainsFunc(r.CredentialIDs, func(id string) bool { return r.CredentialStamps[id] == "" }) {
		return Decision{}, errors.New("authorize call: not one credential stamp per candidate")
	}
	if r.BodyStreamed && len(r.Body) > 0 {
		return Decision{}, errors.New("authorize call: a streamed call carries no body")
	}
	if err := ValidateWorkspaceID(r.WorkspaceID); err != nil {
		return Decision{}, fmt.Errorf("authorize call: %w", err)
	}
	if err := r.Actor.Validate(); err != nil {
		return Decision{}, fmt.Errorf("authorize call: %w", err)
	}
	if r.Headers == nil {
		r.Headers = map[string]string{}
	}
	bodySHA := BodySHA256(r.Body)
	var limit int
	if r.BodyPreviewLimit != 0 {
		if err := ValidatePreviewLimit(r.BodyPreviewLimit); err != nil {
			return Decision{}, fmt.Errorf("authorize call: %w", err)
		}
		limit = r.BodyPreviewLimit
	} else {
		limit = c.PreviewLimit(r.Gate)
	}
	var wireLimit int
	if limit != PreviewLimit(r.Gate) {
		wireLimit = limit
	}
	var preview []byte
	var truncated bool
	if r.Mail != nil {
		truncated = true
	} else if r.BodyPreview != nil {
		if len(r.BodyPreview) > limit {
			return Decision{}, errors.New("authorize call: body preview exceeds limit")
		}
		preview = r.BodyPreview
		truncated = len(r.MCPTrimmedFields) > 0
	} else {
		preview = r.Body
		if len(preview) > limit {
			preview = preview[:limit]
		}
		truncated = len(r.Body) > limit
	}
	// hashedSHA is what request_hash and the body HMAC take for the body.
	wireSHA, hashedSHA := bodySHA, bodySHA
	if r.BodyStreamed {
		wireSHA, hashedSHA, truncated = "", StreamedBodySHA256, true
	}
	var signing *sigv4.Signing
	if r.SigV4 != nil {
		s := r.SigV4.Signing()
		signing = &s
	}
	payload, err := json.Marshal(wireRequest{
		RequestID:          r.RequestID,
		Gate:               r.Gate,
		AgentID:            r.AgentID,
		InstanceID:         r.InstanceID,
		WorkspaceID:        r.WorkspaceID,
		Actor:              r.Actor,
		DisplayHint:        r.DisplayHint,
		AgentAddr:          r.AgentAddr,
		CredentialIDs:      r.CredentialIDs,
		CredentialStamps:   r.CredentialStamps,
		Method:             r.Method,
		URL:                r.URL,
		Headers:            r.Headers,
		BodyB64:            base64.RawURLEncoding.EncodeToString(preview),
		BodyTruncated:      truncated,
		BodySHA256:         wireSHA,
		BodyStreamed:       r.BodyStreamed,
		BodyPreviewLimit:   wireLimit,
		Signing:            signing,
		AskRule:            r.AskRule,
		MCPSchemaSHA256:    r.MCPSchemaSHA256,
		MCPTrimmedFields:   r.MCPTrimmedFields,
		GoogleAccount:      r.GoogleAccount,
		Mail:               r.Mail,
		HoldMillis:         r.HoldMillis,
		ReplyTimeoutMillis: r.ReplyTimeoutMillis,
		AgentNote:          r.AgentNote,
	})
	if err != nil {
		return Decision{}, err
	}
	if c.records != nil {
		c.records.Held(requests.Record{
			RequestID: r.RequestID, Gate: r.Gate, AgentID: r.AgentID, InstanceID: r.InstanceID, DisplayHint: r.DisplayHint, AgentAddr: r.AgentAddr,
			CredentialIDs: r.CredentialIDs, Method: r.Method, URL: r.URL, Headers: recordHeaders(r.Headers),
			BodyHMAC: BodyHMAC(c.bodyKey, hashedSHA), BodyTruncated: truncated, Signing: signing,
		})
		// The record of a call the table already evicted has nothing to mark.
		defer func() { _ = c.records.Answered(r.RequestID, outcome(d, err)) }()
	}
	ctx, cancel := vault.WithSuspendTimeout(ctx, c.clk(), c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(payload))
	if err != nil {
		return Decision{}, err
	}
	req.Header.Set("Authorization", "Bearer "+c.secret.Reveal())
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return Decision{}, fmt.Errorf("authorize call: %w", stripURL(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Decision{}, fmt.Errorf("authorize call: status %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return Decision{}, fmt.Errorf("authorize call: read response: %w", err)
	}
	if len(raw) > maxResponseBytes {
		return Decision{}, errors.New("authorize call: response too large")
	}
	var w wireResponse
	if err := json.Unmarshal(raw, &w); err != nil {
		return Decision{}, fmt.Errorf("authorize call: parse response: %w", err)
	}
	// pending_approval is looked up by its exact name: Unmarshal into a
	// struct folds case.
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return Decision{}, fmt.Errorf("authorize call: parse response: %w", err)
	}
	pending, hasPending := members["pending_approval"]
	switch w.Decision {
	case "allow":
		if hasPending {
			return Decision{}, errors.New("authorize call: an allow carries pending_approval")
		}
		if !slices.Contains(r.CredentialIDs, w.CredentialID) {
			return Decision{}, errors.New("authorize call: allow credential_id is not a candidate")
		}
		want := RequestHash(w.CredentialID, r.Method, r.URL, r.Headers, hashedSHA)
		if w.RequestHash == "" {
			return Decision{}, errors.New("authorize call: allow without request_hash")
		}
		if subtle.ConstantTimeCompare([]byte(w.RequestHash), []byte(want)) != 1 {
			return Decision{}, errors.New("authorize call: request_hash does not match the request")
		}
		return Decision{Allow: true, CredentialID: w.CredentialID, CreatedIDPath: w.CreatedIDPath}, nil
	case "deny":
		deny := Decision{Status: w.Status, ContentType: w.ContentType}
		switch string(pending) {
		case "true":
			deny.PendingApproval = true
		case "false":
		default:
			return Decision{}, errors.New("authorize call: a deny needs pending_approval, true or false")
		}
		if !validHeaderValue(w.ContentType) {
			return Decision{}, errors.New("authorize call: deny content_type is not a valid header value")
		}
		if w.Body != nil {
			deny.Body = []byte(*w.Body)
		}
		if r.SigV4 != nil {
			if err := checkAWSDeny(*r.SigV4, r.RequestID, deny); err != nil {
				return Decision{}, fmt.Errorf("authorize call: %w", err)
			}
			return deny, nil
		}
		if workspace.SealsRoot(r.Gate) {
			if err := checkGoogleDeny(deny); err != nil {
				return Decision{}, fmt.Errorf("authorize call: %w", err)
			}
			return deny, nil
		}
		if r.Gate == azure.Gate {
			if err := checkAzureDeny(deny); err != nil {
				return Decision{}, fmt.Errorf("authorize call: %w", err)
			}
			return deny, nil
		}
		if r.Gate == cloudflare.Gate {
			check := checkCloudflareDeny
			if u, err := url.Parse(r.URL); err == nil {
				if row, ok := sigv4.LookupR2(u.Host); ok {
					check = func(d Decision) error { return checkAWSDeny(row, r.RequestID, d) }
				}
			}
			if err := check(deny); err != nil {
				return Decision{}, fmt.Errorf("authorize call: %w", err)
			}
			return deny, nil
		}
		if r.Gate == railway.Gate {
			if err := checkRailwayDeny(r, deny); err != nil {
				return Decision{}, fmt.Errorf("authorize call: %w", err)
			}
			return deny, nil
		}
		if r.Gate == fly.Gate {
			if err := checkFlyDeny(r, deny); err != nil {
				return Decision{}, fmt.Errorf("authorize call: %w", err)
			}
			return deny, nil
		}
		if r.Gate == hetzner.Gate {
			if err := checkHetznerDeny(deny); err != nil {
				return Decision{}, fmt.Errorf("authorize call: %w", err)
			}
			return deny, nil
		}
		if r.Gate == slack.Gate {
			if err := checkSlackDeny(r, deny); err != nil {
				return Decision{}, fmt.Errorf("authorize call: %w", err)
			}
			return deny, nil
		}
		if r.Gate == ssbroker.Gate {
			if err := checkSSBrokerDeny(deny); err != nil {
				return Decision{}, fmt.Errorf("authorize call: %w", err)
			}
			return deny, nil
		}
		if r.Gate == polar.Gate {
			if err := checkPolarDeny(deny); err != nil {
				return Decision{}, fmt.Errorf("authorize call: %w", err)
			}
			return deny, nil
		}
		if r.Gate == mcp.Gate {
			if err := checkMCPDeny(deny); err != nil {
				return Decision{}, fmt.Errorf("authorize call: %w", err)
			}
			return deny, nil
		}
		if w.Status == http.StatusOK {
			if err := checkDeny200(r, deny.ContentType, deny.Body); err != nil {
				return Decision{}, fmt.Errorf("authorize call: %w", err)
			}
		} else if w.Status < 400 || w.Status > 599 {
			return Decision{}, fmt.Errorf("authorize call: deny status %d is not 400 to 599, nor 200 in a deny shape", w.Status)
		}
		return deny, nil
	}
	return Decision{}, errors.New("authorize call: decision is neither allow nor deny")
}

// CreateOutcome is what the proxy process saw of a create whose allow named
// created_id_path (docs/seam.md §1): the service's status, 0 with no answer,
// and the id at that path, or Ambiguous when it cannot tell.
type CreateOutcome struct {
	RequestID  string `json:"request_id"`
	Status     int    `json:"status"`
	ResourceID string `json:"resource_id,omitempty"`
	Ambiguous  bool   `json:"ambiguous,omitempty"`
}

// ReportCreateOutcome posts o to `{gate}/v1/create-outcome`. When it fails,
// the gate tracks no resource, so deleting it asks the person.
func (c *Client) ReportCreateOutcome(ctx context.Context, o CreateOutcome) error {
	return c.reportOutcome(ctx, "create outcome", "/v1/create-outcome", o.RequestID, o)
}

// HetznerCreateOutcome is the upstream outcome of an authorized
// `POST /v1/servers` call reported to the gate process so only positively
// observed, lookup-verified server IDs become deletable under a `namePrefix`
// grant.
type HetznerCreateOutcome struct {
	RequestID  string `json:"request_id"`
	Status     int    `json:"status"`
	ServerID   string `json:"server_id,omitempty"`
	ServerName string `json:"server_name,omitempty"`
	ServerType string `json:"server_type,omitempty"`
	Location   string `json:"location,omitempty"`
	Datacenter string `json:"datacenter,omitempty"`
	Ambiguous  bool   `json:"ambiguous,omitempty"`
}

// ReportHetznerCreateOutcome posts the outcome of an authorized Hetzner server
// create to `{gate}/v1/hetzner/create-outcome`. Errors fail closed on the gate
// (the server ID is not tracked, so deleting it asks the person).
func (c *Client) ReportHetznerCreateOutcome(ctx context.Context, o HetznerCreateOutcome) error {
	return c.reportOutcome(ctx, "hetzner create outcome", "/v1/hetzner/create-outcome", o.RequestID, o)
}

// reportOutcome posts one create's outcome to path on the gate process; what
// names the report in an error.
func (c *Client) reportOutcome(ctx context.Context, what, path, requestID string, outcome any) error {
	if requestID == "" {
		return errors.New(what + ": missing request_id")
	}
	payload, err := json.Marshal(outcome)
	if err != nil {
		return err
	}
	timeout := c.timeout
	if timeout <= 0 || timeout > 10*time.Second {
		timeout = 10 * time.Second
	}
	ctx, cancel := vault.WithSuspendTimeout(ctx, c.clk(), timeout)
	defer cancel()
	endpoint := strings.TrimSuffix(c.endpoint, "/v1/authorize") + path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.secret.Reveal())
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", what, stripURL(err))
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: status %d", what, resp.StatusCode)
	}
	return nil
}

// redacted replaces a credential's value in a request record, as the scrub's
// marker does in a response.
const redacted = "[scro:redacted]"

// recordHeaders is h as the request record keeps it: a declared header that
// carries a credential (CredentialNames of cloudflare, mcp and npm) keeps its
// name, and its value is redacted, so the vault page never shows it
// (docs/seam.md §5).
func recordHeaders(h map[string]string) map[string]string {
	out := maps.Clone(h)
	for _, name := range slices.Concat(cloudflare.CredentialNames, mcp.CredentialNames, npm.CredentialNames) {
		if _, ok := out[name]; ok {
			out[name] = redacted
		}
	}
	return out
}

func (c *Client) clk() vault.Clock {
	if c != nil && c.clock != nil {
		return c.clock
	}
	return vault.SystemClock()
}

// outcome is what an authorize call returned, for the request table.
func outcome(d Decision, err error) requests.Outcome {
	switch {
	case err != nil:
		return requests.OutcomeOther
	case d.Allow:
		return requests.OutcomeAllow
	case d.PendingApproval:
		return requests.OutcomePending
	}
	return requests.OutcomeOther
}

// stripURL drops the URL from a transport error; the error text should name
// what failed, not repeat the endpoint.
func stripURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

func validHeaderValue(v string) bool {
	for i := 0; i < len(v); i++ {
		if c := v[i]; c < ' ' && c != '\t' || c == 0x7f {
			return false
		}
	}
	return true
}

// StreamedBodySHA256 takes the body SHA-256's place in the request hash and
// the body HMAC of a call on a stream route, whose body the proxy process has
// not read when it asks (docs/formats.md "Request hash").
const StreamedBodySHA256 = "-"

// BodySHA256 returns the lowercase hex SHA-256 of body.
func BodySHA256(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// BodyKey returns the body key of docs/formats.md: HMAC-SHA-256 under the
// seam secret over "cram/v1/body-key", as the gate derives its retry key.
func BodyKey(seamSecret string) []byte {
	m := hmac.New(sha256.New, []byte(seamSecret))
	io.WriteString(m, "cram/v1/body-key")
	return m.Sum(nil)
}

// BodyHMAC returns the body HMAC of docs/formats.md: the lowercase hex
// HMAC-SHA-256 under key over bodySHA256, the body's SHA-256 in lowercase hex.
// The gate stores it in place of the SHA-256: a plain SHA-256 lets anyone who
// reads it test guesses at a secret in the body.
func BodyHMAC(key []byte, bodySHA256 string) string {
	m := hmac.New(sha256.New, key)
	io.WriteString(m, bodySHA256)
	return hex.EncodeToString(m.Sum(nil))
}

// RequestHash returns the request hash of docs/formats.md over the chosen
// credential id, the method, the URL, the forwarded headers (lowercase name to
// value) and the body SHA-256 in lowercase hex.
func RequestHash(credentialID, method, url string, headers map[string]string, bodySHA256 string) string {
	names := make([]string, 0, len(headers))
	for n := range headers {
		names = append(names, n)
	}
	sort.Strings(names)
	h := sha256.New()
	// egress-broker/v2/request is a signed domain label kept across the scro rename.
	io.WriteString(h, "egress-broker/v2/request\n"+credentialID+"\n"+method+"\n"+url+"\n")
	for _, n := range names {
		io.WriteString(h, n+":"+headers[n]+"\n")
	}
	io.WriteString(h, "\n"+bodySHA256)
	return hex.EncodeToString(h.Sum(nil))
}
