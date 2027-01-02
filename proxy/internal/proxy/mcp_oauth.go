package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/gate"
	"github.com/dsfaccini/scro/proxy/internal/intake"
	"github.com/dsfaccini/scro/proxy/internal/keybox"
	"github.com/dsfaccini/scro/proxy/internal/mcp"
	"github.com/dsfaccini/scro/proxy/internal/mcpoauth"
	"github.com/dsfaccini/scro/proxy/internal/oauthcache"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

const (
	mcpPRMPath       = "/.well-known/oauth-protected-resource"
	mcpASMetaPath    = "/.well-known/oauth-authorization-server"
	mcpRegisterPath  = "/register"
	mcpAuthorizePath = "/authorize"
	mcpTokenPath     = "/token"
	mcpCallbackPath  = "/oauth/callback"
	mcpCompletePath  = "/oauth/complete"
)

// isMCPOAuthPath reports whether target's path is one of the Leg 1 / Leg 2
// federated OAuth 2.1 facade routes served by the proxy process.
func isMCPOAuthPath(target string) bool {
	p := pathOnly(target)
	return p == mcpPRMPath || strings.HasPrefix(p, mcpPRMPath+"/") ||
		p == mcpASMetaPath || strings.HasPrefix(p, mcpASMetaPath+"/") ||
		p == mcpRegisterPath || p == mcpAuthorizePath ||
		p == mcpTokenPath || p == mcpCallbackPath || p == mcpCompletePath
}

// serveMCPEnrollIntent handles POST /v1/mcp/enroll-intent on scro.agent.
// Requires a non-ephemeral, non-subsession machine token and an unlocked vault.
func (p *Proxy) serveMCPEnrollIntent(
	body []byte,
	tok store.Token,
	answer func(int, any) bool,
	refuse func(intakeRefusal, string) bool,
) bool {
	var in struct {
		Host string `json:"host"`
	}
	if err := intake.DecodeStrict(body, &in); err != nil || strings.TrimSpace(in.Host) == "" {
		return refuse(keysBadBody, "host is required")
	}
	canon, expiresAt, err := p.oauth.Intents.Add(tok.ID, strings.TrimSpace(in.Host))
	if err != nil {
		return refuse(keysBadBody, "invalid host")
	}
	return answer(http.StatusOK, struct {
		Host      string    `json:"host"`
		ExpiresAt time.Time `json:"expires_at"`
	}{
		Host:      canon,
		ExpiresAt: expiresAt.UTC(),
	})
}

// serveMCPOAuth serves Leg 1 and Leg 2 OAuth 2.1 facade endpoints on a
// terminated enroll-intent or credentialed MCP OAuth connection.
// On /token, a locked vault returns HTTP 503 (never 401) so harnesses do not
// wipe OAuth state or trigger re-login loops.
func (p *Proxy) serveMCPOAuth(ctx context.Context, bw *bufio.Writer, req *http.Request, s *session, tok store.Token, l requestLog) bool {
	path := pathOnly(req.RequestURI)
	issuer := "https://" + s.urlHost
	resourceURL := "https://" + s.urlHost + "/mcp"
	callbackURL := issuer + mcpCallbackPath
	sender := keybox.Sender{
		AgentID:    tok.CanonicalAgentID(),
		TokenID:    tok.ID,
		TokenLabel: tok.Label,
		AgentAddr:  s.agentAddr(),
	}

	rec := httptest.NewRecorder()
	switch {
	case path == mcpPRMPath || strings.HasPrefix(path, mcpPRMPath+"/"):
		p.oauth.HandlePRM(rec, req, resourceURL, issuer)
	case path == mcpASMetaPath || strings.HasPrefix(path, mcpASMetaPath+"/"):
		p.oauth.HandleASMetadata(rec, req, issuer)
	case path == mcpRegisterPath:
		p.oauth.HandleRegister(rec, req)
	case path == mcpAuthorizePath:
		authURL, err := p.oauth.StartAuthorize(ctx, req.URL.Query(), sender, issuer, resourceURL, "", callbackURL)
		if err != nil {
			status := http.StatusBadRequest
			code := "invalid_request"
			if errors.Is(err, errRefused) || errors.Is(err, mcpoauth.ErrNonPublicIP) {
				status = http.StatusForbidden
				code = "access_denied"
			}
			writeOAuthJSONError(rec, status, code, err.Error())
			break
		}
		http.Redirect(rec, req, authURL, http.StatusFound)
	case path == mcpCallbackPath:
		vaultURL, _, err := p.oauth.HandleCallback(ctx, req.URL.Query(), tok.ID, issuer)
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, errRefused) {
				status = http.StatusForbidden
			}
			writeOAuthJSONError(rec, status, "invalid_grant", err.Error())
			break
		}
		http.Redirect(rec, req, vaultURL, http.StatusFound)
	case path == mcpCompletePath:
		offerID := req.URL.Query().Get("offer")
		if offerID == "" {
			writeOAuthJSONError(rec, http.StatusBadRequest, "invalid_request", "missing offer parameter")
			break
		}
		redirectURL, ok := p.oauth.CompletedRedirect(offerID, tok.ID, issuer)
		if !ok {
			writeOAuthJSONError(rec, http.StatusNotFound, "not_found", "oauth offer not stored or expired")
			break
		}
		http.Redirect(rec, req, redirectURL, http.StatusFound)
	case path == mcpTokenPath:
		p.oauth.HandleToken(rec, req, tok.ID, issuer, func(credID string) bool {
			return p.canUseMCPOAuthCredOnHost(tok, credID, s.host)
		})
	default:
		// Unauthenticated initial probe on an enroll-intent host: point the
		// harness at our Leg 1 Protected Resource Metadata (RFC 9728).
		rec.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+issuer+mcpPRMPath+`"`)
		writeOAuthJSONError(rec, http.StatusUnauthorized, "unauthorized", "scro: authorize this MCP server via OAuth")
	}
	res := rec.Result()
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	keep := !req.Close && req.ProtoAtLeast(1, 1)
	p.logRequest(l, "mcp_oauth", res.StatusCode, "")
	out := &http.Response{
		StatusCode:    res.StatusCode,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        res.Header.Clone(),
		Request:       req,
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
		Close:         !keep,
	}
	return out.Write(bw) == nil && keep
}

// mcpOAuthToken returns the refreshed Bearer access token for a SchemeMCPOAuth
// credential (loading/refreshing oauth_sessions.json with singleflight and
// fsync-before-attach), plus any root client_secret to scrub from responses.
func (p *Proxy) mcpOAuthToken(ctx context.Context, cred store.Credential, secret []byte) ([]byte, [][]byte, refusal) {
	if cred.MCPOAuth == nil {
		return nil, nil, refCredentialUnavailable
	}
	root, err := oauthcache.ParseMCPRoot(secret)
	if err != nil {
		return nil, nil, refCredentialUnavailable
	}
	token, err := p.oauthCache.AccessToken(ctx, cred.ID, cred.Stamp(), func(ctx context.Context, currentRefresh []byte, now time.Time) (oauthcache.Result, error) {
		return mcpoauth.RefreshUpstream(
			ctx, p.oauth.Upstream, cred.MCPOAuth.TokenEndpoint,
			cred.MCPOAuth.ClientID, root.ClientSecret, currentRefresh,
			cred.MCPOAuth.ResourceOrigin, now, p.cfg.OAuthAllowInsecureHTTP,
		)
	})
	switch {
	case errors.Is(err, oauthcache.ErrCleared):
		return nil, nil, p.lockedRefusal()
	case errors.Is(err, oauthcache.ErrStampMismatch):
		return nil, nil, refCredentialUnavailable
	case errors.Is(err, mcpoauth.ErrTokenRefused):
		return nil, nil, refCredentialUnavailable
	case errors.Is(err, errRefused):
		return nil, nil, refCredentialUnavailable
	case err != nil:
		return nil, nil, refUpstreamFailed
	}
	var scrub [][]byte
	if root.ClientSecret != "" {
		scrub = append(scrub, []byte(root.ClientSecret))
	}
	if rt := p.oauthCache.RefreshTokenCopy(cred.ID, cred.Stamp()); len(rt) > 0 {
		scrub = append(scrub, rt)
	}
	return token, scrub, 0
}

func (p *Proxy) canUseMCPOAuthCredOnHost(tok store.Token, credID, canonHost string) bool {
	if !tok.MayUse(credID) || p.cfg.Credentials == nil {
		return false
	}
	for _, c := range p.cfg.Credentials.Credentials() {
		if c.ID != credID || c.MCPOAuth == nil {
			continue
		}
		hasScheme := slices.ContainsFunc(c.Inject, func(in store.Injection) bool {
			return in.Scheme == store.SchemeMCPOAuth
		})
		if !hasScheme {
			return false
		}
		ru, err := url.Parse(c.MCPOAuth.ResourceOrigin)
		if err != nil {
			return false
		}
		ch, err := allowlist.CanonicalHost(ru.Host)
		return err == nil && ch == canonHost
	}
	return false
}

// DeleteMCPOAuth purges any cached OAuth session for credID from memory and disk.
func (p *Proxy) DeleteMCPOAuth(credID string) {
	if p.oauthCache != nil {
		_ = p.oauthCache.Delete(credID)
	}
}

// DropMCPOAuth clears all in-memory MCP OAuth tokens, pending flows, auth codes,
// and enroll intents. Registered on Vault.OnClose.
func (p *Proxy) DropMCPOAuth() {
	if p.oauth != nil {
		p.oauth.Clear()
	}
}

// OnMCPOAuthOfferStored commits a pending Leg 2 OAuth session into
// oauth_sessions.json after credential.add succeeds and returns the validated
// harness redirect URL.
func (p *Proxy) OnMCPOAuthOfferStored(offerID []byte, credID, credStamp string) (string, error) {
	if p.oauth == nil {
		return "", errors.New("mcp oauth broker not configured")
	}
	redirect, err := p.oauth.OnOfferStored(offerID, credID, credStamp)
	if err == nil {
		p.cfg.Counters.MCPOAuthEnrollment()
	}
	return redirect, err
}

func (p *Proxy) currentCredStamp(credID, credStamp string) bool {
	if p.cfg.Credentials == nil {
		return false
	}
	for _, c := range p.cfg.Credentials.Credentials() {
		if c.ID == credID {
			return c.Stamp() == credStamp
		}
	}
	return false
}

func writeOAuthJSONError(w http.ResponseWriter, status int, code, desc string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	body, err := json.Marshal(struct {
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}{Error: code, ErrorDescription: desc})
	if err != nil {
		body = []byte(`{"error":"server_error","error_description":"internal error"}`)
	}
	_, _ = w.Write(body)
}

const agentMcpAuthorizePath = "/v1/agent/mcp/authorize"

var (
	stdioSlugNonAlnum  = regexp.MustCompile(`[^a-z0-9._-]+`)
	stdioSlugTrimEdges = regexp.MustCompile(`^[-._]+|[-._]+$`)
	approvalIDRegexp   = regexp.MustCompile(`\b(apr_[A-Za-z0-9_-]{4,64})`) // no \b at the end: it would cut an id's last "-"
	approvalURLRegexp  = regexp.MustCompile(`https?://[^\s)"'\]]+/approvals/apr_[A-Za-z0-9_-]{4,64}`)
	credIDRegexp       = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	sha256HexRegexp    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type agentMcpAuthError struct {
	Error string `json:"error"`
}

type agentMcpAuthReply struct {
	Decision        string `json:"decision"`
	JSONRPCResponse string `json:"jsonRpcResponse,omitempty"`
	PendingApproval bool   `json:"pendingApproval,omitempty"`
	ApprovalID      string `json:"approvalId,omitempty"`
	ApprovalURL     string `json:"approvalUrl,omitempty"`
}

type jsonRPCErrorBody struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type jsonRPCErrorReply struct {
	JSONRPC string           `json:"jsonrpc"`
	ID      json.RawMessage  `json:"id"`
	Error   jsonRPCErrorBody `json:"error"`
}

func sanitizeStdioDisplayHint(serverName string) string {
	var b strings.Builder
	b.WriteString("stdio:")
	for _, r := range serverName {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			continue
		}
		b.WriteRune(r)
	}
	runes := []rune(b.String())
	if len(runes) > 80 {
		return string(runes[:80])
	}
	return string(runes)
}

func extractJSONRPCID(raw []byte) json.RawMessage {
	var env struct {
		ID json.RawMessage `json:"id"`
	}
	if err := json.Unmarshal(raw, &env); err == nil {
		trimmed := bytes.TrimSpace(env.ID)
		if len(trimmed) > 0 && (trimmed[0] == '"' || trimmed[0] == '-' || (trimmed[0] >= '0' && trimmed[0] <= '9')) {
			return trimmed
		}
	}
	return json.RawMessage("null")
}

// stdioCredentialID matches gate/apps/web/src/server/agent/mcp-authorize.ts so
// stdio approvals and rules use the exact same valid CredentialId on both sides.
func stdioCredentialID(serverName string) string {
	lower := strings.ToLower(strings.TrimSpace(serverName))
	slug := stdioSlugTrimEdges.ReplaceAllString(stdioSlugNonAlnum.ReplaceAllString(lower, "-"), "")
	if slug != "" && slug == lower && len(slug) <= 58 {
		return "stdio-" + slug
	}
	sum := sha256.Sum256([]byte(serverName))
	head := slug
	if head == "" {
		head = "server"
	}
	if len(head) > 49 {
		head = head[:49]
	}
	head = strings.TrimRight(head, "-._")
	return "stdio-" + head + "-" + hex.EncodeToString(sum[:])[:8]
}

// serveAgentMcpAuthorize handles POST /v1/agent/mcp/authorize directly through
// p.gate.Authorize so the proxy records the real request record in its table
// and the vault page's GET /v1/requests/{id} verifies stdio approvals identically
// to remote HTTPS MCP requests.
func (p *Proxy) serveAgentMcpAuthorize(ctx context.Context, bw *bufio.Writer, req *http.Request, s *session, tok store.Token, body []byte, l requestLog, keep bool) bool {
	writeRaw := func(status int, raw []byte, err error) bool {
		if err != nil {
			raw = []byte(`{"error":"internal error"}`)
			status = http.StatusInternalServerError
		}
		h := http.Header{}
		h.Set("Content-Type", "application/json")
		h.Set("Cache-Control", "no-store")
		out := &http.Response{
			StatusCode:    status,
			ProtoMajor:    1,
			ProtoMinor:    1,
			Header:        h,
			Request:       req,
			Body:          io.NopCloser(bytes.NewReader(raw)),
			ContentLength: int64(len(raw)),
			Close:         !keep,
		}
		p.logRequest(l, "agent", status, "")
		return out.Write(bw) == nil && keep
	}
	writeErr := func(status int, msg string) bool {
		raw, err := json.Marshal(agentMcpAuthError{Error: msg})
		return writeRaw(status, raw, err)
	}
	writeReply := func(status int, reply agentMcpAuthReply) bool {
		raw, err := json.Marshal(reply)
		return writeRaw(status, raw, err)
	}

	var in struct {
		ServerName     string  `json:"serverName"`
		CredentialID   *string `json:"credentialId,omitempty"`
		RawJsonRpcBody string  `json:"rawJsonRpcBody"`
		SchemaSHA256   *string `json:"schemaSha256,omitempty"`
	}
	if err := intake.DecodeStrict(body, &in); err != nil {
		return writeErr(http.StatusBadRequest, "invalid request body")
	}
	serverName := strings.TrimSpace(in.ServerName)
	if serverName == "" || len(serverName) > 128 {
		return writeErr(http.StatusBadRequest, "serverName must be 1..128 bytes")
	}
	rawBytes := []byte(in.RawJsonRpcBody)
	mcpLimit := p.previewLimit(mcp.Gate)
	if len(rawBytes) > mcpLimit {
		errResp, _ := json.Marshal(jsonRPCErrorReply{
			JSONRPC: "2.0",
			ID:      extractJSONRPCID(rawBytes),
			Error: jsonRPCErrorBody{
				Code:    -32600,
				Message: "scro: stdio MCP JSON-RPC frame exceeds " + gate.FormatPreviewLimit(mcpLimit) + " limit",
			},
		})
		return writeReply(http.StatusOK, agentMcpAuthReply{
			Decision:        "deny",
			JSONRPCResponse: string(errResp),
		})
	}

	resolvedCredID := stdioCredentialID(serverName)
	if in.CredentialID != nil && *in.CredentialID != "" {
		credID := *in.CredentialID
		if !credIDRegexp.MatchString(credID) {
			return writeErr(http.StatusBadRequest, "invalid credentialId")
		}
		if p.hasStoredCredentialID(credID) {
			if !p.tokenHoldsMCPCredential(tok, credID) {
				return writeErr(http.StatusForbidden, "token does not hold MCP credential "+credID)
			}
		} else if credID != resolvedCredID {
			return writeErr(http.StatusForbidden, "token does not hold MCP credential "+credID)
		}
		resolvedCredID = credID
	} else if p.hasStoredCredentialID(resolvedCredID) {
		resolvedCredID = p.disambiguateStdioCredentialID(serverName, resolvedCredID)
	}

	if f := p.blockFault(s, tok); f != nil {
		return p.rejectFault(bw, req, s, *f, &l)
	}

	schemaSHA := ""
	if in.SchemaSHA256 != nil && *in.SchemaSHA256 != "" {
		if !sha256HexRegexp.MatchString(*in.SchemaSHA256) {
			return writeErr(http.StatusBadRequest, "schemaSha256 must be 64 lowercase hex digits")
		}
		schemaSHA = *in.SchemaSHA256
	}

	agentID := tok.CanonicalAgentID()
	stampSum := sha256.Sum256([]byte("scro/v1/stdio-stamp:" + strings.ToLower(agentID) + ":" + resolvedCredID))
	stamp := hex.EncodeToString(stampSum[:])[:32]
	displayHint := sanitizeStdioDisplayHint(serverName)

	var closed <-chan struct{}
	if s.window != nil {
		closed = s.window.closed
	}
	gateCtx, cancelGate := p.stopContext(ctx, closed)
	d, err := p.gate.Authorize(gateCtx, gate.Request{
		RequestID:        "req_" + randomID(),
		Gate:             mcp.Gate,
		AgentID:          agentID,
		InstanceID:       s.instanceID,
		DisplayHint:      displayHint,
		AgentAddr:        s.agentAddr(),
		CredentialIDs:    []string{resolvedCredID},
		CredentialStamps: map[string]string{resolvedCredID: stamp},
		Method:           http.MethodPost,
		URL:              "https://stdio.scro.local/" + url.PathEscape(serverName) + "/mcp",
		Headers:          map[string]string{"content-type": "application/json"},
		Body:             rawBytes,
		BodyPreviewLimit: mcpLimit,
		MCPSchemaSHA256:  schemaSHA,

		HoldMillis:         s.reqOpts.holdMillis,
		ReplyTimeoutMillis: s.reqOpts.replyTimeoutMillis,
		AgentNote:          s.reqOpts.agentNote,
	})
	cancelGate()
	if clientGone(ctx) {
		p.logRequest(l, "abandoned", 0, errClientGone.Error())
		return false
	}
	if err != nil {
		if p.isStopping() {
			return p.reject(bw, req, s, refRestarting, "", &l)
		}
		return p.reject(bw, req, s, refGateUnavailable, err.Error(), &l)
	}
	tokNow, tokErr := p.verifiedToken(s)
	if tokErr != nil {
		return p.rejectFault(bw, req, s, p.tokenFault(req, tokErr), &l)
	}
	if f := p.blockFault(s, tokNow); f != nil {
		return p.rejectFault(bw, req, s, *f, &l)
	}
	if p.hasStoredCredentialID(resolvedCredID) && !p.tokenHoldsMCPCredential(tokNow, resolvedCredID) {
		return writeErr(http.StatusForbidden, "token does not hold MCP credential "+resolvedCredID)
	}
	if d.Allow {
		return writeReply(http.StatusOK, agentMcpAuthReply{Decision: "allow"})
	}
	reply := agentMcpAuthReply{
		Decision:        "deny",
		JSONRPCResponse: string(d.Body),
	}
	if d.PendingApproval {
		reply.PendingApproval = true
		if m := approvalIDRegexp.FindSubmatch(d.Body); len(m) == 2 {
			reply.ApprovalID = string(m[1])
		}
		if m := approvalURLRegexp.FindSubmatch(d.Body); len(m) == 1 {
			reply.ApprovalURL = string(m[0])
		}
	}
	return writeReply(http.StatusOK, reply)
}

func (p *Proxy) hasStoredCredentialID(credID string) bool {
	if p.cfg.Credentials == nil {
		return false
	}
	for _, c := range p.cfg.Credentials.Credentials() {
		if c.ID == credID {
			return true
		}
	}
	return false
}

func (p *Proxy) disambiguateStdioCredentialID(serverName, base string) string {
	for i := 0; ; i++ {
		input := "stdio:" + serverName
		if i > 0 {
			input = "stdio:" + serverName + ":" + strconv.Itoa(i)
		}
		sum := sha256.Sum256([]byte(input))
		head := base
		if len(head) > 55 {
			head = head[:55]
		}
		head = strings.TrimRight(head, "-._")
		candidate := head + "-" + hex.EncodeToString(sum[:])[:8]
		if !p.hasStoredCredentialID(candidate) {
			return candidate
		}
	}
}

func (p *Proxy) tokenHoldsMCPCredential(tok store.Token, credID string) bool {
	if !tok.MayUse(credID) || p.cfg.Credentials == nil {
		return false
	}
	for _, c := range p.cfg.Credentials.Credentials() {
		if c.ID == credID && c.Gate == mcp.Gate {
			return true
		}
	}
	return false
}
