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
	"strings"
	"time"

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
	return answer(http.StatusOK, map[string]any{
		"host":       canon,
		"expires_at": expiresAt.UTC(),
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
	return p.oauth.OnOfferStored(offerID, credID, credStamp)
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
	approvalIDRegexp   = regexp.MustCompile(`\b(apr_[A-Za-z0-9_-]{4,64})\b`)
	credIDRegexp       = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
)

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
	writeJSON := func(status int, payload any) bool {
		raw, err := json.Marshal(payload)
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

	var in struct {
		ServerName     string  `json:"serverName"`
		CredentialID   *string `json:"credentialId,omitempty"`
		RawJsonRpcBody string  `json:"rawJsonRpcBody"`
		SchemaSHA256   *string `json:"schemaSha256,omitempty"`
	}
	if err := intake.DecodeStrict(body, &in); err != nil {
		return writeJSON(http.StatusBadRequest, map[string]string{"error": "invalid request body"})
	}
	serverName := strings.TrimSpace(in.ServerName)
	if serverName == "" || len(serverName) > 128 {
		return writeJSON(http.StatusBadRequest, map[string]string{"error": "serverName must be 1..128 bytes"})
	}
	rawBytes := []byte(in.RawJsonRpcBody)
	if len(rawBytes) > gate.BodyPreviewLimit {
		errResp, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      nil,
			"error":   map[string]any{"code": -32600, "message": "scro: stdio MCP JSON-RPC frame exceeds 64 KiB limit"},
		})
		return writeJSON(http.StatusOK, map[string]any{
			"decision":        "deny",
			"jsonRpcResponse": string(errResp),
		})
	}

	resolvedCredID := stdioCredentialID(serverName)
	if in.CredentialID != nil && *in.CredentialID != "" {
		credID := *in.CredentialID
		if !credIDRegexp.MatchString(credID) {
			return writeJSON(http.StatusBadRequest, map[string]string{"error": "invalid credentialId"})
		}
		isStdioScoped := credID == resolvedCredID
		heldByToken := p.tokenHoldsMCPCredential(tok, credID)
		if !isStdioScoped && !heldByToken {
			return writeJSON(http.StatusForbidden, map[string]string{"error": "token does not hold MCP credential " + credID})
		}
		resolvedCredID = credID
	} else if p.tokenHoldsMCPCredential(tok, resolvedCredID) {
		sum := sha256.Sum256([]byte("stdio:" + serverName))
		if len(resolvedCredID) > 55 {
			resolvedCredID = resolvedCredID[:55]
		}
		resolvedCredID = resolvedCredID + "-" + hex.EncodeToString(sum[:])[:8]
	}

	schemaSHA := ""
	if in.SchemaSHA256 != nil {
		schemaSHA = *in.SchemaSHA256
	}

	agentID := tok.CanonicalAgentID()
	stampSum := sha256.Sum256([]byte("scro/v1/stdio-stamp:" + strings.ToLower(agentID) + ":" + resolvedCredID))
	stamp := hex.EncodeToString(stampSum[:])[:32]
	displayHint := "stdio:" + serverName
	if len(displayHint) > 80 {
		displayHint = displayHint[:80]
	}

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
		MCPSchemaSHA256:  schemaSHA,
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
	if d.Allow {
		return writeJSON(http.StatusOK, map[string]any{"decision": "allow"})
	}
	reply := map[string]any{
		"decision":        "deny",
		"jsonRpcResponse": string(d.Body),
	}
	if d.PendingApproval {
		reply["pendingApproval"] = true
		if m := approvalIDRegexp.FindSubmatch(d.Body); len(m) == 2 {
			reply["approvalId"] = string(m[1])
		}
	}
	return writeJSON(http.StatusOK, reply)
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
