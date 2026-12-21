package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/intake"
	"github.com/dsfaccini/scro/proxy/internal/keybox"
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
	completeURL := issuer + mcpCompletePath

	rec := httptest.NewRecorder()
	switch {
	case path == mcpPRMPath || strings.HasPrefix(path, mcpPRMPath+"/"):
		p.oauth.HandlePRM(rec, req, resourceURL, issuer)
	case path == mcpASMetaPath || strings.HasPrefix(path, mcpASMetaPath+"/"):
		p.oauth.HandleASMetadata(rec, req, issuer)
	case path == mcpRegisterPath:
		p.oauth.HandleRegister(rec, req)
	case path == mcpAuthorizePath:
		authURL, err := p.oauth.StartAuthorize(ctx, req.URL.Query(), issuer, resourceURL, "", callbackURL)
		if err != nil {
			status := http.StatusBadRequest
			code := "invalid_request"
			if errors.Is(err, errRefused) {
				status = http.StatusForbidden
				code = "access_denied"
			}
			writeOAuthJSONError(rec, status, code, err.Error())
			break
		}
		http.Redirect(rec, req, authURL, http.StatusFound)
	case path == mcpCallbackPath:
		sender := keybox.Sender{
			AgentID:    tok.CanonicalAgentID(),
			TokenID:    tok.ID,
			TokenLabel: tok.Label,
			AgentAddr:  s.agentAddr(),
		}
		vaultURL, _, err := p.oauth.HandleCallback(ctx, req.URL.Query(), sender, completeURL)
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
		redirectURL, ok := p.oauth.CompletedRedirect(offerID)
		if !ok {
			writeOAuthJSONError(rec, http.StatusNotFound, "not_found", "oauth offer not stored or expired")
			break
		}
		http.Redirect(rec, req, redirectURL, http.StatusFound)
	case path == mcpTokenPath:
		p.oauth.HandleToken(rec, req, func(credID string) bool {
			return tok.MayUse(credID)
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
	case errors.Is(err, oauthcache.ErrCleared), errors.Is(err, oauthcache.ErrStampMismatch):
		return nil, nil, p.lockedRefusal()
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
	return token, scrub, 0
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
