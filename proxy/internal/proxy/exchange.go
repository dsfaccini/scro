package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/jwttrust"
	"github.com/dsfaccini/scro/proxy/internal/presets"
)

const (
	oidcExchangePath       = "/v1/oidc/exchange"
	maxExchangeHeaderBytes = 24 << 10
	maxExchangeBodyBytes   = 16 << 10

	exchangeRatePerMin = 30
	exchangeBurst      = 10
	exchangeMaxIPs     = 4096
)

// exchangeReadTimeout bounds reading an exchange request's head and body,
// which arrive before the JWT is verified. A variable so tests can shorten it.
var exchangeReadTimeout = 10 * time.Second

// ExchangeAnswer is the outcome of a verified POST /v1/oidc/exchange call.
type ExchangeAnswer struct {
	Control   bool
	TrustID   string
	AgentID   string
	RawToken  string
	Ephemeral jwttrust.EphemeralToken
}

// JWTExchanger verifies inbound JWTs, mints in-memory ephemeral tokens, and
// looks up or revokes them.
type JWTExchanger interface {
	Exchange(ctx context.Context, rawJWT, requestedTrustID string, requestedTTLS int64, agentAddr, fallbackHint string) (ExchangeAnswer, *jwttrust.VerifyError)
	LookupEphemeral(tokenID string) (jwttrust.EphemeralToken, bool)
	RevokeEphemeral(tokenID string) bool
}

type exchangeBucket struct {
	tokens float64
	last   time.Time
}

type exchangeRateLimiter struct {
	mu      sync.Mutex
	now     func() time.Time
	buckets map[netip.Addr]*exchangeBucket
}

func newExchangeRateLimiter(now func() time.Time) *exchangeRateLimiter {
	if now == nil {
		now = time.Now
	}
	return &exchangeRateLimiter{
		now:     now,
		buckets: map[netip.Addr]*exchangeBucket{},
	}
}

func bucketKeyForAddr(addr netip.Addr) netip.Addr {
	addr = addr.Unmap()
	if addr.Is6() {
		p, err := addr.Prefix(64)
		if err == nil {
			return p.Masked().Addr()
		}
	}
	return addr
}

func (l *exchangeRateLimiter) allow(addr netip.Addr) bool {
	key := bucketKeyForAddr(addr)
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= exchangeMaxIPs {
			for k, existing := range l.buckets {
				if now.Sub(existing.last) > 5*time.Minute {
					delete(l.buckets, k)
				}
			}
			if len(l.buckets) >= exchangeMaxIPs {
				// Evict the least-recently-used entry so filling the table cannot lock out new clients.
				var oldestKey netip.Addr
				var oldestTime time.Time
				first := true
				for k, existing := range l.buckets {
					if first || existing.last.Before(oldestTime) {
						oldestKey = k
						oldestTime = existing.last
						first = false
					}
				}
				if !first {
					delete(l.buckets, oldestKey)
				}
			}
		}
		b = &exchangeBucket{tokens: exchangeBurst, last: now}
		l.buckets[key] = b
	} else {
		elapsed := now.Sub(b.last).Seconds()
		if elapsed > 0 {
			b.tokens += elapsed * (float64(exchangeRatePerMin) / 60.0)
			if b.tokens > exchangeBurst {
				b.tokens = exchangeBurst
			}
			b.last = now
		}
	}
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

// parseExchangeAuth checks Proxy-Authorization for an oidc:<jwt> or jwt:<jwt>
// exchange password, enforcing a size bound before decoding. unusable means the
// password holds no JWT, or one that is too long.
func parseExchangeAuth(h http.Header) (rawJWT string, matched bool, unusable bool) {
	vals := h.Values("Proxy-Authorization")
	if len(vals) != 1 {
		return "", false, false
	}
	if len(vals[0]) > maxExchangeHeaderBytes {
		return "", true, true
	}
	scheme, enc, ok := strings.Cut(vals[0], " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return "", false, false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(enc))
	if err != nil {
		return "", false, false
	}
	_, pass, ok := strings.Cut(string(raw), ":")
	if !ok {
		return "", false, false
	}
	var token string
	if t, ok := strings.CutPrefix(pass, "oidc:"); ok {
		token = t
	} else if t, ok := strings.CutPrefix(pass, "jwt:"); ok {
		token = t
	} else {
		return "", false, false
	}
	if len(token) == 0 || len(token) > jwttrust.MaxJWTBytes {
		return "", true, true
	}
	return token, true, false
}

type exchangeRequestBody struct {
	TrustID     string `json:"trust_id"`
	TTLS        int64  `json:"ttl_s"`
	DisplayHint string `json:"display_hint"`
}

// exchangeNextSteps is what the workload does after a refused exchange, by
// the refusal's code, for a refusal whose message does not say.
var exchangeNextSteps = map[string]string{
	"vault_locked":  "; ask the person to unlock the vault on the vault page, then exchange a new JWT",
	"invalid_token": "; exchange a new JWT whose audience is the vault page's address; if scro refuses that one too, ask the person to check the Cloud jobs on the vault page",
	"trust_refused": "; ask the person to check the Cloud jobs on the vault page",
	"jti_replayed":  "; exchange a new JWT",
}

// exchangeRefusal is what the caller reads of a refused exchange. Anyone can
// send a JWT nobody signed, so one that did not verify gets one answer, which
// does not tell the caller which issuers and trusts the vault holds; the
// request log has the reason.
func exchangeRefusal(verr *jwttrust.VerifyError) (status int, code, message string) {
	switch verr.Code {
	case jwttrust.CodeUnverified, jwttrust.CodeJWKSUnavailable:
		return http.StatusUnauthorized, "invalid_token", "JWT did not verify; wait a minute, then exchange a new JWT; if scro refuses that one too, ask the person to check the Cloud jobs on the vault page"
	default:
		return verr.Status, verr.Code, verr.Message + exchangeNextSteps[verr.Code]
	}
}

func (p *Proxy) serveExchange(ctx context.Context, bw *bufio.Writer, req *http.Request, s *session) bool {
	l := requestLog{method: req.Method, host: s.host, path: pathOnly(req.RequestURI), agent: "exchange"}
	if req.Method != http.MethodPost || req.RequestURI != oidcExchangePath {
		p.logRequest(l, "deny", http.StatusForbidden, "exchange connection allows only POST /v1/oidc/exchange")
		writeIntakeJSON(bw, req, http.StatusForbidden, map[string]string{
			"error":   "forbidden",
			"message": "scro: an exchange connection serves only POST /v1/oidc/exchange",
		}, true)
		return false
	}
	if !p.cfg.Vault.Unlocked() {
		p.logRequest(l, "deny", http.StatusServiceUnavailable, "vault locked")
		writeIntakeJSON(bw, req, http.StatusServiceUnavailable, map[string]string{
			"error":   "vault_locked",
			"message": "scro: vault locked" + exchangeNextSteps["vault_locked"],
		}, true)
		return false
	}
	if req.ContentLength > maxExchangeBodyBytes {
		p.logRequest(l, "deny", http.StatusRequestEntityTooLarge, "exchange body too large")
		writeIntakeJSON(bw, req, http.StatusRequestEntityTooLarge, map[string]string{
			"error":   "too_large",
			"message": "scro: exchange request body is too large",
		}, true)
		return false
	}
	rawBody, err := io.ReadAll(io.LimitReader(req.Body, maxExchangeBodyBytes+1))
	if err != nil {
		p.logRequest(l, "deny", http.StatusBadRequest, "malformed exchange body")
		writeIntakeJSON(bw, req, http.StatusBadRequest, map[string]string{
			"error":   "bad_request",
			"message": "scro: could not read exchange body",
		}, true)
		return false
	}
	if len(rawBody) > maxExchangeBodyBytes {
		p.logRequest(l, "deny", http.StatusRequestEntityTooLarge, "exchange body too large")
		writeIntakeJSON(bw, req, http.StatusRequestEntityTooLarge, map[string]string{
			"error":   "too_large",
			"message": "scro: exchange request body is too large",
		}, true)
		return false
	}
	var body exchangeRequestBody
	if len(bytes.TrimSpace(rawBody)) > 0 {
		dec := json.NewDecoder(bytes.NewReader(rawBody))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&body); err != nil {
			p.logRequest(l, "deny", http.StatusBadRequest, "invalid exchange JSON")
			writeIntakeJSON(bw, req, http.StatusBadRequest, map[string]string{
				"error":   "bad_request",
				"message": "scro: exchange body must be JSON with optional trust_id, ttl_s and display_hint",
			}, true)
			return false
		}
		if _, err := dec.Token(); err != io.EOF {
			p.logRequest(l, "deny", http.StatusBadRequest, "trailing data in exchange JSON")
			writeIntakeJSON(bw, req, http.StatusBadRequest, map[string]string{
				"error":   "bad_request",
				"message": "scro: exchange body has trailing data",
			}, true)
			return false
		}
	}
	if p.cfg.JWTExchanger == nil {
		p.logRequest(l, "deny", http.StatusServiceUnavailable, "exchange not configured")
		writeIntakeJSON(bw, req, http.StatusServiceUnavailable, map[string]string{
			"error":   "unavailable",
			"message": "scro: JWT exchange is not configured",
		}, true)
		return false
	}
	ans, verr := p.cfg.JWTExchanger.Exchange(ctx, s.exchangeJWT, body.TrustID, body.TTLS, s.agentAddr(), body.DisplayHint)
	if verr != nil {
		// Refused exchanges go to request log only, never the hash-chained audit log.
		status, code, message := exchangeRefusal(verr)
		p.logRequest(l, "deny", status, verr.Error())
		writeIntakeJSON(bw, req, status, map[string]string{
			"error":   code,
			"message": "scro: " + message,
		}, true)
		return false
	}
	l.agent = ans.AgentID
	if ans.Control {
		p.logRequest(l, "allow", http.StatusOK, "jwt control check")
		writeIntakeJSON(bw, req, http.StatusOK, map[string]any{
			"ok":       true,
			"control":  true,
			"trust_id": ans.TrustID,
			"agent_id": ans.AgentID,
		}, true)
		return false
	}
	tokCreds := presets.TokenCredentials(ans.Ephemeral.Token, p.cfg.Credentials.Credentials())
	caHash := p.cfg.CAHash
	if p.cfg.CAHashFunc != nil {
		caHash = p.cfg.CAHashFunc()
	}
	setupLines := presets.SetupLines(tokCreds, caHash, p.noProxy())
	p.logRequest(l, "allow", http.StatusOK, "jwt exchange "+ans.TrustID)
	writeIntakeJSON(bw, req, http.StatusOK, map[string]any{
		"token":        ans.RawToken,
		"token_id":     ans.Ephemeral.Token.ID,
		"agent_id":     ans.AgentID,
		"instance_id":  ans.Ephemeral.InstanceID,
		"display_hint": ans.Ephemeral.DisplayHint,
		"trust_id":     ans.TrustID,
		"expires_at":   ans.Ephemeral.Token.ExpiresAt.UTC().Format(time.RFC3339),
		"setup_lines":  setupLines,
	}, true)
	return false
}

func (p *Proxy) serveExchangeRevoke(bw *bufio.Writer, req *http.Request, s *session, l requestLog) bool {
	if p.cfg.JWTExchanger == nil || !p.cfg.JWTExchanger.RevokeEphemeral(s.tokenID) {
		p.logRequest(l, "deny", http.StatusNotFound, "not an active ephemeral token")
		writeIntakeJSON(bw, req, http.StatusNotFound, map[string]string{
			"error":   "not_found",
			"message": "scro: this token is not an active ephemeral token",
		}, true)
		return false
	}
	p.logRequest(l, "allow", http.StatusOK, "ephemeral token revoked")
	writeIntakeJSON(bw, req, http.StatusOK, map[string]bool{"ok": true}, true)
	return false
}
