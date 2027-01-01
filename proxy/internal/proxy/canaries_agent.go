package proxy

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/canaries"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

const (
	forwarderCanaryPreparePath  = "/v1/forwarder/canary-prepare"
	forwarderCanaryActivatePath = "/v1/forwarder/canary-activate"
	forwarderCanaryRetirePath   = "/v1/forwarder/canary-retire"
	forwarderCanaryReportPath   = "/v1/forwarder/canary-report"
	forwarderCanaryStatusPath   = "/v1/forwarder/canary-status"

	forwarderCanaryRPCDomain = "scro/v1/forwarder-canary-rpc\x00"
	forwarderTimestampHeader = "X-Scro-Forwarder-Timestamp"
	forwarderNonceHeader     = "X-Scro-Forwarder-Nonce"
	forwarderSignatureHeader = "X-Scro-Forwarder-Signature"

	forwarderRPCSkewSeconds   = 300
	forwarderRPCReplayTTL     = 600 * time.Second
	forwarderRPCReplayMaxSize = 8192

	maxCanaryAgentBodyBytes = 16 << 10
)

type replayEntry struct {
	key       string
	expiresAt time.Time
}

type canaryRPCReplayCache struct {
	mu      sync.Mutex
	seen    map[string]time.Time
	entries []replayEntry
}

var defaultCanaryRPCReplayCache = newCanaryRPCReplayCache()

func newCanaryRPCReplayCache() *canaryRPCReplayCache {
	return &canaryRPCReplayCache{seen: map[string]time.Time{}}
}

func (c *canaryRPCReplayCache) checkAndAdd(tokenID, nonce string, now time.Time) bool {
	key := tokenID + "\x00" + nonce
	c.mu.Lock()
	defer c.mu.Unlock()
	// Evict expired entries from the head (monotonic insertion order).
	for len(c.entries) > 0 && !now.Before(c.entries[0].expiresAt) {
		head := c.entries[0]
		c.entries = c.entries[1:]
		if exp, ok := c.seen[head.key]; ok && !now.Before(exp) {
			delete(c.seen, head.key)
		}
	}
	if exp, ok := c.seen[key]; ok && now.Before(exp) {
		return false
	}
	for len(c.entries) >= forwarderRPCReplayMaxSize {
		head := c.entries[0]
		c.entries = c.entries[1:]
		if exp, ok := c.seen[head.key]; ok && exp.Equal(head.expiresAt) {
			delete(c.seen, head.key)
		}
	}
	exp := now.Add(forwarderRPCReplayTTL)
	c.seen[key] = exp
	c.entries = append(c.entries, replayEntry{key: key, expiresAt: exp})
	return true
}

// ForwarderCanaryRPCMessage builds the canonical byte string signed by the
// machine key for an inner /v1/forwarder/canary-* request.
func ForwarderCanaryRPCMessage(method, path, timestampSec, nonceHex string, rawBody []byte) []byte {
	bodySum := sha256.Sum256(rawBody)
	bodyHex := hex.EncodeToString(bodySum[:])
	var b strings.Builder
	b.WriteString(forwarderCanaryRPCDomain)
	b.WriteString(method)
	b.WriteByte(0)
	b.WriteString(path)
	b.WriteByte(0)
	b.WriteString(timestampSec)
	b.WriteByte(0)
	b.WriteString(nonceHex)
	b.WriteByte(0)
	b.WriteString(bodyHex)
	return []byte(b.String())
}

func isLowerHexLen(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func (p *Proxy) verifyForwarderCanaryRPCAuth(req *http.Request, tok store.Token, path string, rawBody []byte) error {
	tsVals := req.Header.Values(forwarderTimestampHeader)
	nonceVals := req.Header.Values(forwarderNonceHeader)
	sigVals := req.Header.Values(forwarderSignatureHeader)
	if len(tsVals) != 1 || len(nonceVals) != 1 || len(sigVals) != 1 {
		return errors.New("missing or duplicate forwarder RPC signature headers")
	}
	tsStr := strings.TrimSpace(tsVals[0])
	nonceHex := strings.TrimSpace(nonceVals[0])
	sigB64 := strings.TrimSpace(sigVals[0])
	tsSec, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return errors.New("invalid forwarder RPC timestamp")
	}
	now := time.Now()
	if p.cfg.Now != nil {
		now = p.cfg.Now()
	}
	diff := now.Unix() - tsSec
	if diff < 0 {
		diff = -diff
	}
	if diff > forwarderRPCSkewSeconds {
		return errors.New("forwarder RPC timestamp outside allowed skew")
	}
	if !isLowerHexLen(nonceHex, 32) {
		return errors.New("invalid forwarder RPC nonce")
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(sigB64)
	if err != nil || len(sig) != 64 {
		return errors.New("invalid forwarder RPC signature encoding")
	}
	pub, err := store.ParseMachinePublicKey(tok.PublicKey)
	if err != nil {
		return errors.New("invalid enrolled machine public key")
	}
	msg := ForwarderCanaryRPCMessage(req.Method, path, tsStr, nonceHex, rawBody)
	digest := sha256.Sum256(msg)
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(pub, digest[:], r, s) {
		return errors.New("forwarder RPC signature mismatch")
	}
	cache := defaultCanaryRPCReplayCache
	if p.cfg.CanaryReplayCache != nil {
		cache = p.cfg.CanaryReplayCache
	}
	if !cache.checkAndAdd(tok.ID, nonceHex, now) {
		return errors.New("replayed forwarder RPC nonce")
	}
	return nil
}

// CanaryDecoyStore is the full canary decoy + incident surface consumed by Proxy.
// *canaries.Manager implements it.
type CanaryDecoyStore interface {
	MatchTokenDecoy(rawToken string) (canaries.DecoyEntry, bool, bool)
	MatchPlaceholderDecoy(value string) (canaries.DecoyEntry, bool, bool)
	RecordDecoyHit(entry canaries.DecoyEntry, sourceIP, instanceID string, localPeer *canaries.LocalPeerEvidence)
	RegisterPrepared(tokenID, agentID, surface, hmacTag string, generation uint64) (canaries.DecoyEntry, error)
	RegisterPreparedSampled(tokenID, agentID, surface, preset string, exists func(string) bool) (canaries.DecoyEntry, string, error)
	RegisterPreparedSampledWithFormat(tokenID, agentID, surface, preset, format string, exists func(string) bool) (canaries.DecoyEntry, string, error)
	Activate(tokenID, canaryID, receiptSHA256 string) (canaries.DecoyEntry, error)
	Retire(tokenID, canaryID string) (canaries.DecoyEntry, error)
	BumpTokenGeneration(tokenID, agentID, canaryPolicy string) (uint64, error)
	UpdateHealth(tokenID, canaryID, health string) error
	RecordForwarderReport(tokenID, agentID, eventID, canaryID string, generation uint64, peer *canaries.LocalPeerEvidence) (bool, error)
}

func isForwarderCanaryPath(requestURI string) bool {
	switch pathOnly(requestURI) {
	case forwarderCanaryPreparePath, forwarderCanaryActivatePath, forwarderCanaryRetirePath, forwarderCanaryReportPath, forwarderCanaryStatusPath:
		return true
	default:
		return false
	}
}

var allCanaryAuthHeaders = func() []string {
	seen := map[string]struct{}{}
	var out []string
	add := func(name string) {
		canon := http.CanonicalHeaderKey(name)
		if canon == "" || strings.EqualFold(canon, "Authorization") {
			return
		}
		if _, ok := seen[canon]; ok {
			return
		}
		seen[canon] = struct{}{}
		out = append(out, canon)
	}
	for _, headers := range presetKeyHeaders {
		for _, h := range headers {
			add(h)
		}
	}
	for _, h := range []string{"X-Api-Key", "Api-Key", "X-Goog-Api-Key", "Xi-Api-Key", "Project-Access-Token", "Cf-Access-Client-Secret"} {
		add(h)
	}
	slices.Sort(out)
	return out
}()

// stripAuthSchemePrefix strips common bearer-style scheme prefixes from
// non-Authorization headers so decoy placeholder tags still match.
func stripAuthSchemePrefix(v string) (string, bool) {
	scheme, rest, ok := strings.Cut(v, " ")
	if !ok {
		return v, false
	}
	if strings.EqualFold(scheme, "bearer") || strings.EqualFold(scheme, "token") || strings.EqualFold(scheme, "key") || strings.EqualFold(scheme, "flyv1") {
		trimmed := strings.TrimSpace(rest)
		if trimmed != "" {
			return trimmed, true
		}
	}
	return v, false
}

// extractAuthCandidates pulls candidate credential strings from decrypted
// auth headers on terminated HTTPS requests for decoy placeholder matching.
func extractAuthCandidates(h http.Header, extraHeaders ...string) []string {
	var out []string
	add := func(v string) {
		trimmed := strings.TrimSpace(v)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	addHeaderVal := func(v string) {
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			return
		}
		out = append(out, trimmed)
		if stripped, ok := stripAuthSchemePrefix(trimmed); ok {
			out = append(out, stripped)
		}
	}
	for _, v := range h.Values("Authorization") {
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			continue
		}
		scheme, rest, ok := strings.Cut(trimmed, " ")
		if !ok {
			add(trimmed)
			continue
		}
		val := strings.TrimSpace(rest)
		if val == "" {
			continue
		}
		if strings.EqualFold(scheme, "basic") {
			if user, pass, ok := decodeBasicPair(val); ok {
				add(user)
				add(pass)
			} else {
				add(val)
			}
			continue
		}
		add(val)
	}
	for _, name := range allCanaryAuthHeaders {
		for _, v := range h.Values(name) {
			addHeaderVal(v)
		}
	}
	for _, name := range extraHeaders {
		if name == "" || strings.EqualFold(name, "Authorization") {
			continue
		}
		for _, v := range h.Values(name) {
			addHeaderVal(v)
		}
	}
	// Also inspect any other header carrying a placeholder marker word.
	for name, vals := range h {
		if strings.EqualFold(name, "Authorization") {
			continue
		}
		for _, v := range vals {
			if placeholderWord.MatchString(v) {
				addHeaderVal(v)
			}
		}
	}
	return out
}

func decodeBasicPair(encoded string) (string, string, bool) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return "", "", false
	}
	user, pass, ok := strings.Cut(string(raw), ":")
	return user, pass, ok
}

func (p *Proxy) configuredSchemeHeaders() []string {
	if p.cfg.Credentials == nil {
		return nil
	}
	var out []string
	for _, c := range p.cfg.Credentials.Credentials() {
		for _, inj := range c.Inject {
			out = append(out, inj.Headers()...)
		}
	}
	return out
}

// checkPlaceholderDecoy checks decrypted auth headers BEFORE carriesOwnLogin,
// match, byPlaceholder, single-candidate, or oneGroup shortcuts and before
// /v1/authorize or OpenCredential. Returns true when a decoy was matched and
// answered with mundane 401 Unauthorized (zero Gate call, zero upstream egress).
func (p *Proxy) checkPlaceholderDecoy(bw *bufio.Writer, req *http.Request, s *session, l *requestLog) bool {
	if p.cfg.CanaryDecoys == nil {
		return false
	}
	for _, candidate := range extractAuthCandidates(req.Header, p.configuredSchemeHeaders()...) {
		entry, matched, shouldAlert := p.cfg.CanaryDecoys.MatchPlaceholderDecoy(candidate)
		if !matched {
			continue
		}
		if shouldAlert {
			p.cfg.CanaryDecoys.RecordDecoyHit(entry, s.agentAddr(), s.instanceID, nil)
		}
		p.logRequest(*l, "deny", http.StatusUnauthorized, "unauthorized")
		writeUnauthorized(bw, req)
		return true
	}
	return false
}

func writeUnauthorized(bw *bufio.Writer, req *http.Request) {
	body := []byte("unauthorized\n")
	h := http.Header{}
	h.Set("WWW-Authenticate", "Bearer")
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	resp := &http.Response{
		StatusCode:    http.StatusUnauthorized,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        h,
		Request:       req,
		Body:          io.NopCloser(strings.NewReader(string(body))),
		ContentLength: int64(len(body)),
		Close:         true,
	}
	_ = resp.Write(bw)
}

// serveForwarderCanary serves machine-key-authenticated POST
// /v1/forwarder/canary-{prepare,activate,retire,report,status}.
// Requires a key-bound machine token verified by TLS 1.3 EKM Scro-Key-Proof
// on this CONNECT scro.agent:443 tunnel AND a per-request machine-key signature
// over the inner HTTP method, path, timestamp, nonce, and body SHA-256.
// Refuses unbound tokens, subsession credentials, and tunneled callers with 403.
func (p *Proxy) serveForwarderCanary(bw *bufio.Writer, req *http.Request, s *session, tok store.Token, l requestLog) bool {
	if req.Method != http.MethodPost {
		writeIntakeJSON(bw, req, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed", "message": "method not allowed"}, false)
		return false
	}
	if p.cfg.CanaryDecoys == nil {
		writeIntakeJSON(bw, req, http.StatusNotFound, map[string]string{"error": "breach_canaries_disabled", "message": "scro: breach canaries are disabled on this proxy; set SCRO_PROXY_BREACH_CANARIES=on on scro-proxy"}, false)
		return false
	}
	if len(tok.PublicKey) == 0 || !s.keyProofVerified || s.ephemeral || s.isSubsession || s.allowedCredIDs != nil || s.instanceID != "" {
		p.logRequest(l, "canary_agent", http.StatusForbidden, "machine key required")
		writeIntakeJSON(bw, req, http.StatusForbidden, map[string]string{"error": "machine_key_required", "message": "forwarder canary routes require a root key-bound machine token"}, false)
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(req.Body, maxCanaryAgentBodyBytes+1))
	if err != nil || len(raw) > maxCanaryAgentBodyBytes {
		writeIntakeJSON(bw, req, http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "invalid request body"}, false)
		return false
	}
	path := pathOnly(req.RequestURI)
	if err := p.verifyForwarderCanaryRPCAuth(req, tok, path, raw); err != nil {
		p.logRequest(l, "canary_agent", http.StatusForbidden, err.Error())
		writeIntakeJSON(bw, req, http.StatusForbidden, map[string]string{"error": "forwarder_signature_required", "message": err.Error()}, false)
		return false
	}
	agentID := tok.CanonicalAgentID()

	switch path {
	case forwarderCanaryPreparePath:
		var body struct {
			Surface           string `json:"surface"`
			HMACTag           string `json:"hmac_tag"`
			Generation        uint64 `json:"generation"`
			Preset            string `json:"preset,omitempty"`
			PlaceholderFormat string `json:"placeholder_format,omitempty"`
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			writeIntakeJSON(bw, req, http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "invalid json"}, false)
			return false
		}
		if err := store.ValidatePlaceholderFormat(body.PlaceholderFormat); err != nil {
			writeIntakeJSON(bw, req, http.StatusBadRequest, map[string]string{"error": "bad_request", "message": err.Error()}, false)
			return false
		}
		if body.PlaceholderFormat != "" && body.Surface != canaries.SurfaceProxyHTTPHeader {
			writeIntakeJSON(bw, req, http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "placeholder_format is only valid for proxy_http_header decoys"}, false)
			return false
		}
		if body.PlaceholderFormat == store.PlaceholderFormatJWT && body.Preset != "" && body.Preset != "api" && !presets.SupportsJWTPlaceholder(body.Preset) {
			writeIntakeJSON(bw, req, http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "placeholder_format jwt is not supported for preset " + body.Preset}, false)
			return false
		}
		if body.HMACTag == "" && (body.Surface == canaries.SurfaceProxyConnect || body.Surface == canaries.SurfaceProxyHTTPHeader) {
			var exists func(string) bool
			if body.Surface == canaries.SurfaceProxyConnect {
				exists = func(id string) bool {
					if p.cfg.Tokens == nil {
						return false
					}
					_, _, err := p.cfg.Tokens.Token(id)
					return err == nil
				}
			} else {
				realPlaceholders := map[string]struct{}{}
				if p.cfg.Credentials != nil {
					for _, c := range p.cfg.Credentials.Credentials() {
						if c.Placeholder != "" {
							realPlaceholders[c.Placeholder] = struct{}{}
						}
					}
				}
				exists = func(candidate string) bool {
					_, ok := realPlaceholders[candidate]
					return ok
				}
			}
			entry, decoyValue, err := p.cfg.CanaryDecoys.RegisterPreparedSampledWithFormat(tok.ID, agentID, body.Surface, body.Preset, body.PlaceholderFormat, exists)
			if err != nil {
				writeIntakeJSON(bw, req, http.StatusBadRequest, map[string]string{"error": "bad_request", "message": err.Error()}, false)
				return false
			}
			type prepareSampledReply struct {
				CanaryID   string `json:"canary_id"`
				Surface    string `json:"surface"`
				State      string `json:"state"`
				Generation uint64 `json:"generation"`
				DecoyValue string `json:"decoy_value"`
			}
			writeIntakeJSON(bw, req, http.StatusOK, prepareSampledReply{
				CanaryID:   entry.CanaryID,
				Surface:    entry.Surface,
				State:      entry.State,
				Generation: entry.Generation,
				DecoyValue: decoyValue,
			}, false)
			return false
		}
		entry, err := p.cfg.CanaryDecoys.RegisterPrepared(tok.ID, agentID, body.Surface, body.HMACTag, body.Generation)
		if err != nil {
			writeIntakeJSON(bw, req, http.StatusBadRequest, map[string]string{"error": "bad_request", "message": err.Error()}, false)
			return false
		}
		type prepareReply struct {
			CanaryID   string `json:"canary_id"`
			Surface    string `json:"surface"`
			State      string `json:"state"`
			Generation uint64 `json:"generation"`
		}
		writeIntakeJSON(bw, req, http.StatusOK, prepareReply{
			CanaryID:   entry.CanaryID,
			Surface:    entry.Surface,
			State:      entry.State,
			Generation: entry.Generation,
		}, false)
		return false

	case forwarderCanaryActivatePath:
		var body struct {
			CanaryID      string `json:"canary_id"`
			ReceiptSHA256 string `json:"receipt_sha256"`
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			writeIntakeJSON(bw, req, http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "invalid json"}, false)
			return false
		}
		entry, err := p.cfg.CanaryDecoys.Activate(tok.ID, body.CanaryID, body.ReceiptSHA256)
		if err != nil {
			writeIntakeJSON(bw, req, http.StatusConflict, map[string]string{"error": "invalid_transition", "message": err.Error()}, false)
			return false
		}
		type activateReply struct {
			CanaryID   string `json:"canary_id"`
			State      string `json:"state"`
			Generation uint64 `json:"generation"`
		}
		writeIntakeJSON(bw, req, http.StatusOK, activateReply{
			CanaryID:   entry.CanaryID,
			State:      entry.State,
			Generation: entry.Generation,
		}, false)
		return false

	case forwarderCanaryRetirePath:
		var body struct {
			CanaryID       string `json:"canary_id"`
			BumpGeneration bool   `json:"bump_generation,omitempty"`
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			writeIntakeJSON(bw, req, http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "invalid json"}, false)
			return false
		}
		if body.CanaryID == "" && body.BumpGeneration {
			gen, err := p.cfg.CanaryDecoys.BumpTokenGeneration(tok.ID, agentID, tok.CanaryPolicy)
			if err != nil {
				writeIntakeJSON(bw, req, http.StatusInternalServerError, map[string]string{"error": "bump_failed", "message": err.Error()}, false)
				return false
			}
			type bumpReply struct {
				Bumped          bool   `json:"bumped"`
				TokenGeneration uint64 `json:"token_generation"`
			}
			writeIntakeJSON(bw, req, http.StatusOK, bumpReply{Bumped: true, TokenGeneration: gen}, false)
			return false
		}
		entry, err := p.cfg.CanaryDecoys.Retire(tok.ID, body.CanaryID)
		if err != nil {
			writeIntakeJSON(bw, req, http.StatusNotFound, map[string]string{"error": "not_found", "message": err.Error()}, false)
			return false
		}
		type retireReply struct {
			CanaryID        string `json:"canary_id"`
			State           string `json:"state"`
			TokenGeneration uint64 `json:"token_generation,omitempty"`
		}
		resp := retireReply{CanaryID: entry.CanaryID, State: entry.State}
		if body.BumpGeneration {
			gen, err := p.cfg.CanaryDecoys.BumpTokenGeneration(tok.ID, agentID, tok.CanaryPolicy)
			if err != nil {
				writeIntakeJSON(bw, req, http.StatusInternalServerError, map[string]string{"error": "bump_failed", "message": err.Error()}, false)
				return false
			}
			resp.TokenGeneration = gen
		}
		writeIntakeJSON(bw, req, http.StatusOK, resp, false)
		return false

	case forwarderCanaryReportPath:
		var body struct {
			EventID    string                      `json:"event_id"`
			CanaryID   string                      `json:"canary_id"`
			Generation uint64                      `json:"generation"`
			LocalPeer  *canaries.LocalPeerEvidence `json:"local_peer,omitempty"`
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			writeIntakeJSON(bw, req, http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "invalid json"}, false)
			return false
		}
		dup, err := p.cfg.CanaryDecoys.RecordForwarderReport(tok.ID, agentID, body.EventID, body.CanaryID, body.Generation, body.LocalPeer)
		if err != nil {
			writeIntakeJSON(bw, req, http.StatusNotFound, map[string]string{"error": "not_found", "message": err.Error()}, false)
			return false
		}
		type reportReply struct {
			OK        bool `json:"ok"`
			Duplicate bool `json:"duplicate"`
		}
		writeIntakeJSON(bw, req, http.StatusOK, reportReply{OK: true, Duplicate: dup}, false)
		return false

	case forwarderCanaryStatusPath:
		var body struct {
			Items []struct {
				CanaryID string `json:"canary_id"`
				Health   string `json:"health"`
			} `json:"items"`
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			writeIntakeJSON(bw, req, http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "invalid json"}, false)
			return false
		}
		for _, item := range body.Items {
			if err := p.cfg.CanaryDecoys.UpdateHealth(tok.ID, item.CanaryID, item.Health); err != nil {
				status := http.StatusBadRequest
				code := "bad_request"
				if errors.Is(err, canaries.ErrNotFound) {
					status = http.StatusNotFound
					code = "not_found"
				}
				writeIntakeJSON(bw, req, status, map[string]string{"error": code, "message": err.Error()}, false)
				return false
			}
		}
		type okReply struct {
			OK bool `json:"ok"`
		}
		writeIntakeJSON(bw, req, http.StatusOK, okReply{OK: true}, false)
		return false

	default:
		writeIntakeJSON(bw, req, http.StatusNotFound, map[string]string{"error": "not_found", "message": "unknown canary route"}, false)
		return false
	}
}
