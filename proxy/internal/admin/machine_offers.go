package admin

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/counters"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

const (
	// MachineOfferTTL is how long an enrolled machine offer waits for one passkey tap.
	MachineOfferTTL = 10 * time.Minute
	// MachineOfferChallengeTTL bounds a challenge issued by GET /v1/machine-offers/challenge.
	MachineOfferChallengeTTL = 2 * time.Minute
	// MachineOfferReceiptTTL keeps a terminal admitted/ended status receipt for CLI polling.
	MachineOfferReceiptTTL = 5 * time.Minute
	// MaxMachineOffers caps concurrent waiting machine offers in memory.
	MaxMachineOffers = 32
	// maxMachineOffersPerIP bounds waiting offers per client IP/subnet so one IP
	// cannot exhaust the global offer table and starve other machines.
	maxMachineOffersPerIP = 2
	// MachineOfferIDSize is the byte length of a machine offer id.
	MachineOfferIDSize = 16

	machineOfferCodeDomain      = "scro/v1/machine-offer-code\x00"
	machineOfferPossessDomain   = "scro/v1/machine-offer-possess\x00"
	machineOfferChallengeDomain = "scro/v1/machine-offer-challenge\x00"

	machineOfferRatePerMin = 30.0
	machineOfferBurst      = 10.0
	machineOfferMaxIPs     = 4096
	machineOfferIdleEvict  = 5 * time.Minute
	machineOfferMaxUsed    = 4096
)

// MachineOfferCode derives the 8-digit verification code ("NNNN NNNN") that
// both the CLI and the vault page compute from the offer id, public key,
// token secret hash, and optional replace_token_id.
func MachineOfferCode(offerID, pubKeySPKI, secretSHA256 []byte, replaceTokenID string) string {
	h := sha256.New()
	h.Write([]byte(machineOfferCodeDomain))
	h.Write(offerID)
	h.Write(pubKeySPKI)
	h.Write(secretSHA256)
	h.Write([]byte{0})
	h.Write([]byte(replaceTokenID))
	sum := h.Sum(nil)
	n := binary.BigEndian.Uint32(sum[:4]) % 100_000_000
	return fmt.Sprintf("%04d %04d", n/10_000, n%10_000)
}

// MachineOfferPossessMessage builds the canonical byte string signed by the
// machine's hardware/forwarder key to prove possession during enrollment.
func MachineOfferPossessMessage(challenge []byte, agentID, keyTier string, secretSHA256, statusKeySHA256 []byte, replaceTokenID string) []byte {
	var b bytes.Buffer
	b.WriteString(machineOfferPossessDomain)
	b.Write(challenge)
	b.WriteString(strings.ToLower(agentID))
	b.WriteByte(0)
	b.WriteString(keyTier)
	b.WriteByte(0)
	b.Write(secretSHA256)
	b.Write(statusKeySHA256)
	b.WriteByte(0)
	b.WriteString(replaceTokenID)
	return b.Bytes()
}

// MachineOfferNotice is the sanitized notice emitted on GET /v1/notices for a
// waiting machine offer. Following C-offer-code-first, the untrusted proposed
// agent name is omitted from notices and the verification code leads.
type MachineOfferNotice struct {
	ID        []byte
	Code      string
	KeyTier   string
	ExpiresAt time.Time
}

type machineOfferState int

const (
	machineOfferWaiting machineOfferState = iota
	machineOfferAdmitted
	machineOfferEnded
)

type machineOffer struct {
	id              []byte
	agentID         string
	publicKey       []byte
	keyTier         string
	secretSHA256    []byte
	statusKeySHA256 []byte
	replaceTokenID  string
	remoteAddr      string
	bucketKey       string
	code            string
	createdAt       time.Time
	expiresAt       time.Time
	state           machineOfferState
	decidedAt       time.Time
	// Admitted receipt fields (never carry any secret).
	admittedTokenID   string
	admittedAgentID   string
	admittedExpiresAt time.Time
}

type machineOfferBox struct {
	mu           sync.Mutex
	challengeKey [32]byte
	usedNonces   map[string]time.Time
	offers       map[string]*machineOffer
	limiter      *machineOfferRateLimiter
}

func newMachineOfferBox(now func() time.Time) *machineOfferBox {
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		panic("admin: crypto/rand failed: " + err.Error())
	}
	return &machineOfferBox{
		usedNonces: map[string]time.Time{},
		offers:     map[string]*machineOffer{},
		limiter:    newMachineOfferRateLimiter(now),
	}
}

func (b *machineOfferBox) sweepLocked(now time.Time, unlocked bool) {
	for k, exp := range b.usedNonces {
		if !now.Before(exp) {
			delete(b.usedNonces, k)
		}
	}
	for id, o := range b.offers {
		switch o.state {
		case machineOfferWaiting:
			if !unlocked || !now.Before(o.expiresAt) {
				o.state = machineOfferEnded
				o.decidedAt = now
			}
		case machineOfferAdmitted, machineOfferEnded:
			if !now.Before(o.decidedAt.Add(MachineOfferReceiptTTL)) {
				delete(b.offers, id)
			}
		}
	}
}

func (b *machineOfferBox) closeWaiting(now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, o := range b.offers {
		if o.state == machineOfferWaiting {
			o.state = machineOfferEnded
			o.decidedAt = now
		}
	}
}

// issueChallenge creates a stateless HMAC-bound 2-minute challenge for
// machine key possession proofs.
func (b *machineOfferBox) issueChallenge(now time.Time) (challenge, nonce []byte, expiresAt time.Time, err error) {
	challenge = make([]byte, 32)
	if _, err := rand.Read(challenge); err != nil {
		return nil, nil, time.Time{}, err
	}
	ts := now.UnixNano()
	expiresAt = now.Add(MachineOfferChallengeTTL).UTC().Truncate(time.Second)
	var tsBytes [8]byte
	binary.BigEndian.PutUint64(tsBytes[:], uint64(ts))
	mac := hmac.New(sha256.New, b.challengeKey[:])
	mac.Write([]byte(machineOfferChallengeDomain))
	mac.Write(tsBytes[:])
	mac.Write(challenge)
	tag := mac.Sum(nil)
	nonce = make([]byte, 0, 8+32+32)
	nonce = append(nonce, tsBytes[:]...)
	nonce = append(nonce, challenge...)
	nonce = append(nonce, tag...)
	return challenge, nonce, expiresAt, nil
}

// redeemChallenge verifies and consumes a challenge nonce, returning its 32-byte challenge.
func (b *machineOfferBox) redeemChallenge(nonce []byte, now time.Time) ([]byte, error) {
	if len(nonce) != 8+32+32 {
		return nil, unauthorized("bad_challenge", "machine offer challenge is invalid")
	}
	ts := int64(binary.BigEndian.Uint64(nonce[:8]))
	issued := time.Unix(0, ts)
	if now.Before(issued.Add(-5*time.Second)) || !now.Before(issued.Add(MachineOfferChallengeTTL)) {
		return nil, unauthorized("bad_challenge", "machine offer challenge expired; request a new one")
	}
	challenge := nonce[8:40]
	gotTag := nonce[40:72]
	mac := hmac.New(sha256.New, b.challengeKey[:])
	mac.Write([]byte(machineOfferChallengeDomain))
	mac.Write(nonce[:8])
	mac.Write(challenge)
	wantTag := mac.Sum(nil)
	if subtle.ConstantTimeCompare(gotTag, wantTag) != 1 {
		return nil, unauthorized("bad_challenge", "machine offer challenge is invalid")
	}
	key := base64.RawURLEncoding.EncodeToString(challenge)
	if _, used := b.usedNonces[key]; used {
		return nil, unauthorized("bad_challenge", "machine offer challenge was already used")
	}
	if len(b.usedNonces) >= machineOfferMaxUsed {
		return nil, &apiError{http.StatusTooManyRequests, "rate_limited", "too many pending machine offer challenges; try again shortly"}
	}
	b.usedNonces[key] = issued.Add(MachineOfferChallengeTTL)
	return slices.Clone(challenge), nil
}

type machineOfferRateLimiter struct {
	now     func() time.Time
	mu      sync.Mutex
	buckets map[string]*moRateBucket
}

type moRateBucket struct {
	tokens   float64
	lastTime time.Time
}

func newMachineOfferRateLimiter(now func() time.Time) *machineOfferRateLimiter {
	return &machineOfferRateLimiter{now: now, buckets: map[string]*moRateBucket{}}
}

func (l *machineOfferRateLimiter) allow(addr netip.Addr) bool {
	key := "_unknown"
	if addr.IsValid() {
		key = moBucketKey(addr)
	}
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= machineOfferMaxIPs {
			l.evictLocked(now)
		}
		b = &moRateBucket{tokens: machineOfferBurst, lastTime: now}
		l.buckets[key] = b
	} else {
		elapsed := now.Sub(b.lastTime).Seconds()
		if elapsed > 0 {
			b.tokens += elapsed * (machineOfferRatePerMin / 60.0)
			if b.tokens > machineOfferBurst {
				b.tokens = machineOfferBurst
			}
			b.lastTime = now
		}
	}
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

func (l *machineOfferRateLimiter) evictLocked(now time.Time) {
	cutoff := now.Add(-machineOfferIdleEvict)
	for k, b := range l.buckets {
		if b.lastTime.Before(cutoff) {
			delete(l.buckets, k)
		}
	}
	if len(l.buckets) < machineOfferMaxIPs {
		return
	}
	var oldestKey string
	var oldestTime time.Time
	for k, b := range l.buckets {
		if oldestKey == "" || b.lastTime.Before(oldestTime) {
			oldestKey, oldestTime = k, b.lastTime
		}
	}
	if oldestKey != "" {
		delete(l.buckets, oldestKey)
	}
}

func moBucketKey(addr netip.Addr) string {
	addr = addr.Unmap().WithZone("")
	if addr.Is6() {
		if p, err := addr.Prefix(64); err == nil {
			return p.Masked().String()
		}
	}
	return addr.String()
}

// ServeEnrollHTTP serves the three public machine-offer enrollment routes when
// reached through the proxy listener's agent host (:8080) with a verified peer IP.
func (h *Handler) ServeEnrollHTTP(w http.ResponseWriter, r *http.Request, peer netip.Addr) {
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/machine-offers/challenge":
		h.machineOfferChallengeFor(w, r, peer, peer.IsValid())
	case r.Method == http.MethodPost && r.URL.Path == "/v1/machine-offers":
		h.machineOfferCreateFor(w, r, peer, peer.IsValid())
	case r.Method == http.MethodPost && r.URL.Path == "/v1/machine-offers/status":
		h.machineOfferStatusFor(w, r, peer, peer.IsValid())
	default:
		h.writeError(w, &apiError{http.StatusNotFound, "not_found", "no enrollment endpoint at this path"})
	}
}

// machineOfferChallenge serves GET /v1/machine-offers/challenge.
func (h *Handler) machineOfferChallenge(w http.ResponseWriter, r *http.Request) {
	addr, ok := viewerAddr(r, h.o.TrustedProxy)
	h.machineOfferChallengeFor(w, r, addr, ok)
}

func (h *Handler) machineOfferChallengeFor(w http.ResponseWriter, _ *http.Request, addr netip.Addr, hasAddr bool) {
	w.Header().Set("Cache-Control", "no-store")
	if !hasAddr {
		addr = netip.Addr{}
	}
	if !h.machineOffers.limiter.allow(addr) {
		h.writeError(w, &apiError{http.StatusTooManyRequests, "rate_limited", "too many machine enrollment requests; try again shortly"})
		return
	}
	ch, nonce, expiresAt, err := h.machineOffers.issueChallenge(h.o.Now())
	if err != nil {
		h.writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Challenge webauthn.Base64URL `json:"challenge"`
		Nonce     webauthn.Base64URL `json:"nonce"`
		ExpiresAt time.Time          `json:"expires_at"`
	}{ch, nonce, expiresAt})
}

// machineOfferCreate serves POST /v1/machine-offers.
func (h *Handler) machineOfferCreate(w http.ResponseWriter, r *http.Request) {
	addr, hasAddr := viewerAddr(r, h.o.TrustedProxy)
	h.machineOfferCreateFor(w, r, addr, hasAddr)
}

func (h *Handler) machineOfferCreateFor(w http.ResponseWriter, r *http.Request, addr netip.Addr, hasAddr bool) {
	w.Header().Set("Cache-Control", "no-store")
	if !hasAddr {
		addr = netip.Addr{}
	}
	if !h.machineOffers.limiter.allow(addr) {
		h.writeError(w, &apiError{http.StatusTooManyRequests, "rate_limited", "too many machine enrollment requests; try again shortly"})
		return
	}
	if h.o.Vault.State() != vault.Unlocked {
		h.writeError(w, conflict("vault_locked", "unlock the vault on your approver device before enrolling a machine"))
		return
	}
	var req struct {
		AgentID         string             `json:"agent_id"`
		PublicKey       webauthn.Base64URL `json:"public_key"`
		KeyTier         string             `json:"key_tier"`
		SecretSHA256    webauthn.Base64URL `json:"secret_sha256"`
		StatusKeySHA256 webauthn.Base64URL `json:"status_key_sha256"`
		Nonce           webauthn.Base64URL `json:"nonce"`
		Proof           webauthn.Base64URL `json:"proof"`
		ReplaceTokenID  string             `json:"replace_token_id,omitempty"`
	}
	if _, err := decodeBody(w, r, &req, MaxBodyBytes); err != nil {
		h.writeError(w, err)
		return
	}
	req.AgentID = strings.ToLower(req.AgentID)
	if !agentIDPattern.MatchString(req.AgentID) {
		h.writeError(w, badRequest("agent_id must be 1 to 64 of a-z, 0-9, '.', '_', '-', starting with a lowercase letter or digit"))
		return
	}
	pub, err := store.ParseMachinePublicKey(req.PublicKey)
	if err != nil {
		h.writeError(w, badRequest(err.Error()))
		return
	}
	if req.KeyTier == "" || store.ValidateKeyTier(req.KeyTier) != nil {
		h.writeError(w, badRequest("key_tier must be secure_enclave, tpm2, or forwarder"))
		return
	}
	if len(req.SecretSHA256) != 32 {
		h.writeError(w, badRequest("secret_sha256 must be 32 bytes"))
		return
	}
	if len(req.StatusKeySHA256) != 32 {
		h.writeError(w, badRequest("status_key_sha256 must be 32 bytes"))
		return
	}
	if len(req.Proof) != 64 {
		h.writeError(w, badRequest("proof must be a 64-byte raw P-256 signature"))
		return
	}
	if req.ReplaceTokenID != "" && !tokenIDPattern.MatchString(req.ReplaceTokenID) {
		h.writeError(w, badRequest("replace_token_id is not a token id"))
		return
	}

	now := h.o.Now()
	bucketKey := "_unknown"
	remoteStr := ""
	if hasAddr {
		bucketKey = moBucketKey(addr)
		remoteStr = addr.String()
	}
	h.machineOffers.mu.Lock()
	h.machineOffers.sweepLocked(now, h.o.Vault.State() == vault.Unlocked)
	// Cap waiting offers per IP bucket by evicting the oldest waiting offer from
	// that same IP bucket so one client cannot starve other machines.
	sameIPCount := 0
	var oldestSameIP *machineOffer
	waiting := 0
	for _, o := range h.machineOffers.offers {
		if o.state != machineOfferWaiting {
			continue
		}
		waiting++
		if o.bucketKey == bucketKey {
			sameIPCount++
			if oldestSameIP == nil || o.createdAt.Before(oldestSameIP.createdAt) {
				oldestSameIP = o
			}
		}
	}
	if sameIPCount >= maxMachineOffersPerIP && oldestSameIP != nil {
		oldestSameIP.state = machineOfferEnded
		oldestSameIP.decidedAt = now
		waiting--
	}
	if waiting >= MaxMachineOffers {
		h.machineOffers.mu.Unlock()
		h.writeError(w, &apiError{http.StatusTooManyRequests, "too_many_offers", "too many machine enrollments are waiting; accept or dismiss one on the vault page"})
		return
	}
	challenge, err := h.machineOffers.redeemChallenge(req.Nonce, now)
	if err != nil {
		h.machineOffers.mu.Unlock()
		h.writeError(w, err)
		return
	}
	msg := MachineOfferPossessMessage(challenge, req.AgentID, req.KeyTier, req.SecretSHA256, req.StatusKeySHA256, req.ReplaceTokenID)
	digest := sha256.Sum256(msg)
	rInt := new(big.Int).SetBytes(req.Proof[:32])
	sInt := new(big.Int).SetBytes(req.Proof[32:])
	if !ecdsa.Verify(pub, digest[:], rInt, sInt) {
		h.machineOffers.mu.Unlock()
		h.writeError(w, unauthorized("bad_proof", "machine key possession proof did not verify"))
		return
	}
	offerID := make([]byte, MachineOfferIDSize)
	if _, err := rand.Read(offerID); err != nil {
		h.machineOffers.mu.Unlock()
		h.writeError(w, err)
		return
	}
	code := MachineOfferCode(offerID, req.PublicKey, req.SecretSHA256, req.ReplaceTokenID)
	expiresAt := now.Add(MachineOfferTTL).UTC().Truncate(time.Second)
	idKey := base64.RawURLEncoding.EncodeToString(offerID)
	h.machineOffers.offers[idKey] = &machineOffer{
		id:              offerID,
		agentID:         req.AgentID,
		publicKey:       bytes.Clone(req.PublicKey),
		keyTier:         req.KeyTier,
		secretSHA256:    bytes.Clone(req.SecretSHA256),
		statusKeySHA256: bytes.Clone(req.StatusKeySHA256),
		replaceTokenID:  req.ReplaceTokenID,
		remoteAddr:      remoteStr,
		bucketKey:       bucketKey,
		code:            code,
		createdAt:       now,
		expiresAt:       expiresAt,
		state:           machineOfferWaiting,
	}
	h.machineOffers.mu.Unlock()
	h.o.Logger.Info("machine offer created", "code", code, "key_tier", req.KeyTier)
	writeJSON(w, http.StatusCreated, struct {
		OfferID   webauthn.Base64URL `json:"offer_id"`
		Code      string             `json:"code"`
		ExpiresAt time.Time          `json:"expires_at"`
	}{offerID, code, expiresAt})
}

type machineOfferView struct {
	OfferID         webauthn.Base64URL `json:"offer_id"`
	AgentID         string             `json:"agent_id"`
	PublicKey       webauthn.Base64URL `json:"public_key"`
	KeyTier         string             `json:"key_tier"`
	SecretSHA256    webauthn.Base64URL `json:"secret_sha256"`
	Code            string             `json:"code"`
	ReplaceTokenID  string             `json:"replace_token_id,omitempty"`
	RemoteAddr      string             `json:"remote_addr,omitempty"`
	ExpiresAt       time.Time          `json:"expires_at"`
	PublicKeySHA256 string             `json:"public_key_sha256"`
}

// machineOfferList serves GET /v1/machine-offers for vault readers.
func (h *Handler) machineOfferList(w http.ResponseWriter, _ *http.Request) {
	now := h.o.Now()
	h.machineOffers.mu.Lock()
	h.machineOffers.sweepLocked(now, h.o.Vault.State() == vault.Unlocked)
	out := make([]machineOfferView, 0)
	for _, o := range h.machineOffers.offers {
		if o.state != machineOfferWaiting {
			continue
		}
		pkSum := sha256.Sum256(o.publicKey)
		out = append(out, machineOfferView{
			OfferID:         o.id,
			AgentID:         o.agentID,
			PublicKey:       o.publicKey,
			KeyTier:         o.keyTier,
			SecretSHA256:    o.secretSHA256,
			Code:            o.code,
			ReplaceTokenID:  o.replaceTokenID,
			RemoteAddr:      o.remoteAddr,
			ExpiresAt:       o.expiresAt,
			PublicKeySHA256: hex.EncodeToString(pkSum[:]),
		})
	}
	h.machineOffers.mu.Unlock()
	slices.SortFunc(out, func(a, b machineOfferView) int {
		if a.ExpiresAt.Before(b.ExpiresAt) {
			return -1
		}
		if b.ExpiresAt.Before(a.ExpiresAt) {
			return 1
		}
		return bytes.Compare(a.OfferID, b.OfferID)
	})
	writeJSON(w, http.StatusOK, map[string]any{"offers": out})
}

// machineOfferDelete serves DELETE /v1/machine-offers/{offer_id} for vault readers.
func (h *Handler) machineOfferDelete(w http.ResponseWriter, r *http.Request) {
	rawID := r.PathValue("offer_id")
	id, err := base64.RawURLEncoding.DecodeString(rawID)
	if err != nil || len(id) != MachineOfferIDSize {
		h.writeError(w, badRequest("offer_id is invalid"))
		return
	}
	idKey := base64.RawURLEncoding.EncodeToString(id)
	now := h.o.Now()
	h.machineOffers.mu.Lock()
	h.machineOffers.sweepLocked(now, h.o.Vault.State() == vault.Unlocked)
	o, ok := h.machineOffers.offers[idKey]
	if !ok || o.state != machineOfferWaiting {
		h.machineOffers.mu.Unlock()
		h.writeError(w, &apiError{http.StatusNotFound, "not_found", "no waiting machine offer with this id"})
		return
	}
	o.state = machineOfferEnded
	o.decidedAt = now
	h.machineOffers.mu.Unlock()
	h.o.Counters.MachineOffer(counters.MachineOfferDismissed)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// machineOfferStatus serves POST /v1/machine-offers/status for CLI polling.
// Only the caller holding the status_key committed at enrollment may read it.
func (h *Handler) machineOfferStatus(w http.ResponseWriter, r *http.Request) {
	addr, ok := viewerAddr(r, h.o.TrustedProxy)
	h.machineOfferStatusFor(w, r, addr, ok)
}

func (h *Handler) machineOfferStatusFor(w http.ResponseWriter, r *http.Request, addr netip.Addr, hasAddr bool) {
	w.Header().Set("Cache-Control", "no-store")
	if !hasAddr {
		addr = netip.Addr{}
	}
	if !h.machineOffers.limiter.allow(addr) {
		h.writeError(w, &apiError{http.StatusTooManyRequests, "rate_limited", "too many status requests; try again shortly"})
		return
	}
	var req struct {
		OfferID   webauthn.Base64URL `json:"offer_id"`
		StatusKey webauthn.Base64URL `json:"status_key"`
	}
	if _, err := decodeBody(w, r, &req, MaxBodyBytes); err != nil {
		h.writeError(w, err)
		return
	}
	if len(req.OfferID) != MachineOfferIDSize || len(req.StatusKey) != 32 {
		h.writeError(w, badRequest("offer_id and status_key must be 16 and 32 bytes"))
		return
	}
	idKey := base64.RawURLEncoding.EncodeToString(req.OfferID)
	gotHash := sha256.Sum256(req.StatusKey)
	now := h.o.Now()
	h.machineOffers.mu.Lock()
	h.machineOffers.sweepLocked(now, h.o.Vault.State() == vault.Unlocked)
	o, ok := h.machineOffers.offers[idKey]
	if !ok || subtle.ConstantTimeCompare(gotHash[:], o.statusKeySHA256) != 1 {
		h.machineOffers.mu.Unlock()
		h.writeError(w, &apiError{http.StatusNotFound, "offer_status_unavailable", "machine offer status unavailable"})
		return
	}
	state := o.state
	expiresAt := o.expiresAt
	tokID := o.admittedTokenID
	agentID := o.admittedAgentID
	tokExp := o.admittedExpiresAt
	h.machineOffers.mu.Unlock()

	switch state {
	case machineOfferWaiting:
		writeJSON(w, http.StatusOK, struct {
			State     string    `json:"state"`
			ExpiresAt time.Time `json:"expires_at"`
		}{"offered", expiresAt})
	case machineOfferAdmitted:
		_, _, caSHA256 := h.caInfo()
		writeJSON(w, http.StatusOK, struct {
			State     string    `json:"state"`
			TokenID   string    `json:"token_id"`
			AgentID   string    `json:"agent_id"`
			ExpiresAt time.Time `json:"expires_at"`
			CASHA256  string    `json:"ca_sha256,omitempty"`
			ProxyHost string    `json:"proxy_host,omitempty"`
			ProxyPort int       `json:"proxy_port,omitempty"`
		}{"admitted", tokID, agentID, tokExp, caSHA256, h.o.ProxyHost, h.o.ProxyPort})
	default:
		writeJSON(w, http.StatusOK, struct {
			State string `json:"state"`
		}{"ended"})
	}
}

// ShownMachineOffers returns waiting machine offers for GET /v1/notices.
func (h *Handler) ShownMachineOffers() []MachineOfferNotice {
	now := h.o.Now()
	h.machineOffers.mu.Lock()
	defer h.machineOffers.mu.Unlock()
	h.machineOffers.sweepLocked(now, h.o.Vault.State() == vault.Unlocked)
	out := make([]MachineOfferNotice, 0)
	for _, o := range h.machineOffers.offers {
		if o.state != machineOfferWaiting {
			continue
		}
		out = append(out, MachineOfferNotice{
			ID:        bytes.Clone(o.id),
			Code:      o.code,
			KeyTier:   o.keyTier,
			ExpiresAt: o.expiresAt,
		})
	}
	slices.SortFunc(out, func(a, b MachineOfferNotice) int {
		if a.ExpiresAt.Before(b.ExpiresAt) {
			return -1
		}
		if b.ExpiresAt.Before(a.ExpiresAt) {
			return 1
		}
		return bytes.Compare(a.ID, b.ID)
	})
	return out
}

// checkMachineOffer validates that body (and revokes, for token.replace)
// matches a waiting machine offer.
// Caller holds h.mu; acquires h.machineOffers.mu after h.mu.
func (h *Handler) checkMachineOffer(body *tokenMintAction, revokes string) error {
	idKey := base64.RawURLEncoding.EncodeToString(body.Offer)
	now := h.o.Now()
	h.machineOffers.mu.Lock()
	defer h.machineOffers.mu.Unlock()
	h.machineOffers.sweepLocked(now, h.o.Vault.State() == vault.Unlocked)
	o, ok := h.machineOffers.offers[idKey]
	if !ok || o.state != machineOfferWaiting {
		return conflict("offer_gone", "this machine enrollment expired or was already completed")
	}
	if !bytes.Equal(o.publicKey, body.PublicKey) || o.keyTier != body.KeyTier || !bytes.Equal(o.secretSHA256, body.SecretSHA256) {
		return badRequest("machine offer fields do not match the waiting offer")
	}
	if o.replaceTokenID != "" && revokes != o.replaceTokenID {
		return badRequest("this machine offer must replace token " + o.replaceTokenID)
	}
	return nil
}

// admitMachineOffer marks a waiting machine offer admitted after commit.
func (h *Handler) admitMachineOffer(offerID []byte, tok store.Token) {
	idKey := base64.RawURLEncoding.EncodeToString(offerID)
	now := h.o.Now()
	h.machineOffers.mu.Lock()
	defer h.machineOffers.mu.Unlock()
	if o, ok := h.machineOffers.offers[idKey]; ok && o.state == machineOfferWaiting {
		h.o.Counters.MachineOffer(counters.MachineOfferAccepted)
		o.state = machineOfferAdmitted
		o.decidedAt = now
		o.admittedTokenID = tok.ID
		o.admittedAgentID = tok.CanonicalAgentID()
		o.admittedExpiresAt = tok.ExpiresAt
	}
}
