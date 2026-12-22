package proxy

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/store"
)

const (
	// KeyProofHeader carries the ECDSA P-256 possession proof bound to TLS 1.3
	// ExportKeyingMaterial on CONNECT.
	KeyProofHeader = "Scro-Key-Proof"
	// KeyProofExporterLabel is the RFC 8446 §7.5 exporter label shared by
	// scro forwarder and scro-proxy.
	KeyProofExporterLabel = "EXPORTER-scro-connect-v1"
	// KeyProofExporterLen is the exporter output length in bytes.
	KeyProofExporterLen = 32
	// KeyProofDomain separates CONNECT key proofs from other signatures.
	KeyProofDomain = "scro/v1/connect-key\x00"
	// KeyProofH2MuxTarget is the target field signed for persistent HTTP/2
	// CONNECT multiplexing over one TLS 1.3 connection.
	KeyProofH2MuxTarget = "*"

	maxKeyProofClaimsBytes = 4096
	maxKeyProofHeaderBytes = 8192
	maxAllowedCredIDs      = 128
	maxAncestorSuffixes    = 4

	keyProofRefusal = "scro: machine token requires its enrolled machine key"
)

// errKeyProofExpired indicates a structurally valid proof whose ECDSA P-256
// signature verified under the enrolled machine key, but whose subsession
// ExpiresAt timestamp has already passed.
var errKeyProofExpired = errors.New("session expired")

// keyProofFailure classifies a verifyConnectKeyProof outcome so Proxy can
// distinguish calibrated anomaly incidents from aggregate diagnostics.
type keyProofFailure int

const (
	keyProofFailNone keyProofFailure = iota
	keyProofFailMismatch
	keyProofFailExpired
	keyProofFailUnbound
)

// KeyProofClaims are optional forwarder-signed session and attenuation claims
// carried in Scro-Key-Proof. AllowedCredentialIDs uses a pointer so nil
// (unrestricted token credentials, encoded as "*") is strictly distinct from
// &[]string{} (explicit zero-credential subset, encoded as "set:").
// AncestorSuffixes records originating session suffixes when a subsession spawns
// an isolated child group, so blocks on any ancestor still stop the child.
type KeyProofClaims struct {
	InstanceSuffix       string    `json:"instance_suffix,omitempty"`
	AncestorSuffixes     []string  `json:"ancestor_suffixes,omitempty"`
	AllowedCredentialIDs *[]string `json:"allowed_credential_ids,omitempty"`
	ExpiresAt            int64     `json:"expires_at,omitempty"`
	DisplayHint          string    `json:"display_hint,omitempty"`
}

// KeyProofCredScope encodes allowedCredIDs unambiguously: "*" when nil
// (unrestricted), or "set:" + comma-separated sorted ids (so an explicit empty
// slice encodes as "set:", never collapsing into unrestricted "*").
func KeyProofCredScope(allowedCredIDs *[]string) string {
	if allowedCredIDs == nil {
		return "*"
	}
	return "set:" + strings.Join(*allowedCredIDs, ",")
}

// KeyProofMessage builds the canonical byte string signed by the machine key
// for a CONNECT request over a TLS 1.3 connection with exporter bytes ekm.
func KeyProofMessage(ekm []byte, tokenID, agentID, target, instanceSuffix string, allowedCredIDs *[]string, expiresAt int64, displayHint string, ancestorSuffixes ...string) []byte {
	var b bytes.Buffer
	b.WriteString(KeyProofDomain)
	b.Write(ekm)
	b.WriteString(tokenID)
	b.WriteByte(0)
	b.WriteString(strings.ToLower(agentID))
	b.WriteByte(0)
	b.WriteString(target)
	b.WriteByte(0)
	b.WriteString(instanceSuffix)
	b.WriteByte(0)
	b.WriteString(KeyProofCredScope(allowedCredIDs))
	b.WriteByte(0)
	b.WriteString(strconv.FormatInt(expiresAt, 10))
	b.WriteByte(0)
	b.WriteString(store.SanitizeDisplayHint(displayHint))
	if len(ancestorSuffixes) > 0 {
		b.WriteByte(0)
		b.WriteString(strings.Join(ancestorSuffixes, ","))
	}
	return b.Bytes()
}

// SignKeyProof produces a Scro-Key-Proof header value using priv.
func SignKeyProof(priv *ecdsa.PrivateKey, ekm []byte, tokenID, agentID, target string, claims *KeyProofClaims) (string, error) {
	if len(ekm) != KeyProofExporterLen {
		return "", errors.New("ekm must be 32 bytes")
	}
	var suffix string
	var ancestors []string
	var allowed *[]string
	var expiresAt int64
	var displayHint string
	var claimsEnc string
	if claims != nil && (claims.InstanceSuffix != "" || len(claims.AncestorSuffixes) > 0 || claims.AllowedCredentialIDs != nil || claims.ExpiresAt != 0 || claims.DisplayHint != "") {
		c := *claims
		c.DisplayHint = store.SanitizeDisplayHint(c.DisplayHint)
		if c.AllowedCredentialIDs != nil {
			cloned := slices.Clone(*c.AllowedCredentialIDs)
			if cloned == nil {
				cloned = []string{}
			}
			slices.Sort(cloned)
			c.AllowedCredentialIDs = &cloned
		}
		if len(c.AncestorSuffixes) > 0 {
			c.AncestorSuffixes = slices.Clone(c.AncestorSuffixes)
		}
		if err := validateKeyProofClaims(&c); err != nil {
			return "", err
		}
		raw, err := json.Marshal(c)
		if err != nil {
			return "", err
		}
		claimsEnc = base64.RawURLEncoding.EncodeToString(raw)
		suffix = c.InstanceSuffix
		ancestors = c.AncestorSuffixes
		allowed = c.AllowedCredentialIDs
		expiresAt = c.ExpiresAt
		displayHint = c.DisplayHint
	}
	msg := KeyProofMessage(ekm, tokenID, agentID, target, suffix, allowed, expiresAt, displayHint, ancestors...)
	digest := sha256.Sum256(msg)
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	out := "v1." + base64.RawURLEncoding.EncodeToString(sig)
	if claimsEnc != "" {
		out += "." + claimsEnc
	}
	return out, nil
}

// VerifyKeyProof verifies a Scro-Key-Proof header against pub, ekm, tokenID,
// agentID, target, and current time now. It returns validated claims.
func VerifyKeyProof(headerVal string, pub *ecdsa.PublicKey, ekm []byte, tokenID, agentID, target string, now time.Time) (KeyProofClaims, error) {
	if len(headerVal) == 0 || len(headerVal) > maxKeyProofHeaderBytes {
		return KeyProofClaims{}, errors.New("invalid key proof length")
	}
	if len(ekm) != KeyProofExporterLen {
		return KeyProofClaims{}, errors.New("invalid exporter keying material")
	}
	parts := strings.Split(headerVal, ".")
	if len(parts) != 2 && len(parts) != 3 {
		return KeyProofClaims{}, errors.New("malformed key proof")
	}
	if parts[0] != "v1" {
		return KeyProofClaims{}, errors.New("unsupported key proof version")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(sig) != 64 {
		return KeyProofClaims{}, errors.New("invalid key proof signature encoding")
	}
	var claims KeyProofClaims
	if len(parts) == 3 {
		raw, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil || len(raw) == 0 || len(raw) > maxKeyProofClaimsBytes {
			return KeyProofClaims{}, errors.New("invalid key proof claims encoding")
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&claims); err != nil {
			return KeyProofClaims{}, errors.New("invalid key proof claims JSON")
		}
		if _, err := dec.Token(); err != io.EOF {
			return KeyProofClaims{}, errors.New("trailing data in key proof claims")
		}
		if err := validateKeyProofClaims(&claims); err != nil {
			return KeyProofClaims{}, err
		}
	}
	sanitizedHint := store.SanitizeDisplayHint(claims.DisplayHint)
	if claims.DisplayHint != sanitizedHint {
		return KeyProofClaims{}, errors.New("display_hint is not sanitized")
	}
	msg := KeyProofMessage(ekm, tokenID, agentID, target, claims.InstanceSuffix, claims.AllowedCredentialIDs, claims.ExpiresAt, sanitizedHint, claims.AncestorSuffixes...)
	digest := sha256.Sum256(msg)
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	// Verify the ECDSA P-256 signature before checking ExpiresAt so an expired
	// subsession carrying a valid signature is tracked as a diagnostic rather
	// than a stolen-token mismatch anomaly.
	if !ecdsa.Verify(pub, digest[:], r, s) {
		return KeyProofClaims{}, errors.New("key proof signature mismatch")
	}
	if claims.ExpiresAt > 0 && !now.Before(time.Unix(claims.ExpiresAt, 0)) {
		return KeyProofClaims{}, errKeyProofExpired
	}
	claims.DisplayHint = sanitizedHint
	return claims, nil
}

func validateKeyProofClaims(c *KeyProofClaims) error {
	if c.InstanceSuffix != "" && !store.ValidForwarderSuffix(c.InstanceSuffix) {
		return errors.New("invalid instance_suffix")
	}
	if len(c.AncestorSuffixes) > maxAncestorSuffixes {
		return errors.New("too many ancestor_suffixes")
	}
	if len(c.AncestorSuffixes) > 0 && c.InstanceSuffix == "" {
		return errors.New("ancestor_suffixes require instance_suffix")
	}
	for i, anc := range c.AncestorSuffixes {
		if !store.ValidForwarderSuffix(anc) {
			return errors.New("invalid ancestor_suffix")
		}
		if anc == c.InstanceSuffix {
			return errors.New("ancestor_suffix duplicates instance_suffix")
		}
		for j := 0; j < i; j++ {
			if c.AncestorSuffixes[j] == anc {
				return errors.New("duplicate ancestor_suffix")
			}
		}
	}
	if c.ExpiresAt < 0 {
		return errors.New("invalid expires_at")
	}
	if c.AllowedCredentialIDs != nil {
		ids := *c.AllowedCredentialIDs
		if len(ids) > maxAllowedCredIDs {
			return errors.New("too many allowed_credential_ids")
		}
		for i, id := range ids {
			if id == "" || len(id) > 64 || strings.ContainsAny(id, ",\x00") {
				return errors.New("invalid allowed_credential_id")
			}
			if i > 0 && ids[i-1] >= id {
				return errors.New("allowed_credential_ids must be sorted and unique")
			}
		}
	}
	return nil
}

// tlsStateKey carries the TLS ConnectionState across D128 retryConn wrappers
// so a post-407 retry on a kept-open TLS 1.3 connection still verifies EKM.
type tlsStateKey struct{}

func requestTLSState(r *http.Request) *tls.ConnectionState {
	if r.TLS != nil {
		return r.TLS
	}
	if cs, ok := r.Context().Value(tlsStateKey{}).(*tls.ConnectionState); ok {
		return cs
	}
	return nil
}

// verifyConnectKeyProof verifies Scro-Key-Proof on an incoming CONNECT request.
// When tok.PublicKey is empty, any supplied Scro-Key-Proof is rejected so an
// attenuated client fails closed against a non-key-bound token.
func verifyConnectKeyProof(r *http.Request, tok store.Token, connectTarget string, now time.Time) (claims KeyProofClaims, verified bool, refusal string) {
	c, v, ref, _ := verifyConnectKeyProofDetailed(r, tok, connectTarget, now)
	return c, v, ref
}

func verifyConnectKeyProofDetailed(r *http.Request, tok store.Token, connectTarget string, now time.Time) (claims KeyProofClaims, verified bool, refusal string, failure keyProofFailure) {
	vals := r.Header.Values(KeyProofHeader)
	if len(tok.PublicKey) == 0 {
		if len(vals) > 0 {
			return KeyProofClaims{}, false, keyProofRefusal, keyProofFailUnbound
		}
		return KeyProofClaims{}, false, "", keyProofFailNone
	}
	tlsState := requestTLSState(r)
	if len(vals) != 1 || tlsState == nil || tlsState.Version != tls.VersionTLS13 {
		return KeyProofClaims{}, false, keyProofRefusal, keyProofFailMismatch
	}
	ekm, err := tlsState.ExportKeyingMaterial(KeyProofExporterLabel, nil, KeyProofExporterLen)
	if err != nil || len(ekm) != KeyProofExporterLen {
		return KeyProofClaims{}, false, keyProofRefusal, keyProofFailMismatch
	}
	pub, err := store.ParseMachinePublicKey(tok.PublicKey)
	if err != nil {
		return KeyProofClaims{}, false, keyProofRefusal, keyProofFailMismatch
	}
	target := strings.ToLower(undotted(connectTarget))
	if r.ProtoMajor == 2 {
		c, err := VerifyKeyProof(vals[0], pub, ekm, tok.ID, tok.CanonicalAgentID(), KeyProofH2MuxTarget, now)
		if err == nil {
			return c, true, "", keyProofFailNone
		}
		if errors.Is(err, errKeyProofExpired) {
			return KeyProofClaims{}, false, keyProofRefusal, keyProofFailExpired
		}
	}
	c, err := VerifyKeyProof(vals[0], pub, ekm, tok.ID, tok.CanonicalAgentID(), target, now)
	if err != nil {
		if errors.Is(err, errKeyProofExpired) {
			return KeyProofClaims{}, false, keyProofRefusal, keyProofFailExpired
		}
		return KeyProofClaims{}, false, keyProofRefusal, keyProofFailMismatch
	}
	return c, true, "", keyProofFailNone
}

// effectiveToken returns a copy of tok whose Credentials are intersected with
// allowed when allowed is non-nil (an explicit empty slice yields zero
// credentials, never falling back to unrestricted).
func effectiveToken(tok store.Token, allowed *[]string) store.Token {
	if allowed == nil {
		return tok
	}
	list := *allowed
	filtered := make([]string, 0, len(list))
	for _, id := range tok.Credentials {
		if slices.Contains(list, id) {
			filtered = append(filtered, id)
		}
	}
	tok.Credentials = filtered
	return tok
}

// h2StreamConn adapts an HTTP/2 CONNECT stream (r.Body + http.ResponseWriter)
// to net.Conn so both blind tunnels and TLS-terminated sessions work over H2.
// A single reader goroutine drains r.Body into chunks so SetReadDeadline (used
// by clientWatch and idleTimeout) can cancel a pending Read without losing
// bytes or leaking goroutines.
type h2StreamConn struct {
	ctx    context.Context
	cancel context.CancelFunc
	r      io.ReadCloser
	w      http.ResponseWriter
	rc     *http.ResponseController
	local  net.Addr
	remote net.Addr

	wmu       sync.Mutex
	closed    bool
	closeOnce sync.Once
	closedCh  chan struct{}

	rmu          sync.Mutex
	readDeadline time.Time
	readWakeCh   chan struct{}
	chunks       chan h2ReadChunk
	pending      []byte
	eofErr       error
}

type h2ReadChunk struct {
	data []byte
	err  error
}

type h2Addr string

func (a h2Addr) Network() string { return "tcp" }
func (a h2Addr) String() string  { return string(a) }

func newH2StreamConn(w http.ResponseWriter, r *http.Request) *h2StreamConn {
	ctx, cancel := context.WithCancel(r.Context())
	rc := http.NewResponseController(w)
	local := h2Addr("h2-local")
	if la, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok && la != nil {
		local = h2Addr(la.String())
	}
	c := &h2StreamConn{
		ctx:        ctx,
		cancel:     cancel,
		r:          r.Body,
		w:          w,
		rc:         rc,
		local:      local,
		remote:     h2Addr(r.RemoteAddr),
		closedCh:   make(chan struct{}),
		readWakeCh: make(chan struct{}, 1),
		chunks:     make(chan h2ReadChunk, 1),
	}
	go c.readLoop()
	return c
}

func (c *h2StreamConn) readLoop() {
	defer close(c.chunks)
	buf := make([]byte, 32*1024)
	for {
		n, err := c.r.Read(buf)
		var data []byte
		if n > 0 {
			data = append([]byte(nil), buf[:n]...)
		}
		if n > 0 || err != nil {
			select {
			case c.chunks <- h2ReadChunk{data: data, err: err}:
			case <-c.closedCh:
				return
			case <-c.ctx.Done():
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func (c *h2StreamConn) Read(b []byte) (int, error) {
	if len(c.pending) > 0 {
		n := copy(b, c.pending)
		c.pending = c.pending[n:]
		return n, nil
	}
	if c.eofErr != nil {
		return 0, c.eofErr
	}
	for {
		c.rmu.Lock()
		dl := c.readDeadline
		c.rmu.Unlock()
		var timerCh <-chan time.Time
		var timer *time.Timer
		if !dl.IsZero() {
			d := time.Until(dl)
			if d <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(d)
			timerCh = timer.C
		}
		select {
		case chunk, ok := <-c.chunks:
			if timer != nil {
				timer.Stop()
			}
			if !ok {
				c.eofErr = io.EOF
				return 0, io.EOF
			}
			if chunk.err != nil {
				c.eofErr = chunk.err
			}
			if len(chunk.data) > 0 {
				n := copy(b, chunk.data)
				if n < len(chunk.data) {
					c.pending = chunk.data[n:]
				}
				return n, nil
			}
			return 0, chunk.err
		case <-c.readWakeCh:
			if timer != nil {
				timer.Stop()
			}
			continue
		case <-timerCh:
			return 0, os.ErrDeadlineExceeded
		case <-c.closedCh:
			if timer != nil {
				timer.Stop()
			}
			return 0, net.ErrClosed
		case <-c.ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return 0, io.EOF
		}
	}
}

func (c *h2StreamConn) Write(b []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	select {
	case <-c.ctx.Done():
		return 0, net.ErrClosed
	default:
	}
	n, err := c.w.Write(b)
	if err != nil {
		return n, err
	}
	_ = c.rc.Flush()
	return n, nil
}

func (c *h2StreamConn) Close() error {
	c.closeOnce.Do(func() {
		c.wmu.Lock()
		c.closed = true
		c.wmu.Unlock()
		close(c.closedCh)
		c.cancel()
		_ = c.r.Close()
	})
	return nil
}

func (c *h2StreamConn) LocalAddr() net.Addr  { return c.local }
func (c *h2StreamConn) RemoteAddr() net.Addr { return c.remote }

func (c *h2StreamConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

func (c *h2StreamConn) SetReadDeadline(t time.Time) error {
	c.rmu.Lock()
	c.readDeadline = t
	c.rmu.Unlock()
	select {
	case c.readWakeCh <- struct{}{}:
	default:
	}
	return nil
}

func (c *h2StreamConn) SetWriteDeadline(t time.Time) error {
	return c.rc.SetWriteDeadline(t)
}

// ActiveSession summarizes a recently active forwarder session/group under a
// machine token for the vault page's Block modal.
type ActiveSession struct {
	InstanceID  string    `json:"instance_id"`
	GroupID     string    `json:"group_id"`
	DisplayHint string    `json:"display_hint,omitempty"`
	LastSeen    time.Time `json:"last_seen"`
}

const (
	activeSessionTTL       = time.Hour
	maxActiveSessionsAgent = 64
)

type sessionTracker struct {
	mu      sync.Mutex
	byAgent map[string]map[string]ActiveSession
}

func newSessionTracker() *sessionTracker {
	return &sessionTracker{byAgent: map[string]map[string]ActiveSession{}}
}

func (t *sessionTracker) Record(agentID, instanceID, displayHint string, now time.Time) {
	if agentID == "" || instanceID == "" || !strings.HasPrefix(instanceID, store.ForwarderInstancePrefix) {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	m := t.byAgent[agentID]
	if m == nil {
		m = map[string]ActiveSession{}
		t.byAgent[agentID] = m
	}
	cutoff := now.Add(-activeSessionTTL)
	for k, v := range m {
		if v.LastSeen.Before(cutoff) {
			delete(m, k)
		}
	}
	if len(m) >= maxActiveSessionsAgent {
		if _, exists := m[instanceID]; !exists {
			var oldestKey string
			var oldest time.Time
			for k, v := range m {
				if oldestKey == "" || v.LastSeen.Before(oldest) {
					oldestKey, oldest = k, v.LastSeen
				}
			}
			if oldestKey != "" {
				delete(m, oldestKey)
			}
		}
	}
	m[instanceID] = ActiveSession{
		InstanceID:  instanceID,
		GroupID:     store.GroupOfInstance(instanceID),
		DisplayHint: displayHint,
		LastSeen:    now.UTC().Truncate(time.Second),
	}
}

func (t *sessionTracker) List(agentID string, now time.Time) []ActiveSession {
	t.mu.Lock()
	defer t.mu.Unlock()
	m := t.byAgent[agentID]
	if len(m) == 0 {
		return nil
	}
	cutoff := now.Add(-activeSessionTTL)
	out := make([]ActiveSession, 0, len(m))
	for k, v := range m {
		if v.LastSeen.Before(cutoff) {
			delete(m, k)
			continue
		}
		out = append(out, v)
	}
	slices.SortFunc(out, func(a, b ActiveSession) int {
		if a.LastSeen.After(b.LastSeen) {
			return -1
		}
		if b.LastSeen.After(a.LastSeen) {
			return 1
		}
		return strings.Compare(a.InstanceID, b.InstanceID)
	})
	return out
}
