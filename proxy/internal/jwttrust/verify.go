package jwttrust

import (
	"bytes"
	"container/heap"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/store"
)

const (
	// MaxJWTBytes bounds an inbound JWT before parsing.
	MaxJWTBytes = 16 << 10
	// MaxJWKSResponseBytes bounds discovery and JWKS fetches.
	MaxJWKSResponseBytes = 256 << 10
	// DefaultClockSkew allows 60 seconds of skew on exp, nbf, iat.
	DefaultClockSkew = 60 * time.Second
	// MaxJWTLifetime caps how far in the future a JWT's exp may sit (H3).
	MaxJWTLifetime = 24 * time.Hour
	// DefaultJWKSCacheTTL is how long fetched JWKS stay cached.
	DefaultJWKSCacheTTL = 15 * time.Minute
	// ErrJWKSAddressRefused is returned when the JWKS client network guard
	// rejects every resolved IP address for an issuer or JWKS host.
	ErrJWKSAddressRefused = "network guard refused JWKS address"
	// UnknownKIDCooldown bounds unknown-kid JWKS refetches per issuer.
	UnknownKIDCooldown = 5 * time.Minute
	// MaxJTICacheEntries caps total in-memory single-use jti replay memory.
	MaxJTICacheEntries = 65536
	// MaxJTIsPerTrust caps single-use jti replay memory per trust so one noisy
	// trust cannot starve other trusts.
	MaxJTIsPerTrust = 4096
	// TrustExchangeRatePerMin is the steady-state per-trust exchange limit after verification.
	TrustExchangeRatePerMin = 60
	// TrustExchangeBurst is the burst per-trust exchange limit after verification.
	TrustExchangeBurst = 20
	// MaxRSAModulusBits caps accepted JWK RSA key size against CPU DoS (M2).
	MaxRSAModulusBits = 8192
)

// The codes of a JWT whose signature no stored trust's issuer vouches for.
const (
	CodeUnverified      = "unverified"
	CodeJWKSUnavailable = "jwks_unavailable"
)

// VerifyError describes why a JWT exchange failed, with HTTP status and code.
type VerifyError struct {
	Status  int
	Code    string
	Message string
}

func (e *VerifyError) Error() string { return e.Code + ": " + e.Message }

// VerifiedResult is the verified identity produced by Verifier.Verify.
type VerifiedResult struct {
	Trust       store.JWTTrust
	Issuer      string
	Sub         string
	JTI         string
	ExpiresAt   time.Time
	InstanceID  string
	DisplayHint string
	// Control is true when sub matched trust.ControlSub: caller answers 200 OK
	// and mints no ephemeral token.
	Control bool
}

// Verifier verifies inbound JWTs against stored JWTTrusts using cached JWKS
// and an in-memory single-use jti replay cache.
type Verifier struct {
	client             *http.Client
	now                func() time.Time
	clockSkew          time.Duration
	cacheTTL           time.Duration
	unknownKIDCooldown time.Duration
	// allowInsecureHTTP is used only by tests with httptest servers.
	allowInsecureHTTP bool

	jwksMu   sync.Mutex
	jwks     map[string]*jwksCacheEntry
	inflight map[string]*jwksFetchCall

	jtiMu           sync.Mutex
	jtis            map[string]jtiEntry
	jtiCountByTrust map[string]int
	jtiSeq          uint64
	jtiHeap         jtiExpiryHeap
	maxJTIsPerTrust int
	maxJTIsGlobal   int

	trustRateMu sync.Mutex
	trustRates  map[string]*trustRateBucket
}

type jtiEntry struct {
	trustID string
	exp     time.Time
	seq     uint64
}

type trustRateBucket struct {
	tokens float64
	last   time.Time
}

type jwksFetchCall struct {
	done chan struct{}
	keys []jwkKey
	err  error
}

type jtiExpiryItem struct {
	key string
	exp time.Time
	seq uint64
}

type jtiExpiryHeap []jtiExpiryItem

func (h jtiExpiryHeap) Len() int           { return len(h) }
func (h jtiExpiryHeap) Less(i, j int) bool { return h[i].exp.Before(h[j].exp) }
func (h jtiExpiryHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *jtiExpiryHeap) Push(x any)        { *h = append(*h, x.(jtiExpiryItem)) }
func (h *jtiExpiryHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	*h = old[:n-1]
	return item
}

// Options configures a Verifier.
type Options struct {
	Client             *http.Client
	Now                func() time.Time
	ClockSkew          time.Duration
	CacheTTL           time.Duration
	UnknownKIDCooldown time.Duration
	MaxJTIsPerTrust    int
	MaxJTIsGlobal      int
	AllowInsecureHTTP  bool
}

// GuardedClientOptions configures an SSRF-guarded HTTP client strictly for
// OIDC discovery and JWKS fetches. AllowCIDRs permits explicitly allowlisted
// internal IdP subnets (such as RFC 1918 Keycloak/Vault/SPIRE endpoints) while
// still blocking local interface addresses, SelfAddrs, and GateProcess.
type GuardedClientOptions struct {
	AllowCIDRs     []netip.Prefix
	SelfAddrs      []netip.Prefix
	GateHost       string
	GatePort       uint16
	UpstreamRoots  *x509.CertPool
	Timeout        time.Duration
	IsPublic       func(netip.Addr) bool
	IsBlocked      func(netip.AddrPort) bool
	LookupIP       func(ctx context.Context, network, host string) ([]netip.Addr, error)
	InterfaceAddrs func() ([]net.Addr, error)
	Dial           func(ctx context.Context, network, address string) (net.Conn, error)
	// OverrideDial, when non-nil, bypasses the IP guard (used strictly for test hooks).
	OverrideDial func(ctx context.Context, network, address string) (net.Conn, error)
}

var jwksForbiddenPrefixes = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("168.63.129.16/32"),
	netip.MustParsePrefix("161.26.0.0/16"),
	netip.MustParsePrefix("166.8.0.0/14"),
}

// JWKSAddrAllowed reports whether ip is permitted for an OIDC discovery or
// JWKS fetch. Loopback, link-local, IMDS, cloud-internal metadata endpoints,
// unspecified, and multicast addresses are unconditionally rejected before
// checking allowCIDRs or isPublic. Wildcard prefixes (0.0.0.0/0, ::/0) are
// ignored defensively.
func JWKSAddrAllowed(ip netip.Addr, allowCIDRs []netip.Prefix, isPublic func(netip.Addr) bool) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return false
	}
	for _, forbidden := range jwksForbiddenPrefixes {
		if forbidden.Contains(ip) {
			return false
		}
	}
	if isPublic != nil && isPublic(ip) {
		return true
	}
	for _, p := range allowCIDRs {
		if !p.IsValid() || p.Bits() == 0 || p.Addr().Is4In6() {
			continue
		}
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// NewGuardedHTTPClient returns an HTTP client for OIDC discovery and JWKS
// fetches that resolves once, refuses non-public addresses unless explicitly
// matched by o.AllowCIDRs, always refuses interface addresses, SelfAddrs, and
// the configured gate process host/port, disables redirects, and requires TLS 1.2+.
func NewGuardedHTTPClient(o GuardedClientOptions) *http.Client {
	baseDial := o.Dial
	if baseDial == nil {
		d := &net.Dialer{Timeout: 10 * time.Second}
		baseDial = d.DialContext
	}
	lookupIP := o.LookupIP
	if lookupIP == nil {
		lookupIP = net.DefaultResolver.LookupNetIP
	}
	ifaceAddrs := o.InterfaceAddrs
	if ifaceAddrs == nil {
		ifaceAddrs = net.InterfaceAddrs
	}
	selfPrefixes := slices.Clone(o.SelfAddrs)
	allowCIDRs := slices.Clone(o.AllowCIDRs)
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	guardedDial := func(ctx context.Context, network, address string) (net.Conn, error) {
		if o.OverrideDial != nil {
			return o.OverrideDial(ctx, network, address)
		}
		host, portStr, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		port64, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil {
			return nil, err
		}
		port := uint16(port64)
		var addrs []netip.Addr
		if a, err := netip.ParseAddr(host); err == nil {
			addrs = []netip.Addr{a.Unmap()}
		} else {
			ips, err := lookupIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			for _, ip := range ips {
				addrs = append(addrs, ip.Unmap())
			}
		}
		ifAddrs, err := ifaceAddrs()
		if err != nil {
			return nil, errors.New("network guard: cannot list interface addresses")
		}
		localSet := map[netip.Addr]struct{}{}
		for _, a := range ifAddrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				localSet[p.Addr().Unmap()] = struct{}{}
			}
		}
		gateSet := map[netip.AddrPort]struct{}{}
		if o.GateHost != "" && o.GatePort != 0 {
			if a, err := netip.ParseAddr(o.GateHost); err == nil {
				gateSet[netip.AddrPortFrom(a.Unmap(), o.GatePort)] = struct{}{}
			} else {
				ips, err := lookupIP(ctx, "ip", o.GateHost)
				if err != nil {
					return nil, errors.New("network guard: cannot resolve the gate process")
				}
				for _, ip := range ips {
					gateSet[netip.AddrPortFrom(ip.Unmap(), o.GatePort)] = struct{}{}
				}
			}
		}
		var lastErr error
		for _, ip := range addrs {
			if !JWKSAddrAllowed(ip, allowCIDRs, o.IsPublic) {
				continue
			}
			if _, ok := localSet[ip]; ok {
				continue
			}
			if slices.ContainsFunc(selfPrefixes, func(p netip.Prefix) bool { return p.Contains(ip) }) {
				continue
			}
			ap := netip.AddrPortFrom(ip, port)
			if _, ok := gateSet[ap]; ok || (o.IsBlocked != nil && o.IsBlocked(ap)) {
				continue
			}
			c, err := baseDial(ctx, "tcp", ap.String())
			if err == nil {
				return c, nil
			}
			lastErr = err
		}
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, errors.New(ErrJWKSAddressRefused)
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext:         guardedDial,
			TLSClientConfig:     &tls.Config{RootCAs: o.UpstreamRoots, MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout: 10 * time.Second,
			ForceAttemptHTTP2:   true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

type jwksCacheEntry struct {
	jwksURI     string
	keys        []jwkKey
	fetchedAt   time.Time
	expiresAt   time.Time
	lastRefetch time.Time
}

type jwkKey struct {
	KID string
	Alg string
	Use string
	Pub crypto.PublicKey
}

// NewVerifier creates a JWKS-backed JWT verifier using stdlib crypto only.
func NewVerifier(o Options) *Verifier {
	c := o.Client
	if c == nil {
		c = &http.Client{
			Timeout:       10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	} else {
		cp := *c
		cp.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		if cp.Timeout <= 0 {
			cp.Timeout = 10 * time.Second
		}
		c = &cp
	}
	now := o.Now
	if now == nil {
		now = time.Now
	}
	skew := o.ClockSkew
	if skew <= 0 {
		skew = DefaultClockSkew
	}
	cacheTTL := o.CacheTTL
	if cacheTTL <= 0 {
		cacheTTL = DefaultJWKSCacheTTL
	}
	cooldown := o.UnknownKIDCooldown
	if cooldown <= 0 {
		cooldown = UnknownKIDCooldown
	}
	maxPerTrust := o.MaxJTIsPerTrust
	if maxPerTrust <= 0 {
		maxPerTrust = MaxJTIsPerTrust
	}
	maxGlobal := o.MaxJTIsGlobal
	if maxGlobal <= 0 {
		maxGlobal = MaxJTICacheEntries
	}
	return &Verifier{
		client:             c,
		now:                now,
		clockSkew:          skew,
		cacheTTL:           cacheTTL,
		unknownKIDCooldown: cooldown,
		allowInsecureHTTP:  o.AllowInsecureHTTP,
		jwks:               map[string]*jwksCacheEntry{},
		inflight:           map[string]*jwksFetchCall{},
		jtis:               map[string]jtiEntry{},
		jtiCountByTrust:    map[string]int{},
		maxJTIsPerTrust:    maxPerTrust,
		maxJTIsGlobal:      maxGlobal,
		trustRates:         map[string]*trustRateBucket{},
	}
}

type jwtHeader struct {
	Alg string
	Typ string
	KID string
}

func isStrictBase64URL(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func decodeBase64URLStrict(s string) ([]byte, error) {
	if !isStrictBase64URL(s) {
		return nil, errors.New("invalid base64url segment")
	}
	return base64.RawURLEncoding.Strict().DecodeString(s)
}

// decodeStrictJSONObject parses a JSON object with exact case-sensitive keys,
// rejecting duplicate keys, trailing tokens, and float64 precision loss (M1, M2).
func decodeStrictJSONObject(data []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, errors.New("expected JSON object")
	}
	obj, err := decodeStrictObjectBody(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data after JSON object")
	}
	return obj, nil
}

func decodeStrictObjectBody(dec *json.Decoder, depth int) (map[string]any, error) {
	if depth > 16 {
		return nil, errors.New("JSON nesting too deep")
	}
	out := map[string]any{}
	for dec.More() {
		ktok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := ktok.(string)
		if !ok {
			return nil, errors.New("non-string object key")
		}
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("duplicate JSON key %q", key)
		}
		val, err := decodeStrictValue(dec, depth+1)
		if err != nil {
			return nil, err
		}
		out[key] = val
	}
	end, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := end.(json.Delim); !ok || d != '}' {
		return nil, errors.New("unclosed JSON object")
	}
	return out, nil
}

func decodeStrictValue(dec *json.Decoder, depth int) (any, error) {
	if depth > 16 {
		return nil, errors.New("JSON nesting too deep")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := tok.(json.Delim); ok {
		switch d {
		case '{':
			return decodeStrictObjectBody(dec, depth)
		case '[':
			var arr []any
			for dec.More() {
				v, err := decodeStrictValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				arr = append(arr, v)
			}
			end, err := dec.Token()
			if err != nil {
				return nil, err
			}
			if ed, ok := end.(json.Delim); !ok || ed != ']' {
				return nil, errors.New("unclosed JSON array")
			}
			return arr, nil
		default:
			return nil, errors.New("unexpected JSON delimiter")
		}
	}
	return tok, nil
}

// Verify checks rawJWT against candidate trusts for vaultOrigin.
// Signature verification runs before claim matching, and JWKS are fetched only
// for issuers configured in trusts.
func (v *Verifier) Verify(ctx context.Context, rawJWT string, trusts []store.JWTTrust, vaultOrigin, requestedTrustID string) (VerifiedResult, *VerifyError) {
	if len(rawJWT) == 0 || len(rawJWT) > MaxJWTBytes {
		return VerifiedResult{}, &VerifyError{http.StatusUnauthorized, "invalid_token", "JWT is empty or exceeds size limit"}
	}
	parts := strings.Split(rawJWT, ".")
	if len(parts) != 3 {
		return VerifiedResult{}, &VerifyError{http.StatusUnauthorized, "invalid_token", "malformed JWT"}
	}
	headerBytes, err := decodeBase64URLStrict(parts[0])
	if err != nil {
		return VerifiedResult{}, &VerifyError{http.StatusUnauthorized, "invalid_token", "malformed JWT header"}
	}
	hdrMap, err := decodeStrictJSONObject(headerBytes)
	if err != nil {
		return VerifiedResult{}, &VerifyError{http.StatusUnauthorized, "invalid_token", "malformed JWT header"}
	}
	if _, hasCrit := hdrMap["crit"]; hasCrit {
		return VerifiedResult{}, &VerifyError{http.StatusUnauthorized, "invalid_token", "unsupported JWT crit header"}
	}
	alg, _ := hdrMap["alg"].(string)
	typ, _ := hdrMap["typ"].(string)
	kid, _ := hdrMap["kid"].(string)
	if rawTyp, exists := hdrMap["typ"]; exists && rawTyp != nil {
		if _, ok := rawTyp.(string); !ok {
			return VerifiedResult{}, &VerifyError{http.StatusUnauthorized, "invalid_token", "malformed JWT typ header"}
		}
	}
	if rawKID, exists := hdrMap["kid"]; exists && rawKID != nil {
		if _, ok := rawKID.(string); !ok {
			return VerifiedResult{}, &VerifyError{http.StatusUnauthorized, "invalid_token", "malformed JWT kid header"}
		}
	}
	hdr := jwtHeader{Alg: alg, Typ: typ, KID: kid}
	switch hdr.Alg {
	case store.JWTAlgRS256, store.JWTAlgES256, store.JWTAlgEdDSA:
	default:
		return VerifiedResult{}, &VerifyError{http.StatusUnauthorized, "invalid_token", "unsupported JWT algorithm"}
	}
	payloadBytes, err := decodeBase64URLStrict(parts[1])
	if err != nil {
		return VerifiedResult{}, &VerifyError{http.StatusUnauthorized, "invalid_token", "malformed JWT payload"}
	}
	sigBytes, err := decodeBase64URLStrict(parts[2])
	if err != nil || len(sigBytes) == 0 {
		return VerifiedResult{}, &VerifyError{http.StatusUnauthorized, "invalid_token", "malformed JWT signature"}
	}
	claims, err := decodeStrictJSONObject(payloadBytes)
	if err != nil || claims == nil {
		return VerifiedResult{}, &VerifyError{http.StatusUnauthorized, "invalid_token", "malformed JWT payload"}
	}
	iss, _ := claims["iss"].(string)
	if iss == "" {
		return VerifiedResult{}, &VerifyError{http.StatusUnauthorized, "invalid_token", "JWT missing iss"}
	}

	// Only consider configured trusts matching iss (never fetch JWKS for an unconfigured issuer).
	var candidates []store.JWTTrust
	for _, t := range trusts {
		if t.Issuer != iss {
			continue
		}
		if requestedTrustID != "" && t.ID != requestedTrustID {
			continue
		}
		candidates = append(candidates, t)
	}
	if len(candidates) == 0 {
		return VerifiedResult{}, &VerifyError{http.StatusUnauthorized, CodeUnverified, "unknown JWT issuer or trust"}
	}

	// Signature first, per distinct candidate JWKSURI so one trust's JWKS cannot
	// forge signatures for another trust on the same issuer (H4).
	signingInput := []byte(parts[0] + "." + parts[1])
	sigVerifiedByURI := map[string]bool{}
	jwksDown := false
	var verifiedCandidates []store.JWTTrust
	for _, t := range candidates {
		ok, checked := sigVerifiedByURI[t.JWKSURI]
		if !checked {
			keys, err := v.getKeys(ctx, iss, t.JWKSURI, hdr.KID)
			if err != nil {
				jwksDown = true
				sigVerifiedByURI[t.JWKSURI] = false
				continue
			}
			ok = verifyWithKeys(hdr.Alg, hdr.KID, signingInput, sigBytes, keys)
			sigVerifiedByURI[t.JWKSURI] = ok
		}
		if ok {
			verifiedCandidates = append(verifiedCandidates, t)
		}
	}
	if len(verifiedCandidates) == 0 {
		if jwksDown {
			return VerifiedResult{}, &VerifyError{http.StatusServiceUnavailable, CodeJWKSUnavailable, "could not fetch issuer JWKS"}
		}
		return VerifiedResult{}, &VerifyError{http.StatusUnauthorized, CodeUnverified, "JWT signature did not verify"}
	}

	// Standard claims: aud, exp, nbf, iat, sub.
	if vaultOrigin == "" || !audMatches(claims["aud"], vaultOrigin) {
		return VerifiedResult{}, &VerifyError{http.StatusUnauthorized, "invalid_token", "JWT audience does not match vault origin"}
	}
	now := v.now().UTC()
	exp, ok := claimTime(claims["exp"])
	if !ok {
		return VerifiedResult{}, &VerifyError{http.StatusUnauthorized, "invalid_token", "JWT missing exp"}
	}
	if now.After(exp.Add(v.clockSkew)) {
		return VerifiedResult{}, &VerifyError{http.StatusUnauthorized, "invalid_token", "JWT has expired"}
	}
	if exp.Sub(now) > MaxJWTLifetime {
		return VerifiedResult{}, &VerifyError{http.StatusUnauthorized, "invalid_token", "JWT exp exceeds maximum accepted lifetime"}
	}
	if _, hasNBF := claims["nbf"]; hasNBF {
		nbf, ok := claimTime(claims["nbf"])
		if !ok || now.Add(v.clockSkew).Before(nbf) {
			return VerifiedResult{}, &VerifyError{http.StatusUnauthorized, "invalid_token", "JWT is not valid yet"}
		}
	}
	if _, hasIAT := claims["iat"]; hasIAT {
		iat, ok := claimTime(claims["iat"])
		if !ok || iat.After(now.Add(v.clockSkew)) {
			return VerifiedResult{}, &VerifyError{http.StatusUnauthorized, "invalid_token", "JWT iat is in the future"}
		}
	}
	sub, _ := claims["sub"].(string)
	if sub == "" || len(sub) > 512 {
		return VerifiedResult{}, &VerifyError{http.StatusUnauthorized, "invalid_token", "JWT missing or invalid sub"}
	}

	// Match signature-verified candidate trusts on alg, typ, sub_prefix, and pinned claims.
	var matched *store.JWTTrust
	for i := range verifiedCandidates {
		t := verifiedCandidates[i]
		if !matchesTrust(t, hdr, sub, claims) {
			continue
		}
		matched = &verifiedCandidates[i]
		break
	}
	if matched == nil {
		return VerifiedResult{}, &VerifyError{http.StatusForbidden, "trust_refused", "JWT claims do not match any configured trust"}
	}

	// Setup-time connection check: reserved control subject returns 2xx without minting.
	if matched.ControlSub != "" && sub == matched.ControlSub {
		return VerifiedResult{
			Trust:   *matched,
			Issuer:  iss,
			Sub:     sub,
			Control: true,
		}, nil
	}

	key, verr := instanceKey(*matched, sub, claims)
	if verr != nil {
		return VerifiedResult{}, verr
	}

	// Optional single-use jti replay cache (fails closed when full, H3).
	jti, _ := claims["jti"].(string)
	if matched.RequireJTI {
		if jti == "" || len(jti) > 256 {
			return VerifiedResult{}, &VerifyError{http.StatusUnauthorized, "invalid_token", "JWT missing jti"}
		}
		if verr := v.consumeJTI(matched.ID, jti, exp.Add(v.clockSkew), now); verr != nil {
			return VerifiedResult{}, verr
		}
	}

	return VerifiedResult{
		Trust:       *matched,
		Issuer:      iss,
		Sub:         sub,
		JTI:         jti,
		ExpiresAt:   exp,
		InstanceID:  store.FormatInstanceID(matched.ID, key),
		DisplayHint: extractDisplayHint(claims),
	}, nil
}

// CheckResult reports the outcome of a setup-time trust check.
type CheckResult struct {
	OK            bool   `json:"ok"`
	JWKSURI       string `json:"jwks_uri,omitempty"`
	KeyCount      int    `json:"key_count"`
	ControlStatus string `json:"control_status,omitempty"`
	ForeignStatus string `json:"foreign_status,omitempty"`
	Error         string `json:"error,omitempty"`
}

// CheckTrust tests JWKS discovery/reachability for trust and, when supplied,
// verifies that controlJWT succeeds (2xx control/normal) and foreignJWT is
// refused (401/403). Uses an isolated temporary verifier so setup checks never
// pollute the live JWKS or jti replay caches (H1).
func (v *Verifier) CheckTrust(ctx context.Context, trust store.JWTTrust, vaultOrigin, controlJWT, foreignJWT string) CheckResult {
	isolated := NewVerifier(Options{
		Client:             v.client,
		Now:                v.now,
		ClockSkew:          v.clockSkew,
		CacheTTL:           v.cacheTTL,
		UnknownKIDCooldown: v.unknownKIDCooldown,
		AllowInsecureHTTP:  v.allowInsecureHTTP,
	})
	keys, jwksURI, err := isolated.fetchJWKS(ctx, trust.Issuer, trust.JWKSURI)
	if err != nil {
		return CheckResult{OK: false, Error: "could not fetch issuer JWKS"}
	}
	now := isolated.now().UTC()
	isolated.jwks[trust.Issuer+"\x00"+trust.JWKSURI] = &jwksCacheEntry{
		jwksURI:     jwksURI,
		keys:        keys,
		fetchedAt:   now,
		expiresAt:   now.Add(isolated.cacheTTL),
		lastRefetch: now,
	}
	res := CheckResult{OK: true, JWKSURI: jwksURI, KeyCount: len(keys)}
	if controlJWT != "" {
		vr, verr := isolated.Verify(ctx, controlJWT, []store.JWTTrust{trust}, vaultOrigin, trust.ID)
		if verr != nil {
			res.OK = false
			res.ControlStatus = fmt.Sprintf("refused (%d %s)", verr.Status, verr.Code)
			res.Error = "control JWT was refused: " + verr.Message
			return res
		}
		if vr.Control {
			res.ControlStatus = "ok (control subject)"
		} else {
			res.ControlStatus = "ok"
		}
	}
	if foreignJWT != "" {
		_, verr := isolated.Verify(ctx, foreignJWT, []store.JWTTrust{trust}, vaultOrigin, trust.ID)
		if verr == nil {
			res.OK = false
			res.ForeignStatus = "accepted (tenant isolation failed)"
			res.Error = "foreign tenant JWT was unexpectedly accepted"
			return res
		}
		if verr.Status != http.StatusUnauthorized && verr.Status != http.StatusForbidden {
			res.OK = false
			res.ForeignStatus = fmt.Sprintf("unexpected status %d", verr.Status)
			res.Error = verr.Message
			return res
		}
		res.ForeignStatus = fmt.Sprintf("refused (%d %s)", verr.Status, verr.Code)
	}
	return res
}

func matchesTrust(t store.JWTTrust, hdr jwtHeader, sub string, claims map[string]any) bool {
	if !slices.Contains(t.Algorithms, hdr.Alg) {
		return false
	}
	reqTyp := t.RequireTyp
	if reqTyp == "" && t.Profile == store.JWTProfileWAG {
		reqTyp = "oauth-wag+jwt"
	}
	if reqTyp != "" && !strings.EqualFold(hdr.Typ, reqTyp) {
		return false
	}
	if t.SubPrefix != "" && !strings.HasPrefix(sub, t.SubPrefix) {
		return false
	}
	for k, want := range t.Claims {
		got, ok := claimAsString(claims[k])
		if !ok {
			return false
		}
		if !matchClaimPattern(want, got) {
			return false
		}
	}
	return true
}

func claimAsString(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case json.Number:
		return x.String(), true
	case float64:
		if float64(int64(x)) == x {
			return strconv.FormatInt(int64(x), 10), true
		}
		return strconv.FormatFloat(x, 'f', -1, 64), true
	case bool:
		return strconv.FormatBool(x), true
	default:
		return "", false
	}
}

// matchClaimPattern matches exact strings, or wildcard patterns with '*'.
func matchClaimPattern(pattern, value string) bool {
	if !strings.Contains(pattern, "*") {
		return pattern == value
	}
	parts := strings.Split(pattern, "*")
	if !strings.HasPrefix(value, parts[0]) {
		return false
	}
	rest := value[len(parts[0]):]
	for i := 1; i < len(parts)-1; i++ {
		idx := strings.Index(rest, parts[i])
		if idx < 0 {
			return false
		}
		rest = rest[idx+len(parts[i]):]
	}
	return strings.HasSuffix(rest, parts[len(parts)-1])
}

func audMatches(raw any, want string) bool {
	switch x := raw.(type) {
	case string:
		return x == want
	case []any:
		for _, item := range x {
			if s, ok := item.(string); ok && s == want {
				return true
			}
		}
	}
	return false
}

func claimTime(raw any) (time.Time, bool) {
	switch x := raw.(type) {
	case json.Number:
		if n, err := x.Int64(); err == nil {
			if n < 0 || n > 1e13 {
				return time.Time{}, false
			}
			return time.Unix(n, 0).UTC(), true
		}
		f, err := x.Float64()
		if err != nil || f < 0 || f > 1e13 {
			return time.Time{}, false
		}
		return time.Unix(int64(f), 0).UTC(), true
	case float64:
		if x < 0 || x > 1e13 {
			return time.Time{}, false
		}
		return time.Unix(int64(x), 0).UTC(), true
	default:
		return time.Time{}, false
	}
}

// instanceKey returns what names one instance under trust t: one run where
// the issuer has a claim for it, else sub (docs/design/jwt-trust.md §3). A
// GitHub Actions run is its run_id, which a re-run keeps, so a re-run spends
// the approval its first attempt opened (C196); a gitlab.com run is its
// pipeline_id, which a job retry keeps. Anthropic's agent identity
// and Claude Tag name no run or session, so their instance is the agent sub
// names. A token that lacks its issuer's run claims is refused.
func instanceKey(t store.JWTTrust, sub string, claims map[string]any) (string, *VerifyError) {
	switch {
	case t.Profile == store.JWTProfileGitHubActions || t.Issuer == store.IssuerGitHubActions:
		runID, ok := idClaim(claims, "run_id")
		if !ok {
			return "", &VerifyError{http.StatusUnauthorized, "invalid_token", "GitHub Actions JWT missing run_id"}
		}
		return "run:" + runID, nil
	case t.Issuer == store.IssuerGitLab:
		pipeline, ok := idClaim(claims, "pipeline_id")
		if !ok {
			return "", &VerifyError{http.StatusUnauthorized, "invalid_token", "GitLab JWT missing pipeline_id"}
		}
		return "pipeline:" + pipeline, nil
	}
	return sub, nil
}

// idClaim reads a numeric id claim, sent as a decimal string or a number,
// of 1 to 20 digits.
func idClaim(claims map[string]any, name string) (string, bool) {
	var v string
	switch c := claims[name].(type) {
	case string:
		v = c
	case json.Number:
		v = c.String()
	default:
		return "", false
	}
	if len(v) < 1 || len(v) > 20 {
		return "", false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			return "", false
		}
	}
	return v, true
}

func extractDisplayHint(claims map[string]any) string {
	for _, k := range []string{"nickname", "sandbox_name"} {
		if s, ok := claims[k].(string); ok && s != "" {
			if clean := store.SanitizeDisplayHint(s); clean != "" {
				return clean
			}
		}
	}
	if repo, ok := claims["repository"].(string); ok && repo != "" {
		if ref, ok := claims["ref_name"].(string); ok && ref != "" {
			return store.SanitizeDisplayHint(repo + "@" + ref)
		}
		if wf, ok := claims["workflow"].(string); ok && wf != "" {
			return store.SanitizeDisplayHint(repo + " · " + wf)
		}
		return store.SanitizeDisplayHint(repo)
	}
	return ""
}

func (v *Verifier) consumeJTI(trustID, jti string, expiresAt, now time.Time) *VerifyError {
	key := trustID + "\x00" + jti
	v.jtiMu.Lock()
	defer v.jtiMu.Unlock()
	for len(v.jtiHeap) > 0 && !now.Before(v.jtiHeap[0].exp) {
		item := heap.Pop(&v.jtiHeap).(jtiExpiryItem)
		if cur, ok := v.jtis[item.key]; ok && cur.seq == item.seq {
			delete(v.jtis, item.key)
			if v.jtiCountByTrust[cur.trustID] > 1 {
				v.jtiCountByTrust[cur.trustID]--
			} else {
				delete(v.jtiCountByTrust, cur.trustID)
			}
		}
	}
	if _, seen := v.jtis[key]; seen {
		return &VerifyError{http.StatusUnauthorized, "jti_replayed", "JWT jti was already used"}
	}
	if v.jtiCountByTrust[trustID] >= v.maxJTIsPerTrust || len(v.jtis) >= v.maxJTIsGlobal {
		// Fail closed per trust and globally: never evict unexpired JTIs.
		return &VerifyError{http.StatusServiceUnavailable, "jti_cache_full", "JWT replay cache is full; try again shortly"}
	}
	v.jtiSeq++
	v.jtis[key] = jtiEntry{trustID: trustID, exp: expiresAt, seq: v.jtiSeq}
	v.jtiCountByTrust[trustID]++
	heap.Push(&v.jtiHeap, jtiExpiryItem{key: key, exp: expiresAt, seq: v.jtiSeq})
	return nil
}

// ReleaseJTI rolls back a single-use jti reservation when token minting or
// audit recording fails after verification, so transient errors do not burn a JWT.
func (v *Verifier) ReleaseJTI(trustID, jti string) {
	if trustID == "" || jti == "" {
		return
	}
	key := trustID + "\x00" + jti
	v.jtiMu.Lock()
	defer v.jtiMu.Unlock()
	if cur, ok := v.jtis[key]; ok {
		delete(v.jtis, key)
		if v.jtiCountByTrust[cur.trustID] > 1 {
			v.jtiCountByTrust[cur.trustID]--
		} else {
			delete(v.jtiCountByTrust, cur.trustID)
		}
	}
}

// AllowTrustExchange enforces a post-verification per-trust token bucket, which
// bounds how many ephemeral tokens one trust's workloads mint.
func (v *Verifier) AllowTrustExchange(trustID string) bool {
	if trustID == "" {
		return false
	}
	now := v.now().UTC()
	v.trustRateMu.Lock()
	defer v.trustRateMu.Unlock()
	b, ok := v.trustRates[trustID]
	if !ok {
		b = &trustRateBucket{tokens: TrustExchangeBurst, last: now}
		v.trustRates[trustID] = b
	} else {
		elapsed := now.Sub(b.last).Seconds()
		if elapsed > 0 {
			b.tokens += elapsed * (float64(TrustExchangeRatePerMin) / 60.0)
			if b.tokens > TrustExchangeBurst {
				b.tokens = TrustExchangeBurst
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

func (v *Verifier) getKeys(ctx context.Context, issuer, jwksURI, kid string) ([]jwkKey, error) {
	cacheKey := issuer + "\x00" + jwksURI
	now := v.now().UTC()

	v.jwksMu.Lock()
	entry := v.jwks[cacheKey]
	if entry != nil && now.Before(entry.expiresAt) {
		hasKID := kid == "" || slices.ContainsFunc(entry.keys, func(k jwkKey) bool { return k.KID == kid })
		if hasKID || now.Sub(entry.lastRefetch) < v.unknownKIDCooldown {
			keys := slices.Clone(entry.keys)
			v.jwksMu.Unlock()
			return keys, nil
		}
		// Stamp cooldown before releasing lock to prevent concurrent unknown-kid storms (M5).
		entry.lastRefetch = now
	}
	if call, ok := v.inflight[cacheKey]; ok {
		v.jwksMu.Unlock()
		select {
		case <-call.done:
			if call.err != nil {
				return nil, call.err
			}
			return slices.Clone(call.keys), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	call := &jwksFetchCall{done: make(chan struct{})}
	v.inflight[cacheKey] = call
	v.jwksMu.Unlock()

	keys, resolvedURI, err := v.fetchJWKS(ctx, issuer, jwksURI)

	v.jwksMu.Lock()
	delete(v.inflight, cacheKey)
	if err != nil {
		// If we had cached keys and only refetched for an unknown kid, return them.
		if cur := v.jwks[cacheKey]; cur != nil && now.Before(cur.expiresAt) {
			cur.lastRefetch = now
			out := slices.Clone(cur.keys)
			call.keys = out
			close(call.done)
			v.jwksMu.Unlock()
			return out, nil
		}
		call.err = err
		close(call.done)
		v.jwksMu.Unlock()
		return nil, err
	}
	v.jwks[cacheKey] = &jwksCacheEntry{
		jwksURI:     resolvedURI,
		keys:        keys,
		fetchedAt:   now,
		expiresAt:   now.Add(v.cacheTTL),
		lastRefetch: now,
	}
	out := slices.Clone(keys)
	call.keys = out
	close(call.done)
	v.jwksMu.Unlock()
	return out, nil
}

func (v *Verifier) fetchJWKS(ctx context.Context, issuer, overrideURI string) ([]jwkKey, string, error) {
	issURL, err := url.Parse(issuer)
	if err != nil || issURL.Host == "" {
		return nil, "", errors.New("invalid issuer URL")
	}
	if !v.allowInsecureHTTP && issURL.Scheme != "https" {
		return nil, "", errors.New("issuer must use https")
	}

	jwksURI := overrideURI
	if jwksURI == "" {
		discURL := strings.TrimSuffix(issuer, "/") + "/.well-known/openid-configuration"
		body, err := v.httpGetLimited(ctx, discURL)
		if err != nil {
			return nil, "", fmt.Errorf("fetch openid-configuration: %w", err)
		}
		var disc struct {
			Issuer  string `json:"issuer"`
			JWKSURI string `json:"jwks_uri"`
		}
		if err := json.Unmarshal(body, &disc); err != nil || disc.JWKSURI == "" {
			return nil, "", errors.New("invalid openid-configuration: missing jwks_uri")
		}
		if disc.Issuer != issuer {
			return nil, "", errors.New("openid-configuration issuer mismatch")
		}
		jwksURI = disc.JWKSURI
	}

	jURL, err := url.Parse(jwksURI)
	if err != nil || jURL.Host == "" || jURL.User != nil || jURL.Fragment != "" || (!v.allowInsecureHTTP && jURL.Scheme != "https") {
		return nil, "", errors.New("jwks_uri must be a clean https URL")
	}
	if !strings.EqualFold(jURL.Host, issURL.Host) {
		return nil, "", errors.New("jwks_uri host differs from issuer host")
	}

	body, err := v.httpGetLimited(ctx, jwksURI)
	if err != nil {
		return nil, "", fmt.Errorf("fetch jwks: %w", err)
	}
	var set struct {
		Keys []rawJWK `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, "", errors.New("invalid JWKS JSON")
	}
	var out []jwkKey
	for _, rk := range set.Keys {
		if rk.Use != "" && rk.Use != "sig" {
			continue
		}
		pub, err := parseJWK(rk)
		if err != nil {
			continue
		}
		out = append(out, jwkKey{KID: rk.KID, Alg: rk.Alg, Use: rk.Use, Pub: pub})
	}
	if len(out) == 0 {
		return nil, "", errors.New("JWKS contains no supported signing keys")
	}
	return out, jwksURI, nil
}

func (v *Verifier) httpGetLimited(ctx context.Context, rawURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := v.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxJWKSResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxJWKSResponseBytes {
		return nil, errors.New("JWKS response exceeds size limit")
	}
	return data, nil
}

type rawJWK struct {
	Kty string `json:"kty"`
	KID string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	// RSA
	N string `json:"n"`
	E string `json:"e"`
	// EC / OKP
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func parseJWK(k rawJWK) (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil || len(nBytes) == 0 {
			return nil, errors.New("invalid RSA n")
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil || len(eBytes) == 0 || len(eBytes) > 4 {
			return nil, errors.New("invalid RSA e")
		}
		n := new(big.Int).SetBytes(nBytes)
		if n.BitLen() < 2048 || n.BitLen() > MaxRSAModulusBits {
			return nil, errors.New("RSA modulus must be between 2048 and 8192 bits")
		}
		e := int(new(big.Int).SetBytes(eBytes).Int64())
		if e < 3 || e%2 == 0 {
			return nil, errors.New("invalid RSA exponent")
		}
		return &rsa.PublicKey{N: n, E: e}, nil

	case "EC":
		if k.Crv != "P-256" {
			return nil, errors.New("unsupported EC curve")
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(xBytes) != 32 {
			return nil, errors.New("invalid P-256 x")
		}
		yBytes, err := base64.RawURLEncoding.DecodeString(k.Y)
		if err != nil || len(yBytes) != 32 {
			return nil, errors.New("invalid P-256 y")
		}
		x := new(big.Int).SetBytes(xBytes)
		y := new(big.Int).SetBytes(yBytes)
		curve := elliptic.P256()
		if !curve.IsOnCurve(x, y) {
			return nil, errors.New("P-256 point not on curve")
		}
		return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil

	case "OKP":
		if k.Crv != "Ed25519" {
			return nil, errors.New("unsupported OKP curve")
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(xBytes) != ed25519.PublicKeySize {
			return nil, errors.New("invalid Ed25519 key")
		}
		return ed25519.PublicKey(xBytes), nil

	default:
		return nil, errors.New("unsupported kty")
	}
}

func verifyWithKeys(alg, kid string, signingInput, sig []byte, keys []jwkKey) bool {
	for _, k := range keys {
		if kid != "" && k.KID != "" && k.KID != kid {
			continue
		}
		if k.Alg != "" && k.Alg != alg {
			continue
		}
		if verifySignature(alg, k.Pub, signingInput, sig) {
			return true
		}
	}
	return false
}

func verifySignature(alg string, pub crypto.PublicKey, signingInput, sig []byte) bool {
	switch alg {
	case store.JWTAlgRS256:
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return false
		}
		sum := sha256.Sum256(signingInput)
		return rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, sum[:], sig) == nil

	case store.JWTAlgES256:
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok || len(sig) != 64 {
			return false
		}
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		sum := sha256.Sum256(signingInput)
		return ecdsa.Verify(ecPub, sum[:], r, s)

	case store.JWTAlgEdDSA:
		edPub, ok := pub.(ed25519.PublicKey)
		if !ok || len(sig) != ed25519.SignatureSize {
			return false
		}
		return ed25519.Verify(edPub, signingInput, sig)
	}
	return false
}
