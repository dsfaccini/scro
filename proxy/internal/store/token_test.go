package store

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestTokenRoundTrip(t *testing.T) {
	for range 200 {
		id, secret, err := NewTokenSecret()
		if err != nil {
			t.Fatal(err)
		}
		gotID, gotSecret, err := ParseToken(FormatToken(id, secret))
		if err != nil {
			t.Fatal(err)
		}
		if gotID != id || string(gotSecret) != string(secret) {
			t.Fatalf("round trip changed token: %q", FormatToken(id, secret))
		}
	}
}

func TestParseTokenRejects(t *testing.T) {
	for _, s := range []string{"", "scro_", "abc", "scro_short_x", "ghp_AAAAAAAAAAA_AAAA", "scro_AAAAAAAAAAA_notbase64!"} {
		if _, _, err := ParseToken(s); err == nil {
			t.Errorf("ParseToken(%q) accepted", s)
		}
	}
}

func TestTokenAccepts(t *testing.T) {
	now := time.Date(2026, 10, 23, 12, 0, 0, 0, time.UTC)
	_, secret, _ := NewTokenSecret()
	_, other, _ := NewTokenSecret()
	base := Token{SecretHash: HashSecret(secret), ExpiresAt: now.Add(time.Hour)}
	pinned := base
	pinned.SourceCIDRs = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	waiting := base
	waiting.BindFirstUse = true
	in := netip.MustParseAddr("203.0.113.7")
	out := netip.MustParseAddr("198.51.100.1")

	cases := []struct {
		name   string
		token  Token
		secret []byte
		now    time.Time
		addr   netip.Addr
		want   bool
	}{
		{"valid", base, secret, now, out, true},
		{"wrong secret", base, other, now, out, false},
		{"at expiry", base, secret, now.Add(time.Hour), out, false},
		{"cidr inside", pinned, secret, now, in, true},
		{"cidr inside v4-mapped", pinned, secret, now, netip.AddrFrom16(in.As16()), true},
		{"cidr outside", pinned, secret, now, out, false},
		// C159: a token that waits for its first use accepts no address until it is bound.
		{"waits for its first use", waiting, secret, now, in, false},
	}
	for _, c := range cases {
		if got := c.token.Accepts(c.secret, c.now, c.addr); got != c.want {
			t.Errorf("%s: Accepts = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestTokenAuthenticates(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	_, secret, _ := NewTokenSecret()
	_, other, _ := NewTokenSecret()
	tok := Token{SecretHash: HashSecret(secret), ExpiresAt: now.Add(time.Hour), BindFirstUse: true}
	if !tok.Authenticates(secret, now) || tok.Authenticates(other, now) || tok.Authenticates(secret, now.Add(time.Hour)) {
		t.Fatal("Authenticates checks the secret and the expiry only")
	}
}

// C179: SecretMatches checks the secret alone, so an expired token's refusal
// can say it expired to whoever holds its secret.
func TestTokenSecretMatches(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 25, 0, 0, time.UTC)
	_, secret, _ := NewTokenSecret()
	_, other, _ := NewTokenSecret()
	tok := Token{SecretHash: HashSecret(secret), ExpiresAt: now.Add(-time.Hour)}
	if !tok.SecretMatches(secret) || tok.SecretMatches(other) || tok.Authenticates(secret, now) {
		t.Fatal("SecretMatches checks the secret whatever the expiry; Authenticates also the expiry")
	}
}

// C179: a token's expiry alerts are at most 4, each at least 5 minutes before
// the expiry, longest first and none twice.
func TestValidateAlerts(t *testing.T) {
	for _, ok := range [][]int64{nil, {}, {86400}, {86400, 14400}, {259200, 86400, 3600, 300}} {
		if err := ValidateAlerts(ok); err != nil {
			t.Errorf("ValidateAlerts(%v) = %v", ok, err)
		}
	}
	for _, bad := range [][]int64{{299}, {0}, {-60}, {3600, 86400}, {3600, 3600}, {500, 400, 300, 200, 100}} {
		if err := ValidateAlerts(bad); err == nil {
			t.Errorf("ValidateAlerts(%v) accepted", bad)
		}
	}
}

// C159: a first use binds the address of an IPv4 peer and the /64 of an IPv6 one.
func TestFirstUsePrefix(t *testing.T) {
	for addr, want := range map[string]string{
		"203.0.113.7":            "203.0.113.7/32",
		"::ffff:203.0.113.7":     "203.0.113.7/32",
		"100.101.102.103":        "100.101.102.103/32",
		"2001:db8:1:2:3:4:5:6":   "2001:db8:1:2::/64",
		"fe80::1%en0":            "fe80::/64",
		"fd7a:115c:a1e0:ab12::1": "fd7a:115c:a1e0:ab12::/64",
	} {
		got, err := FirstUsePrefix(netip.MustParseAddr(addr))
		if err != nil || got.String() != want {
			t.Errorf("FirstUsePrefix(%s) = %v, %v, want %s", addr, got, err, want)
		}
	}
	if _, err := FirstUsePrefix(netip.Addr{}); err == nil {
		t.Error("FirstUsePrefix of no address succeeded")
	}
}

// C159: a record without the first-use members encodes as before, so its MAC stays.
func TestTokenFirstUseMembersAbsentByDefault(t *testing.T) {
	plain := Token{ID: "AAAAAAAAAAA", SecretHash: make([]byte, 32), Credentials: []string{}, MAC: make([]byte, 32)}
	raw, _ := json.Marshal(plain)
	if strings.Contains(string(raw), "bind_first_use") || strings.Contains(string(raw), "bound_at") {
		t.Fatalf("a token without a first use encodes them: %s", raw)
	}
	waiting := plain
	waiting.BindFirstUse = true
	raw, _ = json.Marshal(waiting)
	if !strings.Contains(string(raw), `"bind_first_use":true`) {
		t.Fatalf("a waiting token: %s", raw)
	}
}
