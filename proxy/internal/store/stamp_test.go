package store

import (
	"bytes"
	"net/netip"
	"regexp"
	"testing"
	"time"
)

// TestTokenStamp: a token stamp changes with every member of the token's
// record and when the token expires, and with nothing else.
func TestTokenStamp(t *testing.T) {
	now := stillClock{}.Now()
	tok := Token{
		ID: "AAAAAAAAAAA", AgentID: "laptop", SecretHash: HashSecret([]byte("s")),
		Credentials: []string{"github-main"},
		SourceCIDRs: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
		CreatedAt:   now,
		ExpiresAt:   now.Add(time.Hour),
	}
	stamp := func(tok Token, at time.Time) string {
		t.Helper()
		s, err := tok.Stamp(at)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	want := stamp(tok, now)
	if !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(want) {
		t.Fatalf("stamp = %q", want)
	}
	same := tok.clone()
	same.MAC, same.CreatedAt = bytes.Repeat([]byte{1}, 32), now.Add(time.Minute)
	if got := stamp(same, now.Add(time.Hour-time.Second)); got != want {
		t.Fatalf("stamp = %s with the same record, want %s", got, want)
	}
	if stamp(tok, tok.ExpiresAt) == want {
		t.Fatal("the stamp did not change when the token expired")
	}
	seen := map[string]int{want: -1}
	for i, f := range []func(t *Token){
		func(t *Token) { t.ID = "BBBBBBBBBBB" },
		func(t *Token) { t.AgentID = "other" },
		func(t *Token) { t.SecretHash = HashSecret([]byte("other")) },
		func(t *Token) { t.Credentials = append(t.Credentials, "other") },
		func(t *Token) { t.Credentials = []string{} },
		func(t *Token) { t.SourceCIDRs = nil },
		func(t *Token) { t.ExpiresAt = t.ExpiresAt.Add(time.Second) },
		func(t *Token) { t.Label = "other" },
		func(t *Token) { t.BindFirstUse = true },
		func(t *Token) { t.BoundAt = now },
		func(t *Token) { t.Alerts = []int64{3600} },
	} {
		c := tok.clone()
		f(&c)
		s := stamp(c, now)
		if j, ok := seen[s]; ok {
			t.Errorf("changes %d and %d have one stamp", j, i)
		}
		seen[s] = i
	}
}
