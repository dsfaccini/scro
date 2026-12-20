package railway

import (
	"net/url"
	"testing"
	"time"
)

func TestUpRoute(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://backboard.railway.com/project/p1/environment/e1/up?serviceId=s1&message=m": true,
		"https://backboard.railway.com/project/p1/environment/e1/up?serviceId=":             true,
		"https://backboard.railway.com/project/p1/environment/e1/up/":                       false,
		"https://backboard.railway.com/project/p1/environment//up":                          false,
		"https://backboard.railway.com/project/p1/up":                                       false,
		"https://backboard.railway.com/graphql/v2":                                          false,
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := UpRoute("POST", u.EscapedPath()); got != want {
			t.Errorf("%s: %v, want %v", raw, got, want)
		}
	}
	if UpRoute("GET", "/project/p1/environment/e1/up") {
		t.Error("a GET is not the up route")
	}
}

func TestErrorBodies(t *testing.T) {
	for _, c := range []struct {
		got  []byte
		want string
	}{
		{ErrorBody(CodeDenied, "scro: denied <x> & y", ""), `{"data":null,"errors":[{"message":"scro: denied <x> & y","extensions":{"code":"SCRO_DENIED"}}]}`},
		{ErrorBody(CodeApprovalPending, "scro: ask", "apr_0123456789abcdef"),
			`{"data":null,"errors":[{"message":"scro: ask","extensions":{"code":"SCRO_APPROVAL_PENDING","approval":"apr_0123456789abcdef"}}]}`},
		{UpErrorBody("scro: denied <x>"), `{"message":"scro: denied <x>"}`},
	} {
		if string(c.got) != c.want {
			t.Errorf("got  %s\nwant %s", c.got, c.want)
		}
	}
}

// TestMisread: the phrases the CLI turns into a login prompt or a bad-token
// message, in any case and through the Kelvin sign, which lowercases to k.
func TestMisread(t *testing.T) {
	for msg, want := range map[string]bool{
		"scro: denied on project \"Not Authorized Users\"": true,
		"scro: NOT AUTHORIZED":                             true,
		"scro: project to\u212Aen not found":               true,
		"scro: project token not-found":                    false,
		"scro: not-authorized":                             false,
		"scro: service.deploy is waiting for approval":     false,
	} {
		if got := Misread(msg); got != want {
			t.Errorf("%q: %v, want %v", msg, got, want)
		}
	}
}

func TestPause(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name   string
		status int
		h      map[string]string
		want   time.Duration
		stop   bool
	}{
		{"plenty left", 200, map[string]string{"x-ratelimit-remaining": "50", "x-ratelimit-reset": "60"}, 0, false},
		{"no header", 200, map[string]string{}, 0, false},
		{"not a number", 200, map[string]string{"x-ratelimit-remaining": "few"}, 0, false},
		{"under the floor, seconds", 200, map[string]string{"x-ratelimit-remaining": "49", "x-ratelimit-reset": "120"}, 2 * time.Minute, true},
		{"Unix seconds", 200, map[string]string{"x-ratelimit-remaining": "0", "x-ratelimit-reset": "1796126700"}, 5 * time.Minute, true},
		{"Unix milliseconds", 200, map[string]string{"x-ratelimit-remaining": "3", "x-ratelimit-reset": "1796126430000"}, 30 * time.Second, true},
		{"HTTP date", 200, map[string]string{"x-ratelimit-remaining": "3", "x-ratelimit-reset": "Tue, 01 Dec 2026 12:10:00 GMT"}, 10 * time.Minute, true},
		{"RFC 3339", 200, map[string]string{"x-ratelimit-remaining": "3", "x-ratelimit-reset": "2026-12-01T12:20:00Z"}, 20 * time.Minute, true},
		{"RFC 3339 with milliseconds, Railway's form", 200, map[string]string{"x-ratelimit-remaining": "3", "x-ratelimit-reset": "2026-12-01T12:20:00.041Z"}, 20*time.Minute + 41*time.Millisecond, true},
		{"no reset", 200, map[string]string{"x-ratelimit-remaining": "3"}, time.Minute, true},
		{"reset passed", 200, map[string]string{"x-ratelimit-remaining": "3", "x-ratelimit-reset": "2026-12-01T11:00:00Z"}, time.Minute, true},
		{"reset past the window", 200, map[string]string{"x-ratelimit-remaining": "3", "x-ratelimit-reset": "2026-12-01T15:00:00Z"}, time.Hour, true},
		{"429 with Retry-After", 429, map[string]string{"retry-after": "90", "x-ratelimit-reset": "600"}, 90 * time.Second, true},
		{"429 alone", 429, map[string]string{}, time.Minute, true},
	}
	for _, c := range cases {
		until, stop := Pause(c.status, c.h, now)
		if stop != c.stop || stop && until.Sub(now) != c.want {
			t.Errorf("%s: %v %v, want %v %v", c.name, until.Sub(now), stop, c.want, c.stop)
		}
	}
}
