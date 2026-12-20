package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLimiter(t *testing.T) {
	l := newLimiter(30, 2*time.Second, []byte("k"))
	now := testNow
	for i := range 30 {
		if ok, _ := l.allow("a", now); !ok {
			t.Fatalf("request %d of the burst refused", i+1)
		}
	}
	ok, retry := l.allow("a", now)
	if ok || retry != 2 {
		t.Fatalf("31st: allowed %v, retry %d s, want refused with 2", ok, retry)
	}
	if ok, _ := l.allow("b", now); !ok {
		t.Fatal("another key shares the bucket")
	}
	if ok, retry := l.allow("a", now.Add(time.Second)); ok || retry != 1 {
		t.Fatalf("after 1 s: allowed %v, retry %d s, want refused with 1", ok, retry)
	}
	if ok, _ := l.allow("a", now.Add(2*time.Second)); !ok {
		t.Fatal("after 2 s: refused, want one more")
	}
	if ok, _ := l.allow("a", now.Add(2*time.Second)); ok {
		t.Fatal("after 2 s: a second one allowed")
	}

	l.sweep(now.Add(30 * time.Second))
	if len(l.buckets) != 1 {
		t.Fatalf("%d buckets after sweeping at 30 s, want a's only", len(l.buckets))
	}
	l.sweep(now.Add(62 * time.Second))
	if len(l.buckets) != 0 {
		t.Fatalf("%d buckets after a's refilled, want none", len(l.buckets))
	}
}

func TestRegisterRateLimit(t *testing.T) {
	h := newHarness(t)
	post := func(header string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/register", strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(testAddressHdr, header)
		w := httptest.NewRecorder()
		h.handler.ServeHTTP(w, req)
		return w
	}
	// A client may forge entries before the reverse proxy's; the rightmost keys.
	for i := range registerBurst {
		if w := post("198.51.100." + string(rune('0'+i%10)) + ", " + testAddress); w.Code != http.StatusBadRequest {
			t.Fatalf("registration %d: %d, want 400", i+1, w.Code)
		}
	}
	w := post(testAddress)
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "1" || strings.TrimSpace(w.Body.String()) != `{"error":"rate_limited"}` {
		t.Fatalf("over the limit: %d %q Retry-After %q", w.Code, w.Body, w.Header().Get("Retry-After"))
	}
	if w := post("203.0.113.8"); w.Code != http.StatusBadRequest {
		t.Fatalf("another address: %d, want 400", w.Code)
	}
	h.clock.advance(registerInterval)
	if w := post(testAddress); w.Code != http.StatusBadRequest {
		t.Fatalf("after %v: %d, want 400", registerInterval, w.Code)
	}
}

func TestAddress(t *testing.T) {
	r := &relay{addressHeader: "X-Forwarded-For"}
	cases := []struct {
		remote string
		header []string
		want   string
	}{
		{"192.0.2.1:4000", nil, "192.0.2.1"},
		{"192.0.2.1:4000", []string{"203.0.113.7"}, "203.0.113.7"},
		{"192.0.2.1:4000", []string{"10.0.0.1, 203.0.113.7"}, "203.0.113.7"},
		{"192.0.2.1:4000", []string{"10.0.0.1", "203.0.113.7"}, "203.0.113.7"},
		{"192.0.2.1:4000", []string{"::ffff:203.0.113.7"}, "203.0.113.7"},
		{"192.0.2.1:4000", []string{"2001:db8:1:2:3:4:5:6"}, "2001:db8:1:2::/64"},
		{"192.0.2.1:4000", []string{"2001:db8:1:2:ffff::1"}, "2001:db8:1:2::/64"},
		{"[2001:db8::9]:4000", nil, "2001:db8::/64"},
		// A header with the client's port keys on the address alone.
		{"192.0.2.1:4000", []string{"198.51.100.7:5555"}, "198.51.100.7"},
		{"192.0.2.1:4000", []string{"10.0.0.1, 198.51.100.7:5556"}, "198.51.100.7"},
		{"192.0.2.1:4000", []string{"[2001:db8:1:2::5]:5555"}, "2001:db8:1:2::/64"},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodPost, "/v1/register", nil)
		req.RemoteAddr = tc.remote
		for _, v := range tc.header {
			req.Header.Add("X-Forwarded-For", v)
		}
		if got := r.address(req); got != tc.want {
			t.Errorf("%s %v: %q, want %q", tc.remote, tc.header, got, tc.want)
		}
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/register", nil)
	req.RemoteAddr = "192.0.2.1:4000"
	req.Header.Set("X-Forwarded-For", "203.0.113.7")
	if got := (&relay{}).address(req); got != "192.0.2.1" {
		t.Errorf("without SCRO_RELAY_ADDRESS_HEADER the header keys: %q", got)
	}
}

func TestSendRateLimit(t *testing.T) {
	h := newHarness(t)
	token := h.register(t, "production")
	body := sendBody(t, token, testNotice(200), "active", 60)
	for i := range sendBurst {
		if w := h.do(t, "/v1/send", body); w.Code != http.StatusOK {
			t.Fatalf("send %d: %d %s", i+1, w.Code, w.Body)
		}
	}
	w := h.do(t, "/v1/send", body)
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "2" || strings.TrimSpace(w.Body.String()) != `{"error":"rate_limited"}` {
		t.Fatalf("over the limit: %d %q Retry-After %q", w.Code, w.Body, w.Header().Get("Retry-After"))
	}
	if got := h.apns.count(); got != sendBurst {
		t.Fatalf("APNs got %d notices, want %d", got, sendBurst)
	}
	// The limit is the device's: a new registration's relay token shares it,
	// and the same token with a line break in it does not open.
	other := h.register(t, "production")
	if w := h.do(t, "/v1/send", sendBody(t, other, testNotice(200), "active", 60)); w.Code != http.StatusTooManyRequests {
		t.Fatalf("another relay token of the device: %d, want 429", w.Code)
	}
	if w := h.do(t, "/v1/send", sendBody(t, token[:20]+"\n"+token[20:], testNotice(200), "active", 60)); w.Code != http.StatusForbidden {
		t.Fatalf("the relay token with a line feed: %d, want 403", w.Code)
	}
	if got := h.apns.count(); got != sendBurst {
		t.Fatalf("APNs got %d notices, want %d", got, sendBurst)
	}
	otherDevice := strings.Repeat("fe", 32)
	reg := h.do(t, "/v1/register", registerBody(t, otherDevice, "production", "storekit", h.validJWS(t)))
	if w := h.do(t, "/v1/send", sendBody(t, decodeAnswer(t, reg).RelayToken, testNotice(200), "active", 60)); w.Code != http.StatusOK {
		t.Fatalf("another device: %d, want 200", w.Code)
	}
	h.clock.advance(sendInterval)
	if w := h.do(t, "/v1/send", body); w.Code != http.StatusOK {
		t.Fatalf("after %v: %d, want 200", sendInterval, w.Code)
	}
}

func TestSendAndBackgroundShareRateLimit(t *testing.T) {
	h := newHarness(t)
	token := h.register(t, "production")
	alertBody := sendBody(t, token, testNotice(200), "active", 60)
	bgBody := backgroundSendBody(t, token, testNotice(200), 60)
	half := sendBurst / 2
	for i := range half {
		if w := h.do(t, "/v1/send", alertBody); w.Code != http.StatusOK {
			t.Fatalf("alert %d: %d %s", i+1, w.Code, w.Body)
		}
	}
	for i := range sendBurst - half {
		if w := h.do(t, "/v1/send-background", bgBody); w.Code != http.StatusOK {
			t.Fatalf("background %d: %d %s", i+1, w.Code, w.Body)
		}
	}
	if w := h.do(t, "/v1/send-background", bgBody); w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "2" || strings.TrimSpace(w.Body.String()) != `{"error":"rate_limited"}` {
		t.Fatalf("background over shared limit: %d %q Retry-After %q", w.Code, w.Body, w.Header().Get("Retry-After"))
	}
	if w := h.do(t, "/v1/send", alertBody); w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "2" {
		t.Fatalf("alert over shared limit: %d %q Retry-After %q", w.Code, w.Body, w.Header().Get("Retry-After"))
	}
	// A fresh relay token for the same device shares the aggregate bucket.
	renewed := h.register(t, "production")
	if w := h.do(t, "/v1/send-background", backgroundSendBody(t, renewed, testNotice(200), 60)); w.Code != http.StatusTooManyRequests {
		t.Fatalf("renewed token background over shared limit: %d, want 429", w.Code)
	}
	// Another device keeps its own bucket.
	otherDevice := strings.Repeat("fd", 32)
	reg := h.do(t, "/v1/register", registerBody(t, otherDevice, "production", "storekit", h.validJWS(t)))
	if w := h.do(t, "/v1/send-background", backgroundSendBody(t, decodeAnswer(t, reg).RelayToken, testNotice(200), 60)); w.Code != http.StatusOK {
		t.Fatalf("other device background: %d, want 200", w.Code)
	}
	if got := h.apns.count(); got != sendBurst+1 {
		t.Fatalf("APNs got %d requests, want %d", got, sendBurst+1)
	}
	// Refilling one token serves either route, then blocks the other.
	h.clock.advance(sendInterval)
	if w := h.do(t, "/v1/send-background", bgBody); w.Code != http.StatusOK {
		t.Fatalf("background after refill: %d, want 200", w.Code)
	}
	if w := h.do(t, "/v1/send", alertBody); w.Code != http.StatusTooManyRequests {
		t.Fatalf("alert after background spent refilled token: %d, want 429", w.Code)
	}
}
