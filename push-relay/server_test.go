package main

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func decodeAnswer(t *testing.T, w *httptest.ResponseRecorder) answer {
	t.Helper()
	if ct := w.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type %q", ct)
	}
	var a answer
	if err := json.Unmarshal(w.Body.Bytes(), &a); err != nil {
		t.Fatalf("answer %q: %v", w.Body, err)
	}
	return a
}

func TestHealth(t *testing.T) {
	h := newHarness(t)
	w := httptest.NewRecorder()
	h.handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/health", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("health: %d", w.Code)
	}
	for _, path := range []string{"/", "/v1/devices", "/metrics"} {
		w := httptest.NewRecorder()
		h.handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusNotFound {
			t.Fatalf("%s: %d, want 404", path, w.Code)
		}
	}
	w = httptest.NewRecorder()
	h.handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/register", nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /v1/register: %d, want 405", w.Code)
	}
}

func TestRegister(t *testing.T) {
	h := newHarness(t)
	cases := []struct {
		name    string
		expires time.Time
		want    int64
	}{
		{"expiry within 30 days", testNow.AddDate(0, 0, 7), testNow.AddDate(0, 0, 7).Unix()},
		{"expiry past 30 days", testNow.AddDate(1, 0, 0), testNow.Add(maxTokenLifetime).Unix()},
	}
	for _, tc := range cases {
		jws := signJWS(t, h.chain.leafKey, h.chain.header(), validTransaction(tc.expires))
		w := h.do(t, "/v1/register", registerBody(t, testDeviceHex, "development", "storekit", jws))
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", tc.name, w.Code, w.Body)
		}
		a := decodeAnswer(t, w)
		if a.ExpiresAt != tc.want {
			t.Fatalf("%s: expires_at %d, want %d", tc.name, a.ExpiresAt, tc.want)
		}
		claims, err := h.relay.tokens.open(a.RelayToken, testNow)
		if err != nil {
			t.Fatal(err)
		}
		want := tokenClaims{DeviceToken: testDeviceHex, Environment: "development", Kind: "storekit", Expiry: tc.want}
		if claims != want {
			t.Fatalf("%s: token holds %+v, want %+v", tc.name, claims, want)
		}
	}
}

func TestRegisterRefused(t *testing.T) {
	h := newHarness(t)
	jws := h.validJWS(t)
	expired := signJWS(t, h.chain.leafKey, h.chain.header(), validTransaction(testNow.Add(-time.Hour)))
	other := newTestChain(t, nil)
	otherRoot := signJWS(t, other.leafKey, other.header(), validTransaction(testNow.AddDate(0, 0, 7)))
	cases := []struct {
		name        string
		contentType string
		body        string
		code        int
		err         string
		message     string
	}{
		{"Content-Type", "text/plain", registerBody(t, testDeviceHex, "production", "storekit", jws), 400, "bad_request", "Content-Type"},
		{"not JSON", "application/json", "device_token=" + testDeviceHex, 400, "bad_request", "shape"},
		{"two objects", "application/json", "{}{}", 400, "bad_request", "shape"},
		{"over 16 KiB", "application/json", registerBody(t, testDeviceHex, "production", "storekit", strings.Repeat("a", 16<<10)), 400, "bad_request", "16 KiB"},
		{"device token uppercase", "application/json", registerBody(t, strings.ToUpper(testDeviceHex), "production", "storekit", jws), 400, "bad_request", "device_token"},
		{"device token short", "application/json", registerBody(t, testDeviceHex[:62], "production", "storekit", jws), 400, "bad_request", "device_token"},
		{"device token long", "application/json", registerBody(t, strings.Repeat("ab", 101), "production", "storekit", jws), 400, "bad_request", "device_token"},
		{"device token odd", "application/json", registerBody(t, testDeviceHex+"a", "production", "storekit", jws), 400, "bad_request", "device_token"},
		{"environment", "application/json", registerBody(t, testDeviceHex, "sandbox", "storekit", jws), 400, "bad_request", "apns_environment"},
		{"no proof", "application/json", `{"device_token":"` + testDeviceHex + `","apns_environment":"production"}`, 400, "bad_request", "proof"},
		{"proof kind", "application/json", registerBody(t, testDeviceHex, "production", "receipt", jws), 400, "bad_request", "proof.kind"},
		{"no jws", "application/json", registerBody(t, testDeviceHex, "production", "storekit", ""), 400, "bad_request", "proof.jws"},
		{"hosted unlock", "application/json", `{"device_token":"` + testDeviceHex + `","apns_environment":"production","proof":{"kind":"hosted","statement":"x"}}`, 403, "proof", "hosted-unlock"},
		{"expired subscription", "application/json", registerBody(t, testDeviceHex, "production", "storekit", expired), 403, "proof", "expiresDate check"},
		{"JWS of another root", "application/json", registerBody(t, testDeviceHex, "production", "storekit", otherRoot), 403, "proof", "chain check"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/v1/register", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", tc.contentType)
			w := httptest.NewRecorder()
			h.handler.ServeHTTP(w, req)
			a := decodeAnswer(t, w)
			if w.Code != tc.code || a.Error != tc.err || !strings.Contains(a.Message, tc.message) {
				t.Fatalf("got %d %s, want %d %s naming %q", w.Code, w.Body, tc.code, tc.err, tc.message)
			}
			if tc.code == http.StatusForbidden && !strings.Contains(a.Message, "subscription, bought in the app") {
				t.Fatalf("the proof message does not say what unlocks push: %q", a.Message)
			}
			if a.RelayToken != "" {
				t.Fatal("a refused registration got a relay token")
			}
		})
	}
}

func TestSend(t *testing.T) {
	h := newHarness(t)
	prodCurrent := h.register(t, "production")
	devCurrent := h.register(t, "development")

	// Legacy v1 relay tokens issued before this build under the same token key,
	// for a distinct synthetic recipient device token.
	legacyDeviceHex := strings.Repeat("ab", 32)
	sealLegacy := func(env string) string {
		t.Helper()
		tok, err := h.relay.tokens.seal(tokenClaims{
			DeviceToken: legacyDeviceHex,
			Environment: env,
			Kind:        "storekit",
			Expiry:      testNow.AddDate(0, 0, 7).Unix(),
		})
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	prodLegacy := sealLegacy("production")
	devLegacy := sealLegacy("development")

	cases := []struct {
		name           string
		token          string
		level          string
		ttl            int64
		noticeBytes    int
		wantPath       string
		wantExpiration string
	}{
		{
			name:           "current production time-sensitive",
			token:          prodCurrent,
			level:          "time-sensitive",
			ttl:            3600,
			noticeBytes:    maxNoticeBytes,
			wantPath:       "/3/device/" + testDeviceHex,
			wantExpiration: strconv.FormatInt(testNow.Unix()+3600, 10),
		},
		{
			name:           "current production active",
			token:          prodCurrent,
			level:          "active",
			ttl:            60,
			noticeBytes:    200,
			wantPath:       "/3/device/" + testDeviceHex,
			wantExpiration: strconv.FormatInt(testNow.Unix()+60, 10),
		},
		{
			name:           "current development time-sensitive",
			token:          devCurrent,
			level:          "time-sensitive",
			ttl:            300,
			noticeBytes:    maxNoticeBytes,
			wantPath:       "/sandbox/3/device/" + testDeviceHex,
			wantExpiration: strconv.FormatInt(testNow.Unix()+300, 10),
		},
		{
			name:           "current development active ttl 0",
			token:          devCurrent,
			level:          "active",
			ttl:            0,
			noticeBytes:    200,
			wantPath:       "/sandbox/3/device/" + testDeviceHex,
			wantExpiration: "0",
		},
		{
			name:           "legacy production time-sensitive",
			token:          prodLegacy,
			level:          "time-sensitive",
			ttl:            3600,
			noticeBytes:    200,
			wantPath:       "/3/device/" + legacyDeviceHex,
			wantExpiration: strconv.FormatInt(testNow.Unix()+3600, 10),
		},
		{
			name:           "legacy production active",
			token:          prodLegacy,
			level:          "active",
			ttl:            0,
			noticeBytes:    200,
			wantPath:       "/3/device/" + legacyDeviceHex,
			wantExpiration: "0",
		},
		{
			name:           "legacy development time-sensitive",
			token:          devLegacy,
			level:          "time-sensitive",
			ttl:            120,
			noticeBytes:    200,
			wantPath:       "/sandbox/3/device/" + legacyDeviceHex,
			wantExpiration: strconv.FormatInt(testNow.Unix()+120, 10),
		},
		{
			name:           "legacy development active",
			token:          devLegacy,
			level:          "active",
			ttl:            0,
			noticeBytes:    200,
			wantPath:       "/sandbox/3/device/" + legacyDeviceHex,
			wantExpiration: "0",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := h.apns.count()
			notice := testNotice(tc.noticeBytes)
			w := h.do(t, "/v1/send", sendBody(t, tc.token, notice, tc.level, tc.ttl))
			if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"status":"sent"}` {
				t.Fatalf("send: %d %s", w.Code, w.Body)
			}
			if gotCount := h.apns.count(); gotCount != before+1 {
				t.Fatalf("APNs request count %d, want %d", gotCount, before+1)
			}
			got := h.apns.last(t)
			checkActiveAPNsRequest(t, got, &h.apnsKey.PublicKey, testNow, tc.wantPath, tc.wantExpiration, notice)
		})
	}
}

func TestSendCallerInputCannotOverrideAlertOrHeaders(t *testing.T) {
	h := newHarness(t)
	token := h.register(t, "production")
	notice := testNotice(200)
	body := `{"relay_token":"` + token + `","notice":"` + notice + `","level":"time-sensitive","ttl":120,` +
		`"title":"Spoof","body":"Spoof","sound":"none","interruption-level":"critical","mutable-content":0,` +
		`"apns-priority":"5","apns-topic":"com.example.other","aps":{"interruption-level":"time-sensitive","sound":"none"}}`
	req := httptest.NewRequest(http.MethodPost, "/v1/send", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(testAddressHdr, testAddress)
	req.Header.Set("apns-topic", "com.example.other")
	req.Header.Set("apns-priority", "5")
	req.Header.Set("apns-push-type", "background")
	w := httptest.NewRecorder()
	h.handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"status":"sent"}` {
		t.Fatalf("send: %d %s", w.Code, w.Body)
	}
	if gotCount := h.apns.count(); gotCount != 1 {
		t.Fatalf("APNs request count %d, want 1", gotCount)
	}
	checkActiveAPNsRequest(
		t,
		h.apns.last(t),
		&h.apnsKey.PublicKey,
		testNow,
		"/3/device/"+testDeviceHex,
		strconv.FormatInt(testNow.Unix()+120, 10),
		notice,
	)
}

func checkActiveAPNsRequest(t *testing.T, got apnsRequest, pub *ecdsa.PublicKey, now time.Time, wantPath, wantExpiration, notice string) {
	t.Helper()
	if got.proto != 2 || got.method != http.MethodPost || got.path != wantPath {
		t.Fatalf("APNs got HTTP/%d %s %s, want HTTP/2 POST %s", got.proto, got.method, got.path, wantPath)
	}
	for name, want := range map[string]string{
		"apns-topic":      testBundleID,
		"apns-push-type":  "alert",
		"apns-priority":   "10",
		"apns-expiration": wantExpiration,
		"content-type":    "application/json",
	} {
		if v := got.header.Get(name); v != want {
			t.Errorf("%s: %q, want %q", name, v, want)
		}
	}
	checkProviderToken(t, got.header.Get("authorization"), pub, now)

	if len(got.body) > 4096 {
		t.Errorf("APNs payload is %d bytes, exceeds 4096-byte limit", len(got.body))
	}
	wantBody := `{"aps":{"alert":{"title":"scro","body":"Open scro"},"mutable-content":1,"interruption-level":"active","sound":"default"},"n":"` + notice + `"}`
	if got.body != wantBody {
		t.Errorf("body\n%s\nwant\n%s", got.body, wantBody)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(got.body), &top); err != nil {
		t.Fatalf("APNs body is not valid JSON: %v", err)
	}
	if len(top) != 2 {
		t.Fatalf("top-level JSON keys unexpected: %v", top)
	}
	var gotNotice string
	if err := json.Unmarshal(top["n"], &gotNotice); err != nil || gotNotice != notice {
		t.Fatalf("n = %s (%v), want %q", top["n"], err, notice)
	}
	var aps map[string]json.RawMessage
	if err := json.Unmarshal(top["aps"], &aps); err != nil || len(aps) != 4 {
		t.Fatalf("aps object unexpected: %s (%v)", top["aps"], err)
	}
	var level, sound string
	var mutable int
	if err := json.Unmarshal(aps["interruption-level"], &level); err != nil || level != "active" {
		t.Fatalf("interruption-level = %s (%v), want active", aps["interruption-level"], err)
	}
	if err := json.Unmarshal(aps["sound"], &sound); err != nil || sound != "default" {
		t.Fatalf("sound = %s (%v), want default", aps["sound"], err)
	}
	if err := json.Unmarshal(aps["mutable-content"], &mutable); err != nil || mutable != 1 {
		t.Fatalf("mutable-content = %s (%v), want 1", aps["mutable-content"], err)
	}
	var alert map[string]string
	if err := json.Unmarshal(aps["alert"], &alert); err != nil || len(alert) != 2 || alert["title"] != "scro" || alert["body"] != "Open scro" {
		t.Fatalf("aps.alert unexpected: %s (%v)", aps["alert"], err)
	}
}

// checkProviderToken checks an APNs authorization header: bearer, ES256 over
// {"iss":<team id>,"iat":<iat>} with header {"alg":"ES256","kid":<key id>}.
func checkProviderToken(t *testing.T, authorization string, pub *ecdsa.PublicKey, iat time.Time) {
	t.Helper()
	jwt, ok := strings.CutPrefix(authorization, "bearer ")
	if !ok {
		t.Fatalf("authorization %q is not a bearer token", authorization)
	}
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		t.Fatalf("provider token has %d parts", len(parts))
	}
	header, err := b64url.DecodeString(parts[0])
	if err != nil || string(header) != `{"alg":"ES256","kid":"`+testKeyID+`"}` {
		t.Fatalf("provider token header %s (%v)", header, err)
	}
	claims, err := b64url.DecodeString(parts[1])
	if err != nil || string(claims) != `{"iss":"`+testTeamID+`","iat":`+strconv.FormatInt(iat.Unix(), 10)+`}` {
		t.Fatalf("provider token claims %s (%v)", claims, err)
	}
	sig, err := b64url.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		t.Fatalf("provider token signature (%v)", err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Fatal("provider token signature does not verify with the APNs key")
	}
}

func TestProviderTokenLifetime(t *testing.T) {
	h := newHarness(t)
	token := h.register(t, "production")
	send := func() string {
		t.Helper()
		if w := h.do(t, "/v1/send", sendBody(t, token, testNotice(200), "active", 60)); w.Code != http.StatusOK {
			t.Fatalf("send: %d %s", w.Code, w.Body)
		}
		return h.apns.last(t).header.Get("authorization")
	}
	first := send()
	h.clock.advance(49 * time.Minute)
	if send() != first {
		t.Fatal("the provider token changed before 50 minutes")
	}
	h.clock.advance(time.Minute)
	renewed := send()
	if renewed == first {
		t.Fatal("the provider token did not change at 50 minutes")
	}
	checkProviderToken(t, renewed, &h.apnsKey.PublicKey, testNow.Add(50*time.Minute))
}

func TestSendAnswers(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		code   int
		answer string
	}{
		{"sent", 200, "", 200, `{"status":"sent"}`},
		{"410", 410, `{"reason":"Unregistered","timestamp":1765000000000}`, 410, `{"error":"unregistered"}`},
		{"400 BadDeviceToken", 400, `{"reason":"BadDeviceToken"}`, 410, `{"error":"unregistered"}`},
		{"400 DeviceTokenNotForTopic", 400, `{"reason":"DeviceTokenNotForTopic"}`, 410, `{"error":"unregistered"}`},
		{"400 BadExpirationDate", 400, `{"reason":"BadExpirationDate"}`, 502, `{"error":"apns","reason":"BadExpirationDate"}`},
		{"403 InvalidProviderToken", 403, `{"reason":"InvalidProviderToken"}`, 502, `{"error":"apns","reason":"InvalidProviderToken"}`},
		{"429 TooManyRequests", 429, `{"reason":"TooManyRequests"}`, 502, `{"error":"apns","reason":"TooManyRequests"}`},
		{"500 InternalServerError", 500, `{"reason":"InternalServerError"}`, 502, `{"error":"apns","reason":"InternalServerError"}`},
		{"503 not JSON", 503, `<html>down</html>`, 502, `{"error":"apns","reason":"unknown"}`},
		{"500 odd reason", 500, `{"reason":"<script>"}`, 502, `{"error":"apns","reason":"unknown"}`},
	}
	h := newHarness(t)
	token := h.register(t, "production")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h.clock.advance(time.Minute) // past the send limit
			h.apns.answer(tc.status, tc.body)
			w := h.do(t, "/v1/send", sendBody(t, token, testNotice(200), "active", 60))
			if w.Code != tc.code || strings.TrimSpace(w.Body.String()) != tc.answer {
				t.Fatalf("got %d %s, want %d %s", w.Code, w.Body, tc.code, tc.answer)
			}
		})
	}

	t.Run("APNs unreachable", func(t *testing.T) {
		h := newHarness(t)
		token := h.register(t, "production")
		h.apns.srv.Close()
		w := h.do(t, "/v1/send", sendBody(t, token, testNotice(200), "active", 60))
		if w.Code != http.StatusBadGateway || strings.TrimSpace(w.Body.String()) != `{"error":"apns","reason":"apns_unreachable"}` {
			t.Fatalf("got %d %s", w.Code, w.Body)
		}
	})
}

func TestSendRefused(t *testing.T) {
	h := newHarness(t)
	token := h.register(t, "production")
	ok := testNotice(200)
	// Go's decoder skips CR and LF: this decodes to 2,800 bytes, but its
	// APNs payload would pass APNs's 4 KB.
	full := testNotice(maxNoticeBytes)
	lineFeeds := full[:1000] + strings.Repeat("\n", 1500) + full[1000:]
	cases := []struct {
		name        string
		contentType string
		body        string
		code        int
		err         string
		message     string
	}{
		{"Content-Type", "text/plain", sendBody(t, token, ok, "active", 60), 400, "bad_request", "Content-Type"},
		{"not JSON", "application/json", "relay_token=" + token, 400, "bad_request", "shape"},
		{"over 8 KiB", "application/json", sendBody(t, token, testNotice(6200), "active", 60), 400, "bad_request", "8 KiB"},
		{"no relay token", "application/json", sendBody(t, "", ok, "active", 60), 400, "bad_request", "relay_token"},
		{"notice too long", "application/json", sendBody(t, token, testNotice(maxNoticeBytes+1), "active", 60), 400, "bad_request", "2,800 bytes"},
		{"notice too short", "application/json", sendBody(t, token, testNotice(minNoticeBytes-1), "active", 60), 400, "bad_request", "notice"},
		{"notice padded", "application/json", sendBody(t, token, ok+"==", "active", 60), 400, "bad_request", "notice"},
		{"notice with 1,500 line feeds", "application/json", sendBody(t, token, lineFeeds, "active", 60), 400, "bad_request", "base64url"},
		{"notice with a carriage return", "application/json", sendBody(t, token, ok[:8]+"\r"+ok[8:], "active", 60), 400, "bad_request", "base64url"},
		{"level", "application/json", sendBody(t, token, ok, "critical", 60), 400, "bad_request", "level"},
		{"level passive", "application/json", sendBody(t, token, ok, "passive", 60), 400, "bad_request", "level"},
		{"level uppercase", "application/json", sendBody(t, token, ok, "Active", 60), 400, "bad_request", "level"},
		{"level missing", "application/json", `{"relay_token":"` + token + `","notice":"` + ok + `","ttl":60}`, 400, "bad_request", "level"},
		{"ttl negative", "application/json", sendBody(t, token, ok, "active", -1), 400, "bad_request", "ttl"},
		{"ttl over a day", "application/json", sendBody(t, token, ok, "active", maxTTL+1), 400, "bad_request", "ttl"},
		{"ttl missing", "application/json", `{"relay_token":"` + token + `","notice":"` + ok + `","level":"active"}`, 400, "bad_request", "ttl"},
		{"token of another key", "application/json", sendBody(t, sealWith(t, newTestSealer(t)), ok, "active", 60), 403, "expired", "relay token"},
		{"token not a token", "application/json", sendBody(t, "abc", ok, "active", 60), 403, "expired", "relay token"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/v1/send", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", tc.contentType)
			w := httptest.NewRecorder()
			h.handler.ServeHTTP(w, req)
			a := decodeAnswer(t, w)
			if w.Code != tc.code || a.Error != tc.err || !strings.Contains(a.Message, tc.message) {
				t.Fatalf("got %d %s, want %d %s naming %q", w.Code, w.Body, tc.code, tc.err, tc.message)
			}
		})
	}
	if n := h.apns.count(); n != 0 {
		t.Fatalf("APNs got %d refused notices", n)
	}

	// Past its expiry, the relay token is expired too.
	h.clock.advance(8 * 24 * time.Hour)
	w := h.do(t, "/v1/send", sendBody(t, token, ok, "active", 60))
	if a := decodeAnswer(t, w); w.Code != http.StatusForbidden || a.Error != "expired" {
		t.Fatalf("past expiry: %d %s", w.Code, w.Body)
	}
}

func TestSendBackground(t *testing.T) {
	h := newHarness(t)
	prodCurrent := h.register(t, "production")
	devCurrent := h.register(t, "development")

	legacyDeviceHex := strings.Repeat("cd", 32)
	sealLegacy := func(env string) string {
		t.Helper()
		tok, err := h.relay.tokens.seal(tokenClaims{
			DeviceToken: legacyDeviceHex,
			Environment: env,
			Kind:        "storekit",
			Expiry:      testNow.AddDate(0, 0, 7).Unix(),
		})
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	prodLegacy := sealLegacy("production")
	devLegacy := sealLegacy("development")

	cases := []struct {
		name           string
		token          string
		ttl            int64
		noticeBytes    int
		wantPath       string
		wantExpiration string
	}{
		{
			name:           "production max budget",
			token:          prodCurrent,
			ttl:            3600,
			noticeBytes:    maxNoticeBytes,
			wantPath:       "/3/device/" + testDeviceHex,
			wantExpiration: strconv.FormatInt(testNow.Unix()+3600, 10),
		},
		{
			name:           "production min budget ttl 0",
			token:          prodCurrent,
			ttl:            0,
			noticeBytes:    minNoticeBytes,
			wantPath:       "/3/device/" + testDeviceHex,
			wantExpiration: "0",
		},
		{
			name:           "development max budget",
			token:          devCurrent,
			ttl:            300,
			noticeBytes:    maxNoticeBytes,
			wantPath:       "/sandbox/3/device/" + testDeviceHex,
			wantExpiration: strconv.FormatInt(testNow.Unix()+300, 10),
		},
		{
			name:           "legacy production",
			token:          prodLegacy,
			ttl:            120,
			noticeBytes:    200,
			wantPath:       "/3/device/" + legacyDeviceHex,
			wantExpiration: strconv.FormatInt(testNow.Unix()+120, 10),
		},
		{
			name:           "legacy development ttl 0",
			token:          devLegacy,
			ttl:            0,
			noticeBytes:    200,
			wantPath:       "/sandbox/3/device/" + legacyDeviceHex,
			wantExpiration: "0",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := h.apns.count()
			notice := testNotice(tc.noticeBytes)
			req := httptest.NewRequest(http.MethodPost, "/v1/send-background", strings.NewReader(backgroundSendBody(t, tc.token, notice, tc.ttl)))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set(testAddressHdr, testAddress)
			// Caller headers must never override APNs routing or presentation.
			req.Header.Set("apns-topic", "com.example.other")
			req.Header.Set("apns-priority", "10")
			req.Header.Set("apns-push-type", "alert")
			req.Header.Set("apns-collapse-id", "caller-collapse")
			w := httptest.NewRecorder()
			h.handler.ServeHTTP(w, req)
			if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"status":"sent"}` {
				t.Fatalf("send-background: %d %s", w.Code, w.Body)
			}
			if gotCount := h.apns.count(); gotCount != before+1 {
				t.Fatalf("APNs request count %d, want %d", gotCount, before+1)
			}
			checkBackgroundAPNsRequest(t, h.apns.last(t), &h.apnsKey.PublicKey, testNow, tc.wantPath, tc.wantExpiration, notice)
		})
	}
}

func checkBackgroundAPNsRequest(t *testing.T, got apnsRequest, pub *ecdsa.PublicKey, now time.Time, wantPath, wantExpiration, notice string) {
	t.Helper()
	if got.proto != 2 || got.method != http.MethodPost || got.path != wantPath {
		t.Fatalf("APNs got HTTP/%d %s %s, want HTTP/2 POST %s", got.proto, got.method, got.path, wantPath)
	}
	for name, want := range map[string]string{
		"apns-topic":      testBundleID,
		"apns-push-type":  "background",
		"apns-priority":   "5",
		"apns-expiration": wantExpiration,
		"content-type":    "application/json",
	} {
		if v := got.header.Get(name); v != want {
			t.Errorf("%s: %q, want %q", name, v, want)
		}
	}
	if got.header.Get("apns-collapse-id") != "" {
		t.Errorf("apns-collapse-id must be absent, got %q", got.header.Get("apns-collapse-id"))
	}
	checkProviderToken(t, got.header.Get("authorization"), pub, now)

	if len(got.body) > 4096 {
		t.Errorf("APNs background payload is %d bytes, exceeds 4096-byte limit", len(got.body))
	}
	wantBody := `{"aps":{"content-available":1},"n":"` + notice + `"}`
	if got.body != wantBody {
		t.Errorf("body\n%s\nwant\n%s", got.body, wantBody)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(got.body), &top); err != nil {
		t.Fatalf("APNs body is not valid JSON: %v", err)
	}
	if len(top) != 2 {
		t.Fatalf("top-level JSON keys unexpected: %v", top)
	}
	var gotNotice string
	if err := json.Unmarshal(top["n"], &gotNotice); err != nil || gotNotice != notice {
		t.Fatalf("n = %s (%v), want %q", top["n"], err, notice)
	}
	var aps map[string]json.RawMessage
	if err := json.Unmarshal(top["aps"], &aps); err != nil || len(aps) != 1 {
		t.Fatalf("aps object unexpected: %s (%v)", top["aps"], err)
	}
	var contentAvailable int
	if err := json.Unmarshal(aps["content-available"], &contentAvailable); err != nil || contentAvailable != 1 {
		t.Fatalf("content-available = %s (%v), want 1", aps["content-available"], err)
	}
}

func TestSendBackgroundAnswers(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		code   int
		answer string
	}{
		{"sent", 200, "", 200, `{"status":"sent"}`},
		{"410", 410, `{"reason":"Unregistered"}`, 410, `{"error":"unregistered"}`},
		{"400 BadDeviceToken", 400, `{"reason":"BadDeviceToken"}`, 410, `{"error":"unregistered"}`},
		{"400 DeviceTokenNotForTopic", 400, `{"reason":"DeviceTokenNotForTopic"}`, 410, `{"error":"unregistered"}`},
		{"500 InternalServerError", 500, `{"reason":"InternalServerError"}`, 502, `{"error":"apns","reason":"InternalServerError"}`},
		{"503 not JSON", 503, `down`, 502, `{"error":"apns","reason":"unknown"}`},
	}
	h := newHarness(t)
	token := h.register(t, "production")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h.clock.advance(time.Minute)
			h.apns.answer(tc.status, tc.body)
			w := h.do(t, "/v1/send-background", backgroundSendBody(t, token, testNotice(200), 60))
			if w.Code != tc.code || strings.TrimSpace(w.Body.String()) != tc.answer {
				t.Fatalf("got %d %s, want %d %s", w.Code, w.Body, tc.code, tc.answer)
			}
		})
	}
}

func TestSendBackgroundRefused(t *testing.T) {
	h := newHarness(t)
	token := h.register(t, "production")
	ok := testNotice(200)
	base := `{"relay_token":"` + token + `","notice":"` + ok + `","ttl":60`
	cases := []struct {
		name        string
		contentType string
		body        string
		code        int
		err         string
		message     string
	}{
		{"Content-Type", "text/plain", backgroundSendBody(t, token, ok, 60), 400, "bad_request", "Content-Type"},
		{"not JSON", "application/json", "relay_token=" + token, 400, "bad_request", "shape"},
		{"null body", "application/json", "null", 400, "bad_request", "shape"},
		{"array body", "application/json", "[]", 400, "bad_request", "shape"},
		{"trailing object", "application/json", base + `}{}`, 400, "bad_request", "shape"},
		{"over 8 KiB", "application/json", backgroundSendBody(t, token, testNotice(6200), 60), 400, "bad_request", "8 KiB"},
		{"rejects level", "application/json", base + `,"level":"active"}`, 400, "bad_request", "Only relay_token, notice and ttl"},
		{"rejects aps", "application/json", base + `,"aps":{"alert":"hi"}}`, 400, "bad_request", "Only relay_token, notice and ttl"},
		{"rejects alert", "application/json", base + `,"alert":"hi"}`, 400, "bad_request", "Only relay_token, notice and ttl"},
		{"rejects title", "application/json", base + `,"title":"hi"}`, 400, "bad_request", "Only relay_token, notice and ttl"},
		{"rejects body", "application/json", base + `,"body":"hi"}`, 400, "bad_request", "Only relay_token, notice and ttl"},
		{"rejects sound", "application/json", base + `,"sound":"default"}`, 400, "bad_request", "Only relay_token, notice and ttl"},
		{"rejects badge", "application/json", base + `,"badge":1}`, 400, "bad_request", "Only relay_token, notice and ttl"},
		{"rejects interruption-level", "application/json", base + `,"interruption-level":"active"}`, 400, "bad_request", "Only relay_token, notice and ttl"},
		{"rejects mutable-content", "application/json", base + `,"mutable-content":1}`, 400, "bad_request", "Only relay_token, notice and ttl"},
		{"rejects collapse-id", "application/json", base + `,"collapse-id":"abc"}`, 400, "bad_request", "Only relay_token, notice and ttl"},
		{"rejects apns-collapse-id", "application/json", base + `,"apns-collapse-id":"abc"}`, 400, "bad_request", "Only relay_token, notice and ttl"},
		{"rejects apns-priority", "application/json", base + `,"apns-priority":"10"}`, 400, "bad_request", "Only relay_token, notice and ttl"},
		{"rejects apns-topic", "application/json", base + `,"apns-topic":"com.example.other"}`, 400, "bad_request", "Only relay_token, notice and ttl"},
		{"rejects apns-push-type", "application/json", base + `,"apns-push-type":"alert"}`, 400, "bad_request", "Only relay_token, notice and ttl"},
		{"rejects case variant TTL", "application/json", `{"relay_token":"` + token + `","notice":"` + ok + `","TTL":60}`, 400, "bad_request", "Only relay_token, notice and ttl"},
		{"rejects duplicate ttl", "application/json", base + `,"ttl":120}`, 400, "bad_request", "Duplicate field ttl"},
		{"rejects duplicate notice", "application/json", base + `,"notice":"` + ok + `"}`, 400, "bad_request", "Duplicate field notice"},
		{"ttl string", "application/json", `{"relay_token":"` + token + `","notice":"` + ok + `","ttl":"60"}`, 400, "bad_request", "ttl"},
		{"ttl float", "application/json", `{"relay_token":"` + token + `","notice":"` + ok + `","ttl":60.0}`, 400, "bad_request", "ttl"},
		{"ttl null", "application/json", `{"relay_token":"` + token + `","notice":"` + ok + `","ttl":null}`, 400, "bad_request", "ttl"},
		{"ttl bool", "application/json", `{"relay_token":"` + token + `","notice":"` + ok + `","ttl":true}`, 400, "bad_request", "ttl"},
		{"relay_token null", "application/json", `{"relay_token":null,"notice":"` + ok + `","ttl":60}`, 400, "bad_request", "relay_token"},
		{"notice number", "application/json", `{"relay_token":"` + token + `","notice":123,"ttl":60}`, 400, "bad_request", "notice"},
		{"no relay token", "application/json", backgroundSendBody(t, "", ok, 60), 400, "bad_request", "relay_token"},
		{"notice too long", "application/json", backgroundSendBody(t, token, testNotice(maxNoticeBytes+1), 60), 400, "bad_request", "2,800 bytes"},
		{"notice too short", "application/json", backgroundSendBody(t, token, testNotice(minNoticeBytes-1), 60), 400, "bad_request", "notice"},
		{"notice padded", "application/json", backgroundSendBody(t, token, ok+"==", 60), 400, "bad_request", "notice"},
		{"notice with line feed", "application/json", backgroundSendBody(t, token, ok[:8]+"\n"+ok[8:], 60), 400, "bad_request", "base64url"},
		{"ttl negative", "application/json", backgroundSendBody(t, token, ok, -1), 400, "bad_request", "ttl"},
		{"ttl over a day", "application/json", backgroundSendBody(t, token, ok, maxTTL+1), 400, "bad_request", "ttl"},
		{"ttl missing", "application/json", `{"relay_token":"` + token + `","notice":"` + ok + `"}`, 400, "bad_request", "ttl"},
		{"token of another key", "application/json", backgroundSendBody(t, sealWith(t, newTestSealer(t)), ok, 60), 403, "expired", "relay token"},
		{"token not a token", "application/json", backgroundSendBody(t, "abc", ok, 60), 403, "expired", "relay token"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/v1/send-background", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", tc.contentType)
			w := httptest.NewRecorder()
			h.handler.ServeHTTP(w, req)
			a := decodeAnswer(t, w)
			if w.Code != tc.code || a.Error != tc.err || !strings.Contains(a.Message, tc.message) {
				t.Fatalf("got %d %s, want %d %s naming %q", w.Code, w.Body, tc.code, tc.err, tc.message)
			}
		})
	}
	if n := h.apns.count(); n != 0 {
		t.Fatalf("APNs got %d refused background notices", n)
	}

	h.clock.advance(8 * 24 * time.Hour)
	w := h.do(t, "/v1/send-background", backgroundSendBody(t, token, ok, 60))
	if a := decodeAnswer(t, w); w.Code != http.StatusForbidden || a.Error != "expired" {
		t.Fatalf("past expiry: %d %s", w.Code, w.Body)
	}
}

func sealWith(t *testing.T, s tokenSealer) string {
	t.Helper()
	token, err := s.seal(tokenClaims{DeviceToken: testDeviceHex, Environment: "production", Kind: "storekit", Expiry: testNow.Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	return token
}
