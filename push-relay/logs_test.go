package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// syncBuffer is a log sink the relay's goroutines may share.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// spend takes every token left in key's bucket.
func spend(l *limiter, key string, now time.Time) {
	for {
		if ok, _ := l.allow(key, now); !ok {
			return
		}
	}
}

func TestStatsCountDuringFlush(t *testing.T) {
	const requests = 200
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	stats := newStats()
	var requestsDone sync.WaitGroup
	requestsDone.Go(func() {
		for range requests {
			stats.countRegister("ok")
			stats.countSend("apns_error")
			stats.countSendBackground("sent")
			stats.countAPNsReason("InternalServerError")
		}
	})
	for range requests {
		stats.flush(logger, time.Minute)
	}
	requestsDone.Wait()
	stats.flush(logger, time.Minute)

	var registrations, sendErrors, bgSent, apnsErrors int64
	decoder := json.NewDecoder(&logs)
	for {
		var counts struct {
			Register       map[string]int64 `json:"register"`
			Send           map[string]int64 `json:"send"`
			SendBackground map[string]int64 `json:"send_background"`
			APNsReasons    map[string]int64 `json:"apns_reasons"`
		}
		if err := decoder.Decode(&counts); err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		registrations += counts.Register["ok"]
		sendErrors += counts.Send["apns_error"]
		bgSent += counts.SendBackground["sent"]
		apnsErrors += counts.APNsReasons["InternalServerError"]
	}
	if registrations != requests || sendErrors != requests || bgSent != requests || apnsErrors != requests {
		t.Errorf("flushed %d registrations, %d failed sends, %d background sends, %d APNs errors, want %d each",
			registrations, sendErrors, bgSent, apnsErrors, requests)
	}
}

// TestLogsHoldCountsOnly serves the relay through serve's own http.Server on
// a real listener and sends it every outcome of both routes, a malformed HTTP
// request and a handler's panic. The relay's log must hold their counts and
// APNs reasons. Neither it nor the standard log package's output, where
// net/http writes when the server sets no ErrorLog, may hold a device token,
// relay token, proof, address or notice (push-relay.md §5).
func TestLogsHoldCountsOnly(t *testing.T) {
	var relayLog, stdLog syncBuffer
	logger := slog.New(slog.NewJSONHandler(&relayLog, nil))
	log.SetOutput(&stdLog)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	h := newHarness(t)
	// The clock panics on demand, with panicWith in the panic's value, as a
	// handler's bug would.
	var panicWith atomic.Pointer[string]
	clock := h.relay.now
	h.relay.now = func() time.Time {
		if v := panicWith.Load(); v != nil {
			panic("test panic: " + *v)
		}
		return clock()
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.relay.serve(ctx, ln, logger) }()

	client := &http.Client{Transport: &http.Transport{}, Timeout: 10 * time.Second}
	// post returns the answer's status and body, or 0 when the connection
	// dropped.
	post := func(path, body string) (int, answer) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, "http://"+ln.Addr().String()+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(testAddressHdr, testAddress)
		resp, err := client.Do(req)
		if err != nil {
			return 0, answer{}
		}
		defer resp.Body.Close()
		var a answer
		json.NewDecoder(resp.Body).Decode(&a)
		return resp.StatusCode, a
	}
	expect := func(what string, got, want int) {
		t.Helper()
		if got != want {
			t.Fatalf("%s: %d, want %d", what, got, want)
		}
	}

	jws := h.validJWS(t)
	expiredJWS := signJWS(t, h.chain.leafKey, h.chain.header(), validTransaction(testNow.Add(-time.Hour)))
	code, _ := post("/v1/register", registerBody(t, testDeviceHex, "production", "storekit", expiredJWS))
	expect("expired proof", code, http.StatusForbidden)
	code, _ = post("/v1/register", registerBody(t, "XYZ", "production", "storekit", jws))
	expect("bad device token", code, http.StatusBadRequest)
	code, registered := post("/v1/register", registerBody(t, testDeviceHex, "production", "storekit", jws))
	expect("register", code, http.StatusOK)
	token := registered.RelayToken

	notice := testNotice(300)
	send := func(what string, status int, body string, want int) {
		t.Helper()
		h.clock.advance(time.Minute)
		h.apns.answer(status, body)
		code, _ := post("/v1/send", sendBody(t, token, notice, "time-sensitive", 60))
		expect(what, code, want)
	}
	send("sent", 200, "", http.StatusOK)
	send("410", 410, `{"reason":"Unregistered"}`, http.StatusGone)
	send("BadDeviceToken", 400, `{"reason":"BadDeviceToken"}`, http.StatusGone)
	send("500", 500, `{"reason":"InternalServerError"}`, http.StatusBadGateway)
	code, _ = post("/v1/send", sendBody(t, "not-a-token", notice, "active", 60))
	expect("made-up relay token", code, http.StatusForbidden)
	code, _ = post("/v1/send", sendBody(t, token, notice, "loud", 60))
	expect("bad level", code, http.StatusBadRequest)
	authorization := h.apns.last(t).header.Get("authorization")

	spend(h.relay.sendLimit, testDeviceHex, h.clock.now())
	code, _ = post("/v1/send", sendBody(t, token, notice, "active", 60))
	expect("send over the limit", code, http.StatusTooManyRequests)

	sendBg := func(what string, status int, body string, want int) {
		t.Helper()
		h.clock.advance(time.Minute)
		h.apns.answer(status, body)
		code, _ := post("/v1/send-background", backgroundSendBody(t, token, notice, 60))
		expect(what, code, want)
	}
	sendBg("bg sent", 200, "", http.StatusOK)
	sendBg("bg 410", 410, `{"reason":"Unregistered"}`, http.StatusGone)
	sendBg("bg 500", 500, `{"reason":"InternalServerError"}`, http.StatusBadGateway)
	code, _ = post("/v1/send-background", backgroundSendBody(t, "not-a-token", notice, 60))
	expect("bg made-up relay token", code, http.StatusForbidden)
	code, _ = post("/v1/send-background", `{"relay_token":"`+token+`","notice":"`+notice+`","ttl":60,"level":"active"}`)
	expect("bg unknown field", code, http.StatusBadRequest)
	spend(h.relay.sendLimit, testDeviceHex, h.clock.now())
	code, _ = post("/v1/send-background", backgroundSendBody(t, token, notice, 60))
	expect("bg over the limit", code, http.StatusTooManyRequests)

	spend(h.relay.registerLimit, testAddress, h.clock.now())
	code, _ = post("/v1/register", registerBody(t, testDeviceHex, "production", "storekit", jws))
	expect("register over the limit", code, http.StatusTooManyRequests)

	panicWith.Store(&token)
	code, _ = post("/v1/register", registerBody(t, testDeviceHex, "production", "storekit", jws))
	expect("register that panics", code, 0)
	code, _ = post("/v1/send", sendBody(t, token, notice, "active", 60))
	expect("send that panics", code, 0)
	code, _ = post("/v1/send-background", backgroundSendBody(t, token, notice, 60))
	expect("bg send that panics", code, 0)
	panicWith.Store(nil)

	// A request net/http refuses before any handler: a header line without a
	// colon, with the relay token in its URL.
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(conn, "POST /v1/send?relay_token=%s HTTP/1.1\r\nHost: relay\r\nno colon %s\r\n\r\n", token, testDeviceHex)
	malformed, _ := io.ReadAll(conn)
	conn.Close()
	if !strings.HasPrefix(string(malformed), "HTTP/1.1 400 ") {
		t.Fatalf("malformed request: %q, want 400", malformed)
	}

	client.CloseIdleConnections()
	cancel()
	if err := <-done; err != nil && err != http.ErrServerClosed {
		t.Fatal(err)
	}
	logs := relayLog.String()
	t.Log(logs)

	for _, want := range []string{
		`"register":{"ok":1,"bad_request":1,"proof":1,"rate_limited":1,"panic":1}`,
		`"send":{"sent":1,"bad_request":1,"expired":1,"unregistered":2,"rate_limited":1,"apns_error":1,"panic":1}`,
		`"send_background":{"sent":1,"bad_request":1,"expired":1,"unregistered":1,"rate_limited":1,"apns_error":1,"panic":1}`,
		`"proof_checks":{"expiresDate":1}`,
		`"apns_reasons":{"BadDeviceToken":1,"InternalServerError":2,"Unregistered":2}`,
	} {
		if !strings.Contains(logs, want) {
			t.Errorf("the logs lack %s", want)
		}
	}
	secrets := map[string]string{
		"device token":        testDeviceHex,
		"relay token":         token,
		"proof":               jws,
		"proof's payload":     strings.Split(jws, ".")[1],
		"proof's signature":   strings.Split(jws, ".")[2],
		"expired proof":       strings.Split(expiredJWS, ".")[2],
		"leaf certificate":    h.chain.header().X5c[0][:40],
		"address":             testAddress,
		"client's address":    "127.0.0.1",
		"notice":              notice,
		"notice's start":      notice[:16],
		"APNs provider token": strings.TrimPrefix(authorization, "bearer "),
		"made-up relay token": "not-a-token",
	}
	for name, out := range map[string]string{"relay's log": logs, "standard log": stdLog.String()} {
		for what, secret := range secrets {
			if strings.Contains(out, secret) {
				t.Errorf("the %s holds the %s", name, what)
			}
		}
	}
}
