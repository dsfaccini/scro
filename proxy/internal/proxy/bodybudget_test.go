package proxy

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func (b *bodyBudget) state() (free, waiting int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.free, b.waiting
}

// TestBodyBudget: a take waits for room given back, a wait ends with its
// context, and a request that holds room waits only for room that frees up
// while every waiting request keeps what it holds (C303).
func TestBodyBudget(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	b := newBodyBudget(10)
	if !b.take(ctx, 4, 0) || !b.take(ctx, 3, 0) {
		t.Fatal("room that is free was not taken")
	}
	// A holds 3 and waits for 6: the 4 another request holds come back.
	a := make(chan bool)
	go func() { a <- b.take(ctx, 6, 3) }()
	for _, waiting := b.state(); waiting != 3; _, waiting = b.state() {
		time.Sleep(time.Millisecond)
	}
	// B holds 2 and asks for 6: with A's 3 and its own 2 held by waiters, 5 at most can free up.
	if !b.take(ctx, 2, 0) || b.take(ctx, 6, 2) {
		t.Fatal("a wait that could never end was not refused")
	}
	b.give(2)
	b.give(4)
	if !<-a {
		t.Fatal("A did not get the room given back")
	}
	if free, waiting := b.state(); free != 1 || waiting != 0 {
		t.Fatalf("free %d, waiting %d; want 1, 0", free, waiting)
	}
	short, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	if b.take(short, 2, 0) {
		t.Fatal("a take past its deadline got room")
	}
	b.give(9)
	if free, waiting := b.state(); free != 10 || waiting != 0 {
		t.Fatalf("free %d, waiting %d; want 10, 0", free, waiting)
	}
}

// TestBodyBudgetQueues: a body that does not fit waits while another
// request's body is held through its authorize call, then goes through; a
// chunked body holds only its length once read (C303).
func TestBodyBudgetQueues(t *testing.T) {
	t.Parallel()
	h := newHarness(t, func(c *Config) { c.MaxBodyBytes, c.BodyBudgetBytes = 100<<10, 150<<10 })
	release := make(chan struct{})
	held := make(chan struct{})
	h.setAuthorize(func(w http.ResponseWriter, r *http.Request, req map[string]any) {
		if u, _ := req["url"].(string); strings.HasSuffix(u, "/gated/first") {
			close(held)
			<-release
		}
		allowAuthorize(w, r, req)
	})
	first := make(chan result)
	go func() {
		conn, br := h.terminated(h.ghHost)
		first <- do(t, conn, br, http.MethodPost, "https://"+h.ghHost+"/gated/first", nil, strings.Repeat("a", 100<<10))
	}()
	<-held
	if free, _ := h.proxy.bodies.state(); free != 50<<10 {
		t.Fatalf("free %d while the first body is held, want %d", free, 50<<10)
	}
	second := make(chan result)
	go func() {
		conn, br := h.terminated(h.ghHost)
		chunk := strings.Repeat("b", 80<<10)
		second <- raw(t, conn, br, fmt.Sprintf("POST /gated/second HTTP/1.1\r\nHost: %s\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n0\r\n\r\n", h.ghHost, len(chunk), chunk))
	}()
	time.Sleep(200 * time.Millisecond)
	if n := len(h.authorizeCalls()); n != 1 {
		t.Fatalf("%d authorize calls while the first body holds the room the second needs, want 1", n)
	}
	close(release)
	for name, c := range map[string]chan result{"first": first, "second": second} {
		if r := <-c; r.status != http.StatusOK {
			t.Fatalf("%s: %d %q", name, r.status, r.body)
		}
	}
	if free, waiting := h.proxy.bodies.state(); free != 150<<10 || waiting != 0 {
		t.Fatalf("free %d, waiting %d after both requests, want all room back", free, waiting)
	}
}

// TestBodyBudgetBusy: a body that finds no room within GateTimeout is refused
// as busy, 503, with what to do, before or after its first read; the rest of
// a body the client is still sending is read into nothing first, so the
// client reads the refusal (C303).
func TestBodyBudgetBusy(t *testing.T) {
	t.Parallel()
	h := newHarness(t, func(c *Config) { c.GateTimeout = 100 * time.Millisecond })
	size := h.proxy.bodies.size
	busy := func(name string, r result) {
		t.Helper()
		if r.status != http.StatusServiceUnavailable || !strings.Contains(r.body, "send the request again in a minute") {
			t.Fatalf("%s: got %d %q", name, r.status, r.body)
		}
	}
	if !h.proxy.bodies.take(context.Background(), size, 0) {
		t.Fatal("could not take the whole budget")
	}
	conn, br := h.terminated(h.ghHost)
	busy("no room for the first read", do(t, conn, br, http.MethodPost, "https://"+h.ghHost+"/repos/o/r/issues", nil, `{"title":"t"}`))

	h.proxy.bodies.give(bodyFirstRead)
	conn, br = h.terminated(h.ghHost)
	chunk := strings.Repeat("c", 4<<20)
	sent := make(chan error, 1)
	go func() {
		_, err := fmt.Fprintf(conn, "POST /repos/o/r/issues HTTP/1.1\r\nHost: %s\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n0\r\n\r\n", h.ghHost, len(chunk), chunk)
		sent <- err
	}()
	busy("no room for the rest", readResult(t, br, http.MethodPost))
	if err := <-sent; err != nil {
		t.Fatalf("the client could not send its whole body: %v", err)
	}
	if free, waiting := h.proxy.bodies.state(); free != bodyFirstRead || waiting != 0 {
		t.Fatalf("free %d, waiting %d after the refusals, want %d, 0", free, waiting, bodyFirstRead)
	}
	if hits := h.hits(); len(hits) != 0 {
		t.Fatalf("%d upstream hits, want none", len(hits))
	}
}
