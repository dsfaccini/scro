package proxy

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestGracefulShutdown(t *testing.T) {
	t.Parallel()
	t.Run("request waiting on gate gets 503 restarting and sends nothing upstream", func(t *testing.T) {
		h := newHarness(t)
		inGate := make(chan struct{})
		gateDone := make(chan struct{})
		h.setAuthorize(func(w http.ResponseWriter, r *http.Request, _ map[string]any) {
			close(inGate)
			<-r.Context().Done()
			close(gateDone)
		})

		conn, br := h.terminated(h.ghHost)
		done := make(chan result, 1)
		go func() {
			done <- do(t, conn, br, http.MethodGet, "https://"+h.ghHost+"/gated/slow", nil, "")
		}()

		<-inGate
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := h.proxy.Shutdown(ctx); err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
		r := <-done
		<-gateDone
		if r.status != http.StatusServiceUnavailable {
			t.Fatalf("got status %d, want 503 (%q)", r.status, r.body)
		}
		var body map[string]string
		if err := json.Unmarshal([]byte(r.body), &body); err != nil || !strings.Contains(body["message"], "the proxy process is restarting") {
			t.Fatalf("got body %q, want restarting refusal", r.body)
		}
		if len(h.hits()) != 0 {
			t.Fatalf("upstream received %d requests, want 0", len(h.hits()))
		}
	})

	t.Run("request already sent upstream finishes cleanly before shutdown returns", func(t *testing.T) {
		h := newHarness(t)
		inUpstream := make(chan struct{})
		release := make(chan struct{})
		h.mu.Lock()
		h.events = func(w http.ResponseWriter) {
			close(inUpstream)
			<-release
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
		h.mu.Unlock()

		conn, br := h.terminated(h.ghHost)
		done := make(chan result, 1)
		go func() {
			done <- do(t, conn, br, http.MethodGet, "https://"+h.ghHost+"/repos/o/r/events", nil, "")
		}()

		<-inUpstream
		shutDone := make(chan error, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			shutDone <- h.proxy.Shutdown(ctx)
		}()
		// Give Shutdown a moment to enter its wait, then let upstream finish.
		time.Sleep(50 * time.Millisecond)
		close(release)

		r := <-done
		if r.status != http.StatusOK || strings.TrimSpace(r.body) != `{"ok":true}` {
			t.Fatalf("got %d %q, want 200 ok", r.status, r.body)
		}
		if err := <-shutDone; err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
	})

	t.Run("idle terminated connection closes immediately on shutdown", func(t *testing.T) {
		h := newHarness(t)
		conn, br := h.terminated(h.ghHost)
		r := do(t, conn, br, http.MethodGet, "https://"+h.ghHost+"/user", nil, "")
		if r.status != http.StatusOK {
			t.Fatalf("first request: %d", r.status)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := h.proxy.Shutdown(ctx); err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
	})
}
