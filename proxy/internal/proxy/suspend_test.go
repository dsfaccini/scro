package proxy

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/redact"
	"github.com/dsfaccini/scro/proxy/internal/testing/sleepclock"
)

// Each wait below has a GateTimeout of an hour, so only the clock's Sleep can
// end it within the test.

func TestCompileRedactorDeadlineCountsSleep(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	clk := sleepclock.New()
	h.proxy.clock, h.proxy.cfg.GateTimeout = clk, time.Hour
	h.proxy.redactors = redact.NewBudget(1 << 20)
	release, err := h.proxy.redactors.Reserve(t.Context(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	done := make(chan error, 1)
	go func() {
		_, _, err := h.proxy.compileRedactor(context.Background(), redact.Spec{Seeds: [][]byte{[]byte("sk-sleep-test-1234")}}, nil)
		done <- err
	}()
	waitCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if !h.proxy.redactors.WaitForWaiters(waitCtx, 1) {
		t.Fatal("compileRedactor did not wait on the redactor budget")
	}
	clk.Sleep(2 * time.Hour)
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("compileRedactor succeeded past its deadline")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("compileRedactor outlived a sleep past its deadline")
	}
}

func TestReadBodyDeadlineCountsSleep(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	clk := sleepclock.New()
	h.proxy.clock, h.proxy.cfg.GateTimeout = clk, time.Hour
	size := h.proxy.bodies.size
	if !h.proxy.bodies.take(t.Context(), size, 0) {
		t.Fatal("could not fill the body budget")
	}
	defer h.proxy.bodies.give(size)
	req, err := http.NewRequest(http.MethodPost, "https://api.example/", strings.NewReader("body"))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan refusal, 1)
	go func() {
		_, _, kind, _ := h.proxy.readBody(bufio.NewWriter(io.Discard), req)
		done <- kind
	}()
	select {
	case <-clk.Armed:
	case <-time.After(5 * time.Second):
		t.Fatal("readBody set no deadline on the clock")
	}
	clk.Sleep(2 * time.Hour)
	select {
	case kind := <-done:
		if kind != refBodyBudget {
			t.Fatalf("refusal = %v, want refBodyBudget", kind)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("readBody outlived a sleep past its deadline")
	}
}
