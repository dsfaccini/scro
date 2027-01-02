package fetch

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/testing/sleepclock"
)

// The upstream never connects, so only the clock's Sleep ends the round trip.
func TestRoundTripDeadlineCountsSleep(t *testing.T) {
	hs := newHarness(t)
	clk := sleepclock.New()
	hs.h.clock, hs.h.cfg.Timeout = clk, time.Hour
	dialing := make(chan struct{})
	hs.h.upstream = &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			close(dialing)
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- hs.do(t, seamSecret, fetchBody("github-ro", http.MethodGet, "https://"+apiHost+"/repos/o/r", ""))
	}()
	select {
	case <-dialing:
	case w := <-done:
		t.Fatalf("fetch ended before it dialed: %d %s", w.Code, w.Body)
	case <-time.After(5 * time.Second):
		t.Fatal("fetch never dialed")
	}
	clk.Sleep(2 * time.Hour)
	select {
	case w := <-done:
		if w.Code != http.StatusBadGateway {
			t.Fatalf("status = %d, want 502", w.Code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("round trip outlived a sleep past its deadline")
	}
}
