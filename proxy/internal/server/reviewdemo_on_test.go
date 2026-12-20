//go:build scrodemo

package server

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/config"
)

// The review demo's switches are set together, the first to on and the
// second to a host name, or not at all; any other SCRO_PROXY_DEMO_ variable
// is refused. Each refusal names what to fix, never a value (D32). With both
// unset the environment passes unchanged and the switch is off.
func TestReviewDemoSwitches(t *testing.T) {
	const accept, host = "SCRO_PROXY_DEMO_ACCEPT_APP_OFFERS=on", "SCRO_PROXY_DEMO_HOST=demo.example.com"
	base := []string{"SCRO_PROXY_DATA_DIR=/data", "SCRO_PROXY_VAULT_ORIGIN=https://demo.example.com"}

	rest, d, err := ReviewDemoSwitches(slices.Clone(base))
	if err != nil || !slices.Equal(rest, base) || d != (ReviewDemo{}) {
		t.Fatalf("neither set: %v %+v %v", rest, d, err)
	}
	rest, d, err = ReviewDemoSwitches(append(slices.Clone(base), accept, host))
	if err != nil || !slices.Equal(rest, base) || d.Host != "demo.example.com" {
		t.Fatalf("both set: %v %+v %v", rest, d, err)
	}
	if _, err := config.Parse(rest); err != nil {
		t.Fatalf("config.Parse after the switches are taken out: %v", err)
	}

	for _, c := range []struct {
		name string
		env  []string
		want string
	}{
		{"accept alone", []string{accept}, "SCRO_PROXY_DEMO_ACCEPT_APP_OFFERS is set without SCRO_PROXY_DEMO_HOST: set SCRO_PROXY_DEMO_HOST"},
		{"host alone", []string{host}, "SCRO_PROXY_DEMO_HOST is set without SCRO_PROXY_DEMO_ACCEPT_APP_OFFERS: set SCRO_PROXY_DEMO_ACCEPT_APP_OFFERS=on"},
		{"accept off", []string{"SCRO_PROXY_DEMO_ACCEPT_APP_OFFERS=off", host}, "SCRO_PROXY_DEMO_ACCEPT_APP_OFFERS: must be on"},
		{"host with a scheme", []string{accept, "SCRO_PROXY_DEMO_HOST=https://demo.example.com"}, "SCRO_PROXY_DEMO_HOST: must be a host name"},
		{"host twice", []string{accept, host, host}, "SCRO_PROXY_DEMO_HOST: set more than once"},
		{"unknown switch", []string{accept, host, "SCRO_PROXY_DEMO_UNLOCKED=1"}, "SCRO_PROXY_DEMO_UNLOCKED: no such demo switch"},
	} {
		rest, d, err := ReviewDemoSwitches(append(slices.Clone(base), c.env...))
		if err == nil || rest != nil || d != (ReviewDemo{}) {
			t.Errorf("%s: %v %+v %v, want a refusal", c.name, rest, d, err)
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %q lacks %q", c.name, err, c.want)
		}
		if strings.Contains(err.Error(), "https://") {
			t.Errorf("%s: %q names a value (D32)", c.name, err)
		}
	}
}

// Run refuses to start the switches on a vault origin whose host is not the
// demo host, before it opens anything.
func TestRunRefusesReviewDemoOnAnotherHost(t *testing.T) {
	cfg := testConfig(t)
	err := Run(context.Background(), cfg, Options{ReviewDemo: ReviewDemo{Host: "demo.example.com"}})
	if err == nil || !strings.Contains(err.Error(), "SCRO_PROXY_DEMO_HOST: the host of SCRO_PROXY_VAULT_ORIGIN is another host") {
		t.Fatalf("Run = %v, want the demo host refusal", err)
	}
}

// With the demo host the vault origin's host, Run starts and says the switch
// is on.
func TestRunReviewDemoOnTheDemoHost(t *testing.T) {
	cfg := testConfig(t)
	logs := &syncBuffer{}
	ready := make(chan Addrs, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, cfg, Options{Log: logs, Ready: func(a Addrs) { ready <- a }, ReviewDemo: ReviewDemo{Host: cfg.RPID}})
	}()
	select {
	case <-ready:
	case err := <-done:
		cancel()
		t.Fatalf("Run returned before ready: %v", err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run after cancel = %v", err)
	}
	if !strings.Contains(logs.String(), "REVIEW DEMO BUILD: SCRO_PROXY_DEMO_ACCEPT_APP_OFFERS is on") {
		t.Errorf("want the review demo warning:\n%s", logs.String())
	}
}
