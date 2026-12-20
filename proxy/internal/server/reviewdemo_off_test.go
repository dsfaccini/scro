//go:build !scrodemo

package server

import (
	"slices"
	"strings"
	"testing"
)

// A release build has no demo switches: serve refuses every SCRO_PROXY_DEMO_
// variable, naming each, and passes an environment without one unchanged
// (docs/design/native-app.md §8.3).
func TestReviewDemoSwitchesRefusedInDefaultBuild(t *testing.T) {
	env := []string{
		"SCRO_PROXY_DATA_DIR=/data",
		"SCRO_PROXY_DEMO_ACCEPT_APP_OFFERS=on",
		"SCRO_PROXY_DEMO_HOST=demo.example.com",
		"SCRO_PROXY_DEMO_ANYTHING=1",
	}
	rest, _, err := ReviewDemoSwitches(slices.Clone(env))
	if err == nil || rest != nil {
		t.Fatalf("ReviewDemoSwitches = %v, %v; want a refusal", rest, err)
	}
	for _, name := range env[1:] {
		name, _, _ = strings.Cut(name, "=")
		if want := name + ": this build of scro-proxy has no demo switches"; !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "demo.example.com") {
		t.Errorf("error %q names a value (D32)", err)
	}
	clean := []string{"SCRO_PROXY_DATA_DIR=/data", "SCRO_PROXY_DEMOX=1", "OTHER_DEMO_HOST=x"}
	rest, _, err = ReviewDemoSwitches(slices.Clone(clean))
	if err != nil || !slices.Equal(rest, clean) {
		t.Fatalf("ReviewDemoSwitches without a demo variable = %v, %v", rest, err)
	}
}
