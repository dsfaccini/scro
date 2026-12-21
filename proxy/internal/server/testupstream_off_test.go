//go:build !proxytest

package server

import (
	"bytes"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/config"
)

// The production build has no test upstreams: the hook constructor passes the
// environment through and returns no hooks, so config.Parse refuses the
// variables (D96).
func TestTestUpstreamsOffInDefaultBuild(t *testing.T) {
	env := []string{
		"SCRO_PROXY_DATA_DIR=" + t.TempDir(),
		"SCRO_PROXY_VAULT_ORIGIN=https://vault.example.com",
		"SCRO_PROXY_TEST_UPSTREAM=api.github.com=127.0.0.1:9443",
		"SCRO_PROXY_TEST_UPSTREAM_CA=/nonexistent/ca.pem",
		"SCRO_PROXY_TEST_UPSTREAM_STRICT=1",
	}
	var log bytes.Buffer
	rest, o, err := TestUpstreams(slices.Clone(env), slog.New(slog.NewJSONHandler(&log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(rest, env) {
		t.Errorf("environment changed: %v", rest)
	}
	if o.UpstreamRoots != nil || o.Resolver != nil || o.Dial != nil || o.Clock != nil || o.Log != nil || o.Ready != nil {
		t.Errorf("default build returned hooks: %+v", o)
	}
	if log.Len() != 0 {
		t.Errorf("default build logged: %s", log.String())
	}
	_, err = config.Parse(rest)
	for _, name := range []string{"SCRO_PROXY_TEST_UPSTREAM:", "SCRO_PROXY_TEST_UPSTREAM_CA:", "SCRO_PROXY_TEST_UPSTREAM_STRICT:"} {
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("config.Parse = %v, want %s rejected", err, name)
		}
	}
}
