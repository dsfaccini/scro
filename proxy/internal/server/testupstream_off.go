//go:build !proxytest

package server

import "log/slog"

// TestUpstreams returns environ unchanged and no hooks. Only the test build
// (tag proxytest) reads SCRO_PROXY_TEST_UPSTREAM, SCRO_PROXY_TEST_UPSTREAM_CA
// and SCRO_PROXY_TEST_UPSTREAM_STRICT; here they stay in the environment, so
// config.Parse rejects them as unknown (D96).
func TestUpstreams(environ []string, _ *slog.Logger) ([]string, Options, error) {
	return environ, Options{}, nil
}
