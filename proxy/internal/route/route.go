// Package route holds the constants for the generic gate ("route"), which
// handles requests matching a credential's ask rules when the credential has
// no service gate (docs/design/credential-prompts.md §6).
package route

// Gate is the gate id the proxy process sends ask-rule matches to for a
// credential without a service gate.
const Gate = "route"

// DefaultFetchPaths are the read-through GET path globs the generic gate may
// read when SCRO_PROXY_GATE_ROUTE_FETCH_PATHS is not set: Tailscale device
// lookup and Hetzner Cloud server lookup. Each lookup is still bound by the
// credential's own allow and deny rules.
var DefaultFetchPaths = []string{
	"/api/v2/device/*",
	"/v1/servers/*",
}
