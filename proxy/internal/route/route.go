// Package route holds the constants for the generic gate ("route"), which
// handles requests matching a credential's ask rules when the credential has
// no service gate (docs/design/credential-prompts.md §6).
package route

// Gate is the gate id the proxy process sends ask-rule matches to for a
// credential without a service gate.
const Gate = "route"

// DefaultFetchPaths are the read-through GET path globs the generic gate may
// read when SCRO_PROXY_GATE_ROUTE_FETCH_PATHS is not set: Tailscale device
// lookup, Hetzner Cloud server lookup, and Polar items, for a credential
// stored before the preset polar carried the gate polar. Each lookup is still bound by the credential's own allow and deny
// rules.
var DefaultFetchPaths = []string{
	"/api/v2/device/*",
	"/v1/servers/*",
	"/v1/orders/*",
	"/v1/subscriptions/*",
	"/v1/disputes/*",
	"/v1/customers/*",
	"/v1/customers/*/state",
	"/v1/customers/external/*",
	"/v1/customers/external/*/state",
	"/v1/products/*",
	"/v1/benefits/*",
	"/v1/discounts/*",
	"/v1/meters/*",
	"/v1/checkout-links/*",
}
