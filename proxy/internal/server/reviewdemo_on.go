//go:build scrodemo

package server

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/audit"
	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
)

// The review demo's switches (docs/design/native-app.md §8.3). Only this
// build, with the scrodemo tag, reads them.
const (
	reviewDemoPrefix    = "SCRO_PROXY_DEMO_"
	reviewDemoAcceptVar = "SCRO_PROXY_DEMO_ACCEPT_APP_OFFERS"
	reviewDemoHostVar   = "SCRO_PROXY_DEMO_HOST"
)

// ReviewDemo is the review demo's switches: Host is SCRO_PROXY_DEMO_HOST,
// set only together with SCRO_PROXY_DEMO_ACCEPT_APP_OFFERS=on; "" with both
// unset, when the proxy process runs as a release build does.
type ReviewDemo struct {
	Host string
}

func (d ReviewDemo) enabled() bool { return d.Host != "" }

// ReviewDemoSwitches removes the SCRO_PROXY_DEMO_ variables from environ and
// returns them. SCRO_PROXY_DEMO_ACCEPT_APP_OFFERS=on and SCRO_PROXY_DEMO_HOST,
// a host name, are set together or not at all; any other SCRO_PROXY_DEMO_
// variable is refused. Errors name the variable, never its value (D32).
func ReviewDemoSwitches(environ []string) ([]string, ReviewDemo, error) {
	rest := make([]string, 0, len(environ))
	got := map[string]string{}
	var errs []error
	for _, kv := range environ {
		k, v, _ := strings.Cut(kv, "=")
		switch {
		case !strings.HasPrefix(k, reviewDemoPrefix):
			rest = append(rest, kv)
		case k != reviewDemoAcceptVar && k != reviewDemoHostVar:
			errs = append(errs, fmt.Errorf("%s: no such demo switch; the demo switches are %s and %s", k, reviewDemoAcceptVar, reviewDemoHostVar))
		default:
			if _, dup := got[k]; dup {
				errs = append(errs, fmt.Errorf("%s: set more than once", k))
			}
			got[k] = v
		}
	}
	accept, hasAccept := got[reviewDemoAcceptVar]
	host, hasHost := got[reviewDemoHostVar]
	switch {
	case hasAccept && !hasHost:
		errs = append(errs, fmt.Errorf("%s is set without %s: set %s to the host of SCRO_PROXY_VAULT_ORIGIN, or unset both", reviewDemoAcceptVar, reviewDemoHostVar, reviewDemoHostVar))
	case hasHost && !hasAccept:
		errs = append(errs, fmt.Errorf("%s is set without %s: set %s=on, or unset both", reviewDemoHostVar, reviewDemoAcceptVar, reviewDemoAcceptVar))
	}
	if hasAccept && accept != "on" {
		errs = append(errs, fmt.Errorf("%s: must be on; unset it and %s to run without the demo switches", reviewDemoAcceptVar, reviewDemoHostVar))
	}
	if hasHost && !config.HostName(host) {
		errs = append(errs, fmt.Errorf("%s: must be a host name in lower case, such as demo.example.com, with no scheme, port or trailing dot", reviewDemoHostVar))
	}
	if err := errors.Join(errs...); err != nil {
		return nil, ReviewDemo{}, err
	}
	return rest, ReviewDemo{Host: host}, nil
}

// checkHost refuses to start the demo switches on any listener but the demo
// host's: rpID is the host of SCRO_PROXY_VAULT_ORIGIN, the vault page's host,
// so a copied config cannot open a production vault.
func (d ReviewDemo) checkHost(rpID string) error {
	if d.Host == "" || d.Host == rpID {
		return nil
	}
	return fmt.Errorf("%s: the host of SCRO_PROXY_VAULT_ORIGIN is another host, and the demo switches run only on the review demo's own vault host; set %s to that host only on the review demo's VM, or unset it and %s", reviewDemoHostVar, reviewDemoHostVar, reviewDemoAcceptVar)
}

// enable turns SCRO_PROXY_DEMO_ACCEPT_APP_OFFERS on in h, sealing with v,
// after the audit log and saved passkeys agree.
func (d ReviewDemo) enable(h *admin.Handler, v *vault.Vault, rpID, auditPath string, st *store.Store, logger *slog.Logger) error {
	if d.Host == "" {
		return nil
	}
	if err := audit.CheckReviewDemoState(auditPath, st.Snapshot()); err != nil {
		return fmt.Errorf("%s: %w", reviewDemoAcceptVar, err)
	}
	if err := h.AcceptAppOffersForReviewDemo(d.Host, rpID, v.SealAppVaultKeyForReviewDemo); err != nil {
		return err
	}
	logger.Warn("REVIEW DEMO BUILD: "+reviewDemoAcceptVar+" is on: the proxy process adds every scro app passkey offer itself and seals the vault key to it; never run it on a vault that holds anything real",
		"host", d.Host)
	return nil
}
