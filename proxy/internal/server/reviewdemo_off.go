//go:build !scrodemo

package server

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
)

// ReviewDemo is empty: only a build with the scrodemo tag has the review
// demo's switches (docs/design/native-app.md §8.3).
type ReviewDemo struct{}

// ReviewDemoSwitches refuses every SCRO_PROXY_DEMO_ variable, naming each: this
// build has no demo switches, so none may go unread. Without one it returns
// environ unchanged.
func ReviewDemoSwitches(environ []string) ([]string, ReviewDemo, error) {
	var errs []error
	for _, kv := range environ {
		if k, _, _ := strings.Cut(kv, "="); strings.HasPrefix(k, "SCRO_PROXY_DEMO_") {
			errs = append(errs, fmt.Errorf("%s: this build of scro-proxy has no demo switches; unset it", k))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, ReviewDemo{}, err
	}
	return environ, ReviewDemo{}, nil
}

func (ReviewDemo) checkHost(string) error { return nil }
func (ReviewDemo) enabled() bool          { return false }

func (ReviewDemo) enable(*admin.Handler, *vault.Vault, string, string, *store.Store, *slog.Logger) error {
	return nil
}
