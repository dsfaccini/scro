//go:build !scrodemo

package fetch

import "github.com/dsfaccini/scro/proxy/internal/store"

func passkeyKindForGate(p store.Passkey) string { return p.Kind() }
