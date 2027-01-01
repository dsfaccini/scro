package admin

import (
	"slices"
	"strings"

	"github.com/dsfaccini/scro/proxy/internal/audit"
	"github.com/dsfaccini/scro/proxy/internal/counters"
	"github.com/dsfaccini/scro/proxy/internal/gcp"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/sigv4"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/workspace"
)

const googleScopePrefix = "https://www.googleapis.com/auth/"

// CounterGates are the gate ids a credential may carry, sorted.
func CounterGates() []string {
	return slices.Sorted(slices.Values(append(PresetGates(), store.SSHGate)))
}

// PresetGates are the gates of HTTP requests, sorted. The SSH gate is none of them.
func PresetGates() []string { return slices.Clone(presetGates.gates) }

// CounterChanges are the change names the counter read counts vault audit log
// records by, sorted: the signed actions that write a record, the start of a
// security change, and the changes the proxy process records with no passkey.
func CounterChanges() []string {
	out := []string{
		KindSecurityStart, audit.KindTokenReleaseCredentials, audit.KindJWTTrustExchange, audit.KindBlockStart,
	}
	for kind := range actionKinds {
		// A read tap writes no record, and counts apart.
		if kind != KindVaultRead {
			out = append(out, kind)
		}
	}
	slices.Sort(out)
	return out
}

// CounterInventory counts what st holds. A key of its maps is a gate id, a
// preset name or one of the closed lists of internal/counters.
func CounterInventory(st store.State) counters.Inventory {
	gates := CounterGates()
	inv := counters.Inventory{
		Credentials:       uint64(len(st.Credentials)),
		CredentialsByGate: counters.Counts{}, CredentialsSkippingGate: counters.Counts{}, CredentialsByPreset: counters.Counts{},
		CredentialFieldPlacements: counters.Counts{},
		GoogleWorkspaceAccess:     counters.Counts{},
		Tokens:                    uint64(len(st.Tokens)),
		TokensByKeyTier:           counters.Counts{},
		JWTTrusts:                 uint64(len(st.JWTTrusts)),
		JWTTrustsByProfile:        counters.Counts{},
		Passkeys:                  counters.Counts{},
	}
	for _, c := range st.Credentials {
		inv.CredentialsByPreset[presets.CounterName(c)]++
		if c.Gate == "" {
			inv.CredentialsByGate[counters.NoGate]++
			// The hosts of these three take no credential without their gate.
			if _, need, _ := presetGates.gatedHost(slices.Concat(c.Allow, c.Ask)); need != sigv4.Gate && need != gcp.Gate && need != workspace.Gate {
				inv.CredentialsSkippingGate.Add(gates, need)
			}
		} else {
			inv.CredentialsByGate.Add(gates, c.Gate)
		}
		placed := map[store.PlaceIn]bool{}
		for _, inj := range c.Inject {
			for _, p := range inj.Place {
				placed[p.In] = true
			}
		}
		for in := range placed {
			inv.CredentialFieldPlacements.Add(counters.FieldPlacements, string(in))
		}
		if c.GoogleGrant != nil {
			for _, scope := range c.GoogleGrant.Scopes {
				if name, ok := strings.CutPrefix(scope, googleScopePrefix); ok {
					inv.GoogleWorkspaceAccess.Add(counters.GoogleWorkspaceScopes, name)
				}
			}
		}
	}
	for _, t := range st.Tokens {
		tier := t.KeyTier
		if len(t.PublicKey) == 0 {
			tier = counters.TierBearer
		}
		inv.TokensByKeyTier.Add(counters.KeyTiers, tier)
		if wide(t) {
			inv.TokensWide++
		}
		if len(t.Alerts) > 0 {
			inv.TokensWithAlerts++
		}
	}
	for _, t := range st.JWTTrusts {
		inv.JWTTrustsByProfile.Add(counters.JWTProfiles, t.Profile)
	}
	for _, p := range st.Passkeys {
		if p.Unlocks() {
			inv.Passkeys[counters.PasskeyUnlocks]++
		} else {
			inv.Passkeys[counters.PasskeyApprovesOnly]++
		}
	}
	return inv
}

// wide reports whether t works from more than one machine's addresses: from
// any address, or from a source CIDR wider than /32 or /64.
func wide(t store.Token) bool {
	if len(t.SourceCIDRs) == 0 {
		return !t.BindFirstUse
	}
	for _, p := range t.SourceCIDRs {
		one := 64
		if p.Addr().Unmap().Is4() {
			one = 32
		}
		if p.Bits() < one {
			return true
		}
	}
	return false
}
