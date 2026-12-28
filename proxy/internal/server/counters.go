package server

import (
	"sync"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/audit"
	"github.com/dsfaccini/scro/proxy/internal/counters"
	"github.com/dsfaccini/scro/proxy/internal/gate"
	"github.com/dsfaccini/scro/proxy/internal/route"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
)

// canaryCounts counts breach-canary records; *canaries.Manager implements it.
type canaryCounts interface {
	// CountIncidents counts by kind the incidents first recorded in [since, until).
	CountIncidents(since, until time.Time) map[string]uint64
	// MachinesWithActiveDecoys counts the machines with an active decoy.
	MachinesWithActiveDecoys() uint64
}

// counterSource implements fetch.CounterSource over the vault's records.
type counterSource struct {
	store  *store.Store
	vault  *vault.Vault
	audit  *audit.Log
	counts *counters.Set
	// canaries is nil while breach canaries are off.
	canaries canaryCounts

	mu       sync.Mutex
	settings counters.Settings
}

func (c *counterSource) setPreviewLimits(l gate.PreviewLimits) {
	overrides := l.Overrides(append(admin.CounterGates(), route.Gate))
	c.mu.Lock()
	defer c.mu.Unlock()
	c.settings.BodyPreviewOverrides = overrides
}

func (c *counterSource) CounterInventory() *counters.Inventory {
	if c.vault.State() != vault.Unlocked {
		return nil
	}
	inv := admin.CounterInventory(c.store.Snapshot())
	return &inv
}

func (c *counterSource) CounterWeek(since, until time.Time) (counters.Week, error) {
	week := counters.Week{VaultChanges: counters.Counts{}, UnlockWindows: counters.Counts{}, SecurityIncidentsTotal: counters.Counts{}}
	changes := admin.CounterChanges()
	err := c.audit.Visit(since, until, func(kind string, window time.Duration) {
		week.VaultChanges.Add(changes, kind)
		if kind == admin.KindVaultUnlock {
			week.UnlockWindows.Add(counters.Windows, counters.Window(window))
		}
	})
	if err != nil {
		return counters.Week{}, err
	}
	if c.canaries != nil {
		for kind, n := range c.canaries.CountIncidents(since, until) {
			for range n {
				week.SecurityIncidentsTotal.Add(counters.IncidentKinds, kind)
			}
		}
	}
	return week, nil
}

func (c *counterSource) CounterLive() counters.Live { return c.counts.Snapshot() }

func (c *counterSource) CounterSettings() counters.Settings {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.settings
}

func (c *counterSource) MachinesWithCanaries() uint64 {
	if c.canaries == nil {
		return 0
	}
	return c.canaries.MachinesWithActiveDecoys()
}
