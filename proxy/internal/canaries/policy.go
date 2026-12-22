package canaries

import (
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/audit"
	"github.com/dsfaccini/scro/proxy/internal/blocks"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
)

// Blocker is the subset of *blocks.List required by PolicyExecutor.
type Blocker interface {
	Until(agentID, instanceID string) (time.Time, bool)
	Start(agentID, instanceID string) (blocks.Block, error)
}

// VaultLocker is the subset of *vault.Vault required by PolicyExecutor.
type VaultLocker interface {
	State() vault.State
	Lock(e vault.Event) error
}

// AuditLogger is the subset of *audit.Log required by PolicyExecutor.
type AuditLogger interface {
	Append(entry audit.Entry) error
}

// PolicyExecutor applies opt-in CanaryPolicy rules without escalating
// unattributed hits, extending active blocks, or auto-blocking on anomalies.
type PolicyExecutor struct {
	Blocker Blocker
	Vault   VaultLocker
	Audit   AuditLogger
	Now     func() time.Time
	Logger  *slog.Logger

	locksMu sync.Mutex
	locks   map[string]*sync.Mutex
}

func (e *PolicyExecutor) scopeMutex(agentID, selector string) *sync.Mutex {
	key := agentID + "\x00" + selector
	e.locksMu.Lock()
	defer e.locksMu.Unlock()
	if e.locks == nil {
		e.locks = map[string]*sync.Mutex{}
	}
	mu := e.locks[key]
	if mu == nil {
		mu = &sync.Mutex{}
		e.locks[key] = mu
	}
	return mu
}

// Enforce executes the configured response policy for one hit and returns the
// effective disposition recorded on the incident.
func (e *PolicyExecutor) Enforce(in HitInput, incidentID, tokenPolicy string, currentTokenGen uint64) string {
	// Calibrated CONNECT anomalies always remain alert-only.
	if in.Kind == KindAnomalyKeyProof || in.Kind == KindAnomalySourceCIDR {
		return DispositionAlert
	}
	if !isDecoyKind(in.Kind) {
		return DispositionAlert
	}
	// Fail closed to alert-only when the current token generation is unknown.
	if currentTokenGen == 0 || in.Generation != currentTokenGen {
		return DispositionAlert
	}

	now := time.Now().UTC()
	if e.Now != nil {
		now = e.Now().UTC()
	}
	log := e.Logger
	if log == nil {
		log = slog.Default()
	}
	agentID := strings.ToLower(in.AgentID)
	policy := store.EffectiveCanaryPolicy(tokenPolicy)

	switch policy {
	case store.CanaryPolicyAlert:
		return DispositionAlert

	case store.CanaryPolicyBlockSession:
		selector := groupBlockSelectorForInstance(in.TokenID, in.InstanceID)
		if selector == "" {
			// Unattributed naked decoy hit: alert only, never escalate to block_machine.
			return DispositionAlertOnlyUnattributedSession
		}
		if e.Blocker != nil {
			mu := e.scopeMutex(agentID, selector)
			mu.Lock()
			defer mu.Unlock()
			// Check the active block using the caller's instance id (not the
			// wildcard group selector) because blocks.Until matches selectors
			// against concrete instance ids.
			if until, blocked := e.Blocker.Until(agentID, in.InstanceID); blocked && until.After(now) {
				// Active block already covers this group; never extend expiry on repeat hits.
				return DispositionBlockSession
			}
			if _, err := e.Blocker.Start(agentID, selector); err != nil {
				log.Warn("canaries: block_session failed", "agent", agentID, "incident", incidentID, "err", err)
				return DispositionAlert
			}
			if e.Audit != nil {
				if entry, err := audit.CanaryBlockStart(now, agentID, selector, incidentID); err == nil {
					if err := e.Audit.Append(entry); err != nil {
						log.Warn("canaries: audit canary.block_start failed", "incident", incidentID, "err", err)
					}
				}
			}
		}
		return DispositionBlockSession

	case store.CanaryPolicyBlockMachine:
		if e.Blocker != nil {
			mu := e.scopeMutex(agentID, "")
			mu.Lock()
			defer mu.Unlock()
			if until, blocked := e.Blocker.Until(agentID, ""); blocked && until.After(now) {
				// Active machine block already in force; never extend expiry on repeat hits.
				return DispositionBlockMachine
			}
			if _, err := e.Blocker.Start(agentID, ""); err != nil {
				log.Warn("canaries: block_machine failed", "agent", agentID, "incident", incidentID, "err", err)
				return DispositionAlert
			}
			if e.Audit != nil {
				if entry, err := audit.CanaryBlockStart(now, agentID, "", incidentID); err == nil {
					if err := e.Audit.Append(entry); err != nil {
						log.Warn("canaries: audit canary.block_start failed", "incident", incidentID, "err", err)
					}
				}
			}
		}
		return DispositionBlockMachine

	case store.CanaryPolicyLockVault:
		if e.Vault != nil {
			mu := e.scopeMutex("", "vault")
			mu.Lock()
			defer mu.Unlock()
			if e.Vault.State() == vault.Locked {
				return DispositionLockVault
			}
			if err := e.Vault.Lock(vault.EventLocalLock); err != nil {
				log.Warn("canaries: lock_vault failed", "agent", agentID, "incident", incidentID, "err", err)
				return DispositionAlert
			}
			if e.Audit != nil {
				if entry, err := audit.CanaryVaultLock(now, agentID, incidentID); err == nil {
					if err := e.Audit.Append(entry); err != nil {
						log.Warn("canaries: audit canary.vault_lock failed", "incident", incidentID, "err", err)
					}
				}
			}
		}
		return DispositionLockVault

	default:
		return DispositionAlert
	}
}

// groupBlockSelectorForInstance returns fw:<tokenID>:g_<group>/* only when
// instanceID is a verified forwarder instance belonging to tokenID.
func groupBlockSelectorForInstance(tokenID, instanceID string) string {
	if tokenID == "" || instanceID == "" {
		return ""
	}
	group := store.GroupOfInstance(instanceID)
	expectedPrefix := store.ForwarderInstancePrefix + tokenID + ":g_"
	if !strings.HasPrefix(group, expectedPrefix) {
		return ""
	}
	selector := group + "/*"
	if !store.IsGroupBlockSelector(selector) {
		return ""
	}
	return selector
}
