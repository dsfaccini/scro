package fetch

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/blocks"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// VaultStatePath is the vault state read (docs/seam.md §7).
const VaultStatePath = "/v1/vault-state"

// VaultState is the vault at one instant, as the vault state read serves it.
type VaultState struct {
	// Vault is "uninitialized", "locked" or "unlocked", as in GET /v1/status.
	Vault string
	// Since is when the vault entered that state.
	Since time.Time
	// WindowEndsAt is the open window's end; zero unless unlocked.
	WindowEndsAt time.Time
	// LockedBy names what locked a locked vault: "start", "upgrade", "setup",
	// "passkey", "local", "window" or "error"; "" unless locked.
	LockedBy string
	// UpgradeVersion is the version from planned-restart.json while LockedBy is
	// "upgrade"; "" otherwise.
	UpgradeVersion string
	// Build is the proxy binary's build id; "" when unset.
	Build string
	// StartedAt is when the proxy process started; zero when unset.
	StartedAt time.Time
	// StateSeq is state.json's state_seq and AuditRecords the vault audit
	// log's record count. Both are plaintext and only grow, so the gate
	// process keeps the last of each and alerts when one goes down (C281).
	StateSeq     uint64
	AuditRecords int
	// VaultID is the lowercase hex SHA-256 of state.json's vault_check, or ""
	// before setup. It changes on a start-over so the gate ends every grant
	// and pending approval from the old vault.
	VaultID string
	// SecurityChanges are the passkey changes that wait the security delay,
	// for the gate's notices (C289).
	SecurityChanges []store.SecurityChangeView
	// Blocks are the blocks in force, which the gate keeps a copy of.
	Blocks []blocks.Block
	// RecentBlocks are recent block episodes (including blocks lifted within
	// RecentRetention) so the gate still revokes pre-block grants after a rapid
	// block+lift between polls.
	RecentBlocks []blocks.Block
	// BlocksRev is the producer's monotonic uint64 decimal block-list revision
	// ("0" for a Fence-backed R21 producer with no block mutations; "" when
	// omitted by an older or no-Fence producer).
	BlocksRev string
	// BlocksUnavailable marks that the block store's disk durability is
	// uncertain (blocks.ErrUncertain); serveVaultState fails closed with 503
	// instead of serving a stale list or uncommitted revision.
	BlocksUnavailable bool
	// R21 optional enforcement metadata (empty when R21 is off).
	EnforcementMode       string
	EnforcementGeneration string
	GlobalSignoutEpoch    string
	FenceSeq              string
}

// VaultStates gives the vault state; the server's adapter implements it over
// the vault.
type VaultStates interface {
	VaultState() VaultState
}

type vaultStateView struct {
	Vault                 string               `json:"vault"`
	Since                 string               `json:"since"`
	WindowEndsAt          *string              `json:"window_ends_at"`
	LockedBy              *string              `json:"locked_by"`
	UpgradeVersion        string               `json:"upgrade_version,omitempty"`
	Build                 string               `json:"build,omitempty"`
	StartedAt             string               `json:"started_at,omitempty"`
	StateSeq              uint64               `json:"state_seq"`
	AuditRecords          int                  `json:"audit_records"`
	VaultID               *string              `json:"vault_id"`
	SecurityChanges       []securityChangeView `json:"security_changes"`
	Blocks                []blockView          `json:"blocks"`
	RecentBlocks          []blockView          `json:"recent_blocks,omitempty"`
	BlocksRev             string               `json:"blocks_rev,omitempty"`
	EnforcementMode       string               `json:"enforcement_mode,omitempty"`
	EnforcementGeneration string               `json:"enforcement_generation,omitempty"`
	GlobalSignoutEpoch    string               `json:"global_signout_epoch,omitempty"`
	FenceSeq              string               `json:"fence_seq,omitempty"`
}

// blockView is a block on the vault state read. InstanceID is "" for a block
// of a whole machine or cloud job.
type blockView struct {
	AgentID    string `json:"agent_id"`
	InstanceID string `json:"instance_id"`
	StartedAt  string `json:"started_at"`
	EndsAt     string `json:"ends_at"`
}

// securityChangeView is a pending security change on the vault state read:
// what the gate's notices say, by passkey name.
type securityChangeView struct {
	ID               webauthn.Base64URL `json:"id"`
	Kind             string             `json:"kind"`
	TargetName       string             `json:"target_name"`
	SignerName       string             `json:"signer_name"`
	StartedAt        string             `json:"started_at"`
	EarliestFinishAt string             `json:"earliest_finish_at"`
}

// serveVaultState answers GET /v1/vault-state: the vault's state, since when,
// the window's end and what locked it, for the gate's lock alerts, and
// state_seq and the audit log's record count, its rollback witness. It reads
// no record, so it answers while locked and before the first unlock. It
// spends no fetch budget, writes no audit record, and logs only a refused
// read, since the gate process polls it every minute.
func (h *Handler) serveVaultState(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		h.vaultStateFail(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !h.authenticate(r.Header.Get("Authorization")) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="scro"`)
		h.vaultStateFail(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	s := h.cfg.VaultStates.VaultState()
	if s.BlocksUnavailable {
		h.vaultStateFail(w, http.StatusServiceUnavailable, "blocks state unavailable")
		return
	}
	view := vaultStateView{Vault: s.Vault, Since: utcSeconds(s.Since), StateSeq: s.StateSeq, AuditRecords: s.AuditRecords, SecurityChanges: []securityChangeView{}, Blocks: []blockView{}}
	for _, b := range s.Blocks {
		view.Blocks = append(view.Blocks, blockView{b.AgentID, b.InstanceID, utcSeconds(b.StartedAt), utcSeconds(b.EndsAt)})
	}
	for _, b := range s.RecentBlocks {
		view.RecentBlocks = append(view.RecentBlocks, blockView{b.AgentID, b.InstanceID, utcSeconds(b.StartedAt), utcSeconds(b.EndsAt)})
	}
	for _, c := range s.SecurityChanges {
		view.SecurityChanges = append(view.SecurityChanges, securityChangeView{c.ID, c.Kind, c.TargetName, c.SignerName, utcSeconds(c.StartedAt), utcSeconds(c.EarliestFinishAt)})
	}
	if !s.WindowEndsAt.IsZero() {
		end := utcSeconds(s.WindowEndsAt)
		view.WindowEndsAt = &end
	}
	if s.LockedBy != "" {
		view.LockedBy = &s.LockedBy
	}
	if s.VaultID != "" {
		id := s.VaultID
		view.VaultID = &id
	}
	if s.LockedBy == "upgrade" && s.UpgradeVersion != "" {
		view.UpgradeVersion = s.UpgradeVersion
	}
	if s.Build != "" {
		view.Build = s.Build
	}
	if !s.StartedAt.IsZero() {
		view.StartedAt = utcSeconds(s.StartedAt)
	}
	view.BlocksRev = s.BlocksRev
	view.EnforcementMode = s.EnforcementMode
	view.EnforcementGeneration = s.EnforcementGeneration
	view.GlobalSignoutEpoch = s.GlobalSignoutEpoch
	view.FenceSeq = s.FenceSeq
	body, err := json.Marshal(view)
	if err != nil {
		h.vaultStateFail(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, body)
}

// utcSeconds is t as RFC 3339 in UTC, in whole seconds.
func utcSeconds(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}

func (h *Handler) vaultStateFail(w http.ResponseWriter, status int, msg string) {
	h.log.LogAttrs(context.Background(), slog.LevelInfo, "vault state read refused", slog.Int("status", status), slog.String("reason", msg))
	body, err := json.Marshal(errorBody{Error: msg})
	if err != nil {
		status, body = http.StatusInternalServerError, []byte(`{"error":"internal error"}`)
	}
	writeJSON(w, status, body)
}
