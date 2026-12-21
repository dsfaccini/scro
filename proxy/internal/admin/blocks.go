package admin

import (
	"errors"
	"mime"
	"net/http"
	"slices"
	"strings"

	"github.com/dsfaccini/scro/proxy/internal/audit"
	"github.com/dsfaccini/scro/proxy/internal/blocks"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// Blocks keeps the blocks; *blocks.List implements it.
type Blocks interface {
	Start(agentID, instanceID string) (blocks.Block, error)
	Lift(agentID, instanceID string) (bool, error)
	Active() []blocks.Block
}

// blockLiftAction lifts the block of a machine or a cloud job, or with
// InstanceID the block of one run of the cloud job.
type blockLiftAction struct {
	kindField
	AgentID    string `json:"agent_id"`
	InstanceID string `json:"instance_id,omitempty"`
}

func (a *blockLiftAction) check(limits) error {
	return checkBlockIDs(a.AgentID, a.InstanceID)
}

// maxBlockIDLen bounds the ids a block names, which are far shorter.
const maxBlockIDLen = 512

func checkBlockIDs(agentID, instanceID string) error {
	if agentID == "" || len(agentID) > maxBlockIDLen {
		return errors.New("agent_id is not a machine name")
	}
	if instanceID != "" && (len(instanceID) > maxBlockIDLen || !store.IsBlockableInstanceID(instanceID)) {
		return errors.New("instance_id is not an instance id")
	}
	return nil
}

func blocksOff() error {
	return &apiError{http.StatusNotFound, "not_found", "this proxy process keeps no blocks"}
}

func blocksErr(b Blocks) error {
	if be, ok := b.(interface{ Err() error }); ok {
		return be.Err()
	}
	return nil
}

func blocksActiveAtomic(b Blocks) ([]blocks.Block, error) {
	if ba, ok := b.(interface {
		ActiveWithRev() ([]blocks.Block, uint64, error)
	}); ok {
		active, _, err := ba.ActiveWithRev()
		return active, err
	}
	if err := blocksErr(b); err != nil {
		return nil, err
	}
	return b.Active(), nil
}

func blocksUncertainErr() error {
	return &apiError{http.StatusServiceUnavailable, "blocks_uncertain", "blocks file durability is uncertain; restart proxy to reconcile"}
}

// blockList serves GET /v1/blocks: the blocks in force.
func (h *Handler) blockList(w http.ResponseWriter, _ *http.Request) {
	if h.o.Blocks == nil {
		h.writeError(w, blocksOff())
		return
	}
	active, err := blocksActiveAtomic(h.o.Blocks)
	if err != nil {
		h.writeError(w, blocksUncertainErr())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"blocks": active})
}

// blockStart serves POST /v1/blocks: it blocks a machine, a cloud job or one
// run of a cloud job for an hour. It takes no assertion, locked or not: it
// only narrows what a token may do, and stopping an agent must be quick.
func (h *Handler) blockStart(w http.ResponseWriter, r *http.Request) {
	b, err := h.startBlock(w, r)
	if err != nil {
		h.writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, b)
}

func (h *Handler) startBlock(w http.ResponseWriter, r *http.Request) (blocks.Block, error) {
	if h.o.Blocks == nil {
		return blocks.Block{}, blocksOff()
	}
	// A page of a sibling host, whose requests carry the read cookie, cannot
	// send this content type without a preflight, which nothing answers.
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		return blocks.Block{}, &apiError{http.StatusUnsupportedMediaType, "unsupported_media_type", "a block request body is application/json"}
	}
	var req struct {
		AgentID    string `json:"agent_id"`
		InstanceID string `json:"instance_id"`
	}
	if _, err := decodeBody(w, r, &req, MaxBodyBytes); err != nil {
		return blocks.Block{}, err
	}
	if err := checkBlockIDs(req.AgentID, req.InstanceID); err != nil {
		return blocks.Block{}, badRequest(err.Error())
	}
	if !blockable(h.o.Store.Snapshot(), req.AgentID, req.InstanceID) {
		return blocks.Block{}, &apiError{http.StatusNotFound, "not_found", "no machine or cloud job with this name"}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	b, err := h.o.Blocks.Start(req.AgentID, req.InstanceID)
	if err != nil {
		h.o.Logger.Error("block: blocks.json was not written", "err", err)
		return blocks.Block{}, &apiError{http.StatusInternalServerError, "store_failed", "the block could not be stored; try again, or lock the vault to stop every machine"}
	}
	// Narrowing must not fail: the block holds even when the append fails.
	entry, err := audit.BlockStart(b.StartedAt, b.AgentID, b.InstanceID)
	if err == nil {
		err = h.o.Audit.Append(entry)
	}
	if err != nil {
		h.o.Logger.Error("block: audit append failed; blocking anyway", "err", err)
	}
	h.o.Logger.Info("block started", "agent", b.AgentID, "instance", b.InstanceID, "ends_at", b.EndsAt)
	return b, nil
}

// blockable reports whether a stored token or a cloud job has agentID, and,
// for a session/group/run, whether it belongs to that token or cloud job.
func blockable(st store.State, agentID, instanceID string) bool {
	if slices.ContainsFunc(st.Tokens, func(t store.Token) bool {
		if t.CanonicalAgentID() != agentID {
			return false
		}
		if instanceID == "" {
			return true
		}
		suffix, ok := strings.CutPrefix(instanceID, store.ForwarderInstancePrefix+t.ID+":")
		return ok && store.ValidForwarderBlockSuffix(suffix)
	}) {
		return true
	}
	return slices.ContainsFunc(st.JWTTrusts, func(t store.JWTTrust) bool {
		return t.CanonicalAgentID() == agentID && (instanceID == "" || strings.HasPrefix(instanceID, store.InstanceIDPrefix+t.ID+":"))
	})
}

// blockLift lifts a block before its end. A token can do more again, so it
// takes a passkey that unlocks (checkSignerKind).
func (h *Handler) blockLift(a parsedAction, body *blockLiftAction, req *actionRequest, signer store.Passkey) error {
	if h.o.Blocks == nil {
		return blocksOff()
	}
	if err := h.requireUnlocked(); err != nil {
		return err
	}
	active, err := blocksActiveAtomic(h.o.Blocks)
	if err != nil {
		return blocksUncertainErr()
	}
	if !slices.ContainsFunc(active, func(b blocks.Block) bool {
		return b.AgentID == body.AgentID && b.InstanceID == body.InstanceID
	}) {
		return &apiError{http.StatusNotFound, "not_found", "this block has ended"}
	}
	if err := h.record(a, signer.CredentialID, req, req.Assertion, 0); err != nil {
		return err
	}
	if err := h.commit(func(st *store.State) error {
		setSignCount(st, signer)
		return nil
	}); err != nil {
		return err
	}
	if _, err := h.o.Blocks.Lift(body.AgentID, body.InstanceID); err != nil {
		h.o.Logger.Error("unblock: blocks.json was not written", "err", err)
		return &apiError{http.StatusInternalServerError, "store_failed", "the block could not be lifted; try again"}
	}
	return nil
}
