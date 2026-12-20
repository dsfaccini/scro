package admin

import (
	"maps"
	"slices"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/devices"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// SetSignoutEpochForTest advances witnessed authority while preserving the UI key
// and pending relay, so a held sign-in reaches the live-authority check.
func (h *Handler) SetSignoutEpochForTest(epoch string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	_, err := h.commitDevicesLocked("test.signout_epoch", func(p *devices.DevicesProjection, _ time.Time) error {
		p.GlobalSignoutEpoch = epoch
		p.SessionBindings = []devices.SessionBinding{}
		return nil
	}, nil)
	return err
}

type RecoveryProofScope = recoveryProofScope

func (h *Handler) IssueRecoveryProofForTest(scope RecoveryProofScope) (webauthn.Issued, error) {
	action, err := scope.action()
	if err != nil {
		return webauthn.Issued{}, err
	}
	return h.challenges.Issue(action)
}

func (h *Handler) VerifyLockedRecoveryForTest(scope RecoveryProofScope, currentStateMAC, nonce, vaultKey []byte, assertion webauthn.Assertion) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.verifyLockedRecovery(scope, currentStateMAC, nonce, vaultKey, assertion)
}

// WithoutPresetGate drops gate from the gate rules the presets give, as
// before a preset named it, until restore runs: a test stores a credential
// as it was stored before its preset gained the gate.
func WithoutPresetGate(gate string) (restore func()) {
	saved := presetGates
	hosts := maps.Clone(saved.hosts)
	maps.DeleteFunc(hosts, func(_, g string) bool { return g == gate })
	presetGates = gateRules{hosts: hosts, gates: slices.DeleteFunc(slices.Clone(saved.gates), func(g string) bool { return g == gate })}
	return func() { presetGates = saved }
}
