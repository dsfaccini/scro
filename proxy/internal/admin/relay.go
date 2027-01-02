package admin

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/devices"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

const (
	// MaxRelayBodyBytes bounds a relayed request body: the gate process's own
	// API bound (docs/seam.md §5).
	MaxRelayBodyBytes = 64 << 10
	// RelayDeadline is how long a relayed call may hold its connection once
	// its body is read. It stays above the relay's 30 s timeout
	// (gate.RelayTimeout) and replaces the vault listener's 30 s read and
	// write timeouts for this call only, so the page gets the gate's answer
	// or the 502.
	RelayDeadline = 40 * time.Second
)

// RelayNames are the relay names of docs/vault-relay.md §1: a begin and a
// finish for each gate ceremony the vault page runs.
var RelayNames = []string{
	"approval.begin", "approval.finish",
	"approvals.begin", "approvals.finish",
	"approval.deny_scoped.begin", "approval.deny_scoped.finish",
	"policy.begin", "policy.finish",
	"unfreeze.begin", "unfreeze.finish",
	"notice-recovery.begin", "notice-recovery.finish",
	"audit_export.begin", "audit_export.finish",
	"bundle_template.begin", "bundle_template.finish",
	"bundle_activate.begin", "bundle_activate.finish",
	"bundle_remove.begin", "bundle_remove.finish",
	"signin.begin", "signin.finish",
	"settings.skip_approval_done",
}

// RelayWithHeaders is optionally implemented by Relay to forward R21 seam headers
// and check Gate's pre-forward R21 health capability.
type RelayWithHeaders interface {
	RelayWithHeaders(ctx context.Context, name, contentType string, body []byte, headers map[string]string) (status int, respBody []byte, err error)
}

// RelayWithResponseHeaders is optionally implemented by Relay to also return Gate's
// internal seam response headers (such as X-Scro-Signin-Handoff) without exposing
// them on Proxy's client response.
type RelayWithResponseHeaders interface {
	RelayWithHeadersAndResponse(ctx context.Context, name, contentType string, body []byte, headers map[string]string) (status int, respBody []byte, respHeaders http.Header, err error)
}

type RelayHealthChecker interface {
	CheckGateHealth(ctx context.Context, expectedGen string, admissionKey []byte) error
}

// RelayHealthInspector extends RelayHealthChecker by returning Gate's verified
// vault_id and fence_witness_hash so forward can recheck the live Fence under h.mu
// strictly after the network health probe completes.
type RelayHealthInspector interface {
	InspectGateHealth(ctx context.Context, expectedGen string, admissionKey []byte) (vaultID, fenceWitnessHash string, err error)
}

// GenesisWitnessRefresher is optionally implemented by Relay to make Gate read
// the live first-setup witness again. The call returns after Gate answers, and
// it grants nothing: the caller inspects Gate's health again.
type GenesisWitnessRefresher interface {
	RefreshGenesisWitness(ctx context.Context)
}

type genesisRefreshRun struct {
	seq  uint64
	done chan struct{}
}

func (h *Handler) genesisRefreshStartedSeq() uint64 {
	h.genesisRefreshMu.Lock()
	defer h.genesisRefreshMu.Unlock()
	return h.genesisRefreshStarted
}

// refreshGateGenesisWitness coalesces concurrent first-setup witness refreshes
// into at most one in-flight call to Gate and one queued follow-up call.
// minSeq is the minimum refresh sequence number the caller needs (0 means a
// fresh run that starts strictly after this call). Every caller is guaranteed
// a refresh that starts strictly after its reference point, while bursts cannot
// amplify into N parallel requests or unbounded goroutines. When wait is true,
// it blocks until that refresh ends or ctx is canceled.
func (h *Handler) refreshGateGenesisWitness(ctx context.Context, r GenesisWitnessRefresher, minSeq uint64, wait bool) {
	h.genesisRefreshMu.Lock()
	if minSeq == 0 {
		minSeq = h.genesisRefreshStarted + 1
	}
	if h.genesisRefreshCompleted >= minSeq {
		h.genesisRefreshMu.Unlock()
		return
	}
	var run *genesisRefreshRun
	startLoop := false
	switch {
	case h.genesisRefreshInFlight != nil && h.genesisRefreshInFlight.seq >= minSeq:
		run = h.genesisRefreshInFlight
	case h.genesisRefreshInFlight == nil:
		h.genesisRefreshStarted++
		run = &genesisRefreshRun{seq: h.genesisRefreshStarted, done: make(chan struct{})}
		h.genesisRefreshInFlight = run
		startLoop = true
	default:
		if h.genesisRefreshQueued == nil {
			h.genesisRefreshQueued = &genesisRefreshRun{done: make(chan struct{})}
		}
		run = h.genesisRefreshQueued
	}
	h.genesisRefreshMu.Unlock()

	if startLoop {
		go func(cur *genesisRefreshRun) {
			for {
				r.RefreshGenesisWitness(context.Background())
				h.genesisRefreshMu.Lock()
				h.genesisRefreshCompleted = cur.seq
				close(cur.done)
				if h.genesisRefreshQueued != nil {
					h.genesisRefreshStarted++
					cur = h.genesisRefreshQueued
					cur.seq = h.genesisRefreshStarted
					h.genesisRefreshInFlight = cur
					h.genesisRefreshQueued = nil
					h.genesisRefreshMu.Unlock()
					continue
				}
				h.genesisRefreshInFlight = nil
				h.genesisRefreshMu.Unlock()
				return
			}
		}(run)
	}

	if !wait {
		return
	}
	select {
	case <-run.done:
	case <-ctx.Done():
	}
}

// fenceAtGenesisLedgerHead reports whether the vault is enforced at generation
// 1 with no commit allocated, the only state in which Gate pins a first-setup
// witness.
func fenceAtGenesisLedgerHead(f *devices.FenceRecord) bool {
	return f != nil &&
		f.EnforcementMode == devices.ModeEnforced &&
		f.EnforcementGeneration == "1" &&
		f.CommitLedgerHead.NextCommitSeq == "1" &&
		f.CommitLedgerHead.GCFloorCommitSeq == "0" &&
		f.CommitLedgerHead.ContiguousAckedCommitSeq == "0"
}

func gateGenesisAdmissionMatchesFence(liveFence *devices.FenceRecord, gateVaultID, gateWitnessHash string) bool {
	if !fenceAtGenesisLedgerHead(liveFence) {
		return false
	}
	if liveFence.VaultID == nil || devices.ValidateHex64(*liveFence.VaultID) != nil {
		return false
	}
	if gateVaultID != "" && gateVaultID != *liveFence.VaultID {
		return false
	}
	if devices.ValidateHex64(gateWitnessHash) != nil {
		return false
	}
	if gateWitnessHash != liveFence.WitnessHash {
		// Lag-1 genesis tolerance (Security ruling, same as the ingress fence):
		// Gate's pinned genesis witness may lag the live fence by exactly one
		// Proxy device commit while the ledger is still at genesis head. Accept
		// the immediate predecessor witness, hex64-validated; a zero/empty
		// predecessor never widens acceptance. Deeper lag fails closed until
		// Gate's poller refresh advances its pin.
		prev := liveFence.PrevWitnessHash
		if prev == "" || prev == devices.ZeroWitnessHash || devices.ValidateHex64(prev) != nil || gateWitnessHash != prev {
			return false
		}
	}
	_, err := devices.ValidateDPlus(liveFence.GlobalSignoutEpoch)
	return err == nil
}

// checkEnforcedGate probes Gate's health, then checks the answer against the
// live Fence under h.mu. witnessLags marks the one refusal that a witness
// refresh may cure: Gate's first-setup witness was refused while the vault is
// still in the state that has one.
func (h *Handler) checkEnforcedGate(ctx context.Context, hi RelayHealthInspector) (witnessLags bool, err error) {
	h.mu.Lock()
	gen := ""
	if h.dev.state != nil {
		gen = h.dev.state.Projection.EnforcementGeneration
	}
	h.mu.Unlock()
	gateVaultID, gateWitnessHash, err := hi.InspectGateHealth(ctx, gen, h.dev.admissionKey)
	if err != nil {
		return false, &apiError{http.StatusBadGateway, "gate_incompatible", "gate process failed R21 pre-forward health check"}
	}
	h.mu.Lock()
	liveFence, _, fenceErr := h.verifyLiveFenceUnfencedLocked()
	h.mu.Unlock()
	if fenceErr != nil {
		return false, fenceErr
	}
	if liveFence.EnforcementMode != devices.ModeEnforced || (gen != "" && liveFence.EnforcementGeneration != gen) {
		return false, &apiError{http.StatusBadGateway, "gate_incompatible", "live Fence enforcement state changed across gate health check"}
	}
	if gateVaultID != "" && (liveFence.VaultID == nil || *liveFence.VaultID != gateVaultID) {
		return false, &apiError{http.StatusBadGateway, "gate_incompatible", "gate vault_id disagrees with live Fence"}
	}
	if gateWitnessHash != "" && !gateGenesisAdmissionMatchesFence(liveFence, gateVaultID, gateWitnessHash) {
		return fenceAtGenesisLedgerHead(liveFence), &apiError{http.StatusBadGateway, "gate_incompatible", "gate first-setup witness does not match live Fence"}
	}
	return false, nil
}

func gateStagedAdmissionMatchesFence(liveFence *devices.FenceRecord, gateVaultID, gateWitnessHash string) bool {
	if liveFence == nil || liveFence.EnforcementMode != devices.ModeStaged {
		return false
	}
	if liveFence.VaultID == nil || devices.ValidateHex64(*liveFence.VaultID) != nil {
		return false
	}
	if gateVaultID != *liveFence.VaultID {
		return false
	}
	if devices.ValidateHex64(gateWitnessHash) != nil || gateWitnessHash != liveFence.WitnessHash {
		return false
	}
	if _, err := devices.ValidateDPlus(liveFence.GlobalSignoutEpoch); err != nil {
		return false
	}
	return liveFence.EnforcementGeneration == "0" &&
		liveFence.CommitLedgerHead.NextCommitSeq == "1" &&
		liveFence.CommitLedgerHead.GCFloorCommitSeq == "0" &&
		liveFence.CommitLedgerHead.ContiguousAckedCommitSeq == "0"
}

// Relay forwards one vault page call to the gate process's /v1/vault/{name}
// (docs/seam.md §5); *gate.Relay implements it. It returns the gate process's
// status and JSON body, and an error for anything else: a timeout, a
// connection error, a content type other than JSON or a body over its bound.
type Relay interface {
	Relay(ctx context.Context, name, contentType string, body []byte) (status int, respBody []byte, err error)
}

// relay serves POST /v1/relay/{name}. It forwards the body to the gate
// process without parsing it and answers with the gate process's status and
// JSON body, under the vault page's security headers and no header of the
// gate process's. It enforces vault read authorization, and the gate
// process verifies every ceremony it carries (C3). A successful finish can
// set a read cookie for the passkey that signed it (C302).
func (h *Handler) relay(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	status, body, sent, enforcedSigner, enforcedDevID, err := h.forward(w, r, name)
	if err != nil {
		var ae *apiError
		if !errors.As(err, &ae) {
			ae = &apiError{http.StatusBadGateway, "gate_failed", "the gate process did not answer or its answer was invalid; try again"}
		}
		if ae.status == http.StatusNotFound {
			name = "" // not a relay name; the log keeps no path data from the browser
		}
		h.o.Logger.Info("relay", "name", name, "status", ae.status, "result", ae.code)
		writeJSON(w, ae.status, map[string]string{"error": ae.code, "message": ae.message})
		return
	}
	h.o.Logger.Info("relay", "name", name, "status", status, "result", "ok")
	if status == http.StatusOK && strings.HasSuffix(name, ".finish") && name != "approval.deny_scoped.finish" {
		if h.dev != nil && h.dev.isEnforced() {
			if enforcedDevID != "" && h.dev.state != nil {
				h.mu.Lock()
				if kd, _ := findKnownDevice(&h.dev.state.Projection, enforcedDevID); kd != nil && kd.Status == devices.DeviceStatusKnown {
					vb := devices.RandomB16()
					if c, ok := h.parseReadCookieV3(r); ok && c.DeviceID == kd.DeviceID {
						vb = c.VaultBindingID
					}
					_ = h.setReadCookieV3(w, enforcedSigner, kd.DeviceID, h.dev.state.Projection.EnforcementGeneration, kd.DeviceRevocationVersion, h.dev.state.Projection.GlobalSignoutEpoch, vb)
				}
				h.mu.Unlock()
			}
		} else if passkey, ok := h.finishSigner(sent); ok {
			h.setReadCookie(w, passkey)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// finishSigner checks that the accepted tap verifies with the key the
// cookie will name. The gate has already checked the ceremony challenge.
func (h *Handler) finishSigner(body []byte) (store.Passkey, bool) {
	var finish struct {
		Assertion gateAssertion `json:"assertion"`
	}
	if json.Unmarshal(body, &finish) != nil {
		return store.Passkey{}, false
	}
	assertion, ok := finish.Assertion.assertion()
	if !ok {
		return store.Passkey{}, false
	}
	var data struct {
		Challenge webauthn.Base64URL `json:"challenge"`
	}
	if json.Unmarshal(assertion.ClientDataJSON, &data) != nil || len(data.Challenge) != sha256.Size {
		return store.Passkey{}, false
	}
	p, ok := h.listed(assertion.CredentialID)
	if !ok {
		return store.Passkey{}, false
	}
	key := webauthn.Passkey{CredentialID: p.CredentialID, PublicKey: p.PublicKey, Alg: p.Alg, BackupEligible: p.BackupEligible}
	return p, h.o.RelyingParty.CheckAssertion(data.Challenge, key, assertion) == nil
}

// forward checks the call and relays it, and returns the gate process's
// status and body and the body it sent. Every refusal is an *apiError.
func (h *Handler) forward(w http.ResponseWriter, r *http.Request, name string) (int, []byte, []byte, store.Passkey, string, error) {
	if !slices.Contains(h.o.RelayNames, name) {
		return 0, nil, nil, store.Passkey{}, "", &apiError{http.StatusNotFound, "not_found", "no such relay name"}
	}
	// The vault.read gate check runs AFTER the capped body read below: the
	// vault page signs the exact JSON body on every *.begin, so verifying
	// against the empty body refused every enforced begin. Reading the
	// capped body first consumes no authority; proof verification still
	// precedes any relay or nonce consumption.
	needsGateRead := true
	allowPrivatePeer := false
	switch name {
	case "signin.begin", "signin.finish", "approval.deny_scoped.begin", "approval.deny_scoped.finish":
		needsGateRead = false
	case "approval.begin", "approval.finish", "approvals.begin", "approvals.finish":
		allowPrivatePeer = true
		if h.dev != nil && h.dev.isEnforced() && strings.HasSuffix(name, ".finish") {
			needsGateRead = false
		}
	default:
		if h.dev != nil && h.dev.isEnforced() && strings.HasSuffix(name, ".finish") {
			needsGateRead = false
		}
	}
	if h.o.Relay == nil {
		return 0, nil, nil, store.Passkey{}, "", &apiError{http.StatusServiceUnavailable, "no_gate_process", "the proxy process has no gate process configured; ask the person to check its configuration"}
	}
	contentType := r.Header.Get("Content-Type")
	if mt, _, err := mime.ParseMediaType(contentType); err != nil || mt != "application/json" {
		return 0, nil, nil, store.Passkey{}, "", &apiError{http.StatusUnsupportedMediaType, "unsupported_media_type", "a relay request body is application/json"}
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxRelayBodyBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return 0, nil, nil, store.Passkey{}, "", tooLargeError(MaxRelayBodyBytes)
		}
		return 0, nil, nil, store.Passkey{}, "", badRequest("request body could not be read")
	}
	var readPrincipal string
	if needsGateRead {
		var err error
		readPrincipal, err = h.checkGateReadPrincipal(r, allowPrivatePeer, body)
		if err != nil {
			return 0, nil, nil, store.Passkey{}, "", err
		}
	}
	// Refuses nothing in every build but the scrodemo one (reviewdemo_off.go).
	if err := h.checkReviewDemoRelay(name, body); err != nil {
		return 0, nil, nil, store.Passkey{}, "", err
	}

	var extraHeaders map[string]string
	var enforcedSigner store.Passkey
	var enforcedDevID string
	var enforcedAuthID string
	h.mu.Lock()
	isEnforcedOrFenced := h.dev != nil && h.dev.isEnforcedOrFenced()
	isStaged := h.dev != nil && h.dev.isStaged()
	h.mu.Unlock()
	if isStaged {
		hi, ok := h.o.Relay.(RelayHealthInspector)
		if !ok {
			return 0, nil, nil, store.Passkey{}, "", &apiError{http.StatusBadGateway, "gate_incompatible", "gate relay lacks R21 staged health inspection"}
		}
		gateVaultID, gateWitnessHash, err := hi.InspectGateHealth(r.Context(), "0", h.dev.admissionKey)
		if err != nil {
			return 0, nil, nil, store.Passkey{}, "", &apiError{http.StatusBadGateway, "gate_incompatible", "gate process failed R21 pre-forward staged health check"}
		}
		h.mu.Lock()
		liveFence, _, fenceErr := h.verifyLiveFenceUnfencedLocked()
		stagedOK := fenceErr == nil && gateStagedAdmissionMatchesFence(liveFence, gateVaultID, gateWitnessHash)
		h.mu.Unlock()
		if fenceErr != nil {
			return 0, nil, nil, store.Passkey{}, "", fenceErr
		}
		if !stagedOK {
			return 0, nil, nil, store.Passkey{}, "", &apiError{http.StatusBadGateway, "gate_incompatible", "gate staged witness does not match live Fence"}
		}
	} else if isEnforcedOrFenced {
		if h.dev.isFencedOrResetPending() {
			return 0, nil, nil, store.Passkey{}, "", &apiError{http.StatusServiceUnavailable, "fence_mismatch", "vault is fenced; relay traffic is closed"}
		}
		// Pre-forward Gate R21 health check (§5.3.2) + post-health live-Fence linearization under h.mu
		if hi, ok := h.o.Relay.(RelayHealthInspector); ok {
			beforeRefreshSeq := h.genesisRefreshStartedSeq()
			witnessLags, err := h.checkEnforcedGate(r.Context(), hi)
			if refresher, ok := h.o.Relay.(GenesisWitnessRefresher); ok && witnessLags {
				// Device commits outran Gate's pinned witness. Gate reads the
				// live one now, and the same check decides again, once.
				h.refreshGateGenesisWitness(r.Context(), refresher, beforeRefreshSeq+1, true)
				if r.Context().Err() == nil {
					_, err = h.checkEnforcedGate(r.Context(), hi)
				}
			}
			if err != nil {
				return 0, nil, nil, store.Passkey{}, "", err
			}
		} else if hc, ok := h.o.Relay.(RelayHealthChecker); ok {
			h.mu.Lock()
			gen := ""
			if h.dev.state != nil {
				gen = h.dev.state.Projection.EnforcementGeneration
			}
			h.mu.Unlock()
			if err := hc.CheckGateHealth(r.Context(), gen, h.dev.admissionKey); err != nil {
				return 0, nil, nil, store.Passkey{}, "", &apiError{http.StatusBadGateway, "gate_incompatible", "gate process failed R21 pre-forward health check"}
			}
		}
		switch {
		case name == "approval.deny_scoped.begin":
			h.mu.Lock()
			gen := h.dev.state.Projection.EnforcementGeneration
			h.mu.Unlock()
			extraHeaders = map[string]string{
				"X-Scro-Enforcement-Generation": gen,
				"X-Scro-Relay-Scope":            "approval.deny_scoped",
			}
		case name == "approval.deny_scoped.finish":
			hdrs, err := h.prepareScopedDenyAuth(body)
			if err != nil {
				return 0, nil, nil, store.Passkey{}, "", err
			}
			extraHeaders = hdrs
		case strings.HasSuffix(name, ".finish"):
			hdrs, pk, devID, authID, err := h.prepareRelayDeviceAuth(r, name, body)
			if err != nil {
				return 0, nil, nil, store.Passkey{}, "", err
			}
			extraHeaders = hdrs
			enforcedSigner = pk
			enforcedDevID = devID
			enforcedAuthID = authID
		}
	}

	if name == "settings.skip_approval_done" && readPrincipal != "" {
		if extraHeaders == nil {
			extraHeaders = map[string]string{}
		}
		extraHeaders["X-Scro-Vault-Principal"] = readPrincipal
	}

	// Past the listener's read deadline the server cancels the request's
	// context, which would abort the gate's answer. A recorder in tests
	// supports neither deadline.
	rc := http.NewResponseController(w)
	deadline := time.Now().Add(RelayDeadline)
	_ = rc.SetReadDeadline(deadline)
	_ = rc.SetWriteDeadline(deadline)
	var status int
	var out []byte
	var respHeaders http.Header
	if rwr, ok := h.o.Relay.(RelayWithResponseHeaders); ok {
		status, out, respHeaders, err = rwr.RelayWithHeadersAndResponse(r.Context(), name, contentType, body, extraHeaders)
	} else if len(extraHeaders) > 0 {
		if rwh, ok := h.o.Relay.(RelayWithHeaders); ok {
			status, out, err = rwh.RelayWithHeaders(r.Context(), name, contentType, body, extraHeaders)
		} else {
			status, out, err = h.o.Relay.Relay(r.Context(), name, contentType, body)
		}
	} else {
		status, out, err = h.o.Relay.Relay(r.Context(), name, contentType, body)
	}
	if err != nil {
		if enforcedAuthID != "" {
			h.revokePendingRelayAuth(enforcedAuthID)
		}
		h.o.Logger.Warn("relay call failed", "name", name, "err", err)
		return 0, nil, nil, store.Passkey{}, "", &apiError{http.StatusBadGateway, "gate_failed", "the gate process did not answer or its answer was invalid; try again"}
	}
	if name == "signin.finish" && enforcedAuthID != "" {
		if status != http.StatusOK {
			h.revokePendingRelayAuth(enforcedAuthID)
		} else {
			var reply struct {
				Code string `json:"code"`
			}
			var handoffHdr string
			if respHeaders != nil {
				handoffHdr = respHeaders.Get("X-Scro-Signin-Handoff")
			}
			if uerr := json.Unmarshal(out, &reply); uerr != nil || reply.Code == "" || !h.bindSigninRelayHandoff(enforcedAuthID, reply.Code, handoffHdr) {
				h.revokePendingRelayAuth(enforcedAuthID)
				return 0, nil, nil, store.Passkey{}, "", &apiError{http.StatusBadGateway, "gate_failed", "gate signin.finish response missing or invalid handoff witness"}
			}
		}
	}
	return status, out, body, enforcedSigner, enforcedDevID, nil
}
