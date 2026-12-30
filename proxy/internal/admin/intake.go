package admin

import (
	"encoding/base64"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/intake"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// Intakes holds the one intake (docs/intake.md); *intake.Box implements it.
// The agent host serves the same box to scro import.
type Intakes interface {
	Open(publicKey []byte) (intake.Opened, error)
	Cancel(id []byte) error
	Close(reason string)
	Read(id []byte) (intake.Record, error)
	Sealable(id []byte) error
	Seal(id []byte, entries []intake.SealedEntry, setup []string) error
}

func intakesOff() error {
	return &apiError{http.StatusNotFound, "intakes_off", "this proxy process serves no intake: scro key import reaches one only through the agent host (SCRO_PROXY_AGENT_HOST)"}
}

func noIntake() error {
	return &apiError{http.StatusNotFound, "not_found", "no intake that is not closed has this id: it was cancelled, expired, closed after five wrong codes, or closed when the vault locked"}
}

// intakeError maps the box's errors to API errors. Its messages hold no
// request data.
func intakeError(err error) error {
	switch {
	case errors.Is(err, intake.ErrNoIntake):
		return noIntake()
	case errors.Is(err, intake.ErrIntakeOpen):
		return conflict("intake_open", "an intake is open already; it closes when you cancel it, after 10 minutes, or when the vault locks")
	case errors.Is(err, intake.ErrNotUploaded):
		return conflict("intake_not_uploaded", "the intake holds no upload yet; seal it once scro key import uploaded")
	case errors.Is(err, intake.ErrSealed):
		return conflict("intake_not_uploaded", "the intake is sealed already; one credential.put_many seals an intake")
	case errors.Is(err, intake.ErrLocked):
		return conflict("vault_locked", "this action needs an unlocked vault")
	case errors.Is(err, intake.ErrPoint):
		return badRequest("public_key must be an uncompressed P-256 point, 65 bytes")
	}
	return err
}

// closeIntake closes the intake that is not closed, if any.
func (h *Handler) closeIntake(reason string) {
	if h.o.Intakes != nil {
		h.o.Intakes.Close(reason)
	}
}

type intakeOpened struct {
	IntakeID  webauthn.Base64URL `json:"intake_id"`
	Code      string             `json:"code"`
	ExpiresAt time.Time          `json:"expires_at"`
}

// intakeOpen opens the one intake for the page's public key. It writes no
// audit record and nothing of the intake to state.json: an intake lives in
// memory only. The commit stores the signer's sign count.
func (h *Handler) intakeOpen(body *intakeOpenAction, signer store.Passkey) (any, error) {
	if err := h.requireUnlocked(); err != nil {
		return nil, err
	}
	opened, err := h.o.Intakes.Open(body.PublicKey)
	if err != nil {
		return nil, intakeError(err)
	}
	if err := h.commit(func(st *store.State) error { setSignCount(st, signer); return nil }); err != nil {
		h.o.Intakes.Close("its sign count could not be stored")
		return nil, err
	}
	h.o.Logger.Info("intake opened", "expires_at", opened.ExpiresAt.UTC().Format(time.RFC3339))
	return intakeOpened{IntakeID: opened.ID, Code: opened.Code, ExpiresAt: opened.ExpiresAt}, nil
}

// intakeCancel closes the intake the action names. Like intake.open it writes
// only the signer's sign count.
func (h *Handler) intakeCancel(body *intakeCancelAction, signer store.Passkey) error {
	if err := h.requireUnlocked(); err != nil {
		return err
	}
	if err := h.o.Intakes.Cancel(body.IntakeID); err != nil {
		return intakeError(err)
	}
	return h.commit(func(st *store.State) error { setSignCount(st, signer); return nil })
}

type intakeView struct {
	State      string              `json:"state"`
	AgentID    *string             `json:"agent_id"`
	AgentAddr  *string             `json:"agent_addr"`
	UploadedAt *time.Time          `json:"uploaded_at"`
	Enc        *webauthn.Base64URL `json:"enc"`
	Ciphertext *webauthn.Base64URL `json:"ciphertext"`
}

// intakeRead serves GET /v1/intakes/{intake_id} to a browser with a read cookie.
// The ciphertext opens only with the page's
// private key (docs/intake.md §4). Before the upload every member but state
// is null. A closed or unknown intake gets 404.
func (h *Handler) intakeRead(w http.ResponseWriter, r *http.Request) {
	if h.o.Intakes == nil {
		h.writeError(w, intakesOff())
		return
	}
	id, err := base64.RawURLEncoding.Strict().DecodeString(r.PathValue("intake_id"))
	if err != nil || len(id) != intake.IDSize {
		h.writeError(w, noIntake())
		return
	}
	rec, err := h.o.Intakes.Read(id)
	if err != nil {
		h.writeError(w, intakeError(err))
		return
	}
	v := intakeView{State: rec.State.String()}
	if u := rec.Upload; u != nil {
		enc, ct := webauthn.Base64URL(u.Enc), webauthn.Base64URL(u.Ciphertext)
		v.AgentID, v.AgentAddr, v.UploadedAt, v.Enc, v.Ciphertext = &u.AgentID, &u.AgentAddr, &rec.UploadedAt, &enc, &ct
	}
	writeJSON(w, http.StatusOK, v)
}

// placeholderFor is the placeholder value of a credential with allow rules
// allow: that of the first preset naming one of its hosts that sets its own,
// else presets.DefaultPlaceholder (D163).
func placeholderFor(ps []presets.Preset) string {
	for _, p := range ps {
		if v := p.PlaceholderValue(); v != presets.DefaultPlaceholder && presets.PlaceholderShape.MatchString(v) {
			return v
		}
	}
	return presets.DefaultPlaceholder
}

// sealResult builds what the result route serves for a seal: one entry per
// sealed entry, with its placeholder value, which is the credential's own
// placeholder when it has one in the D163 shape, else the preset's (C93); and
// the setup lines the sealed credentials need on the agent machine: each
// preset's setup lines once, then export NAME=placeholder once per env_name.
// A setup line that holds a host
// param takes the value the sealed credentials from that preset fill it with,
// and is left out when they fill it with several, such as two regions. The CA
// lines and HTTPS_PROXY are left out; scro import reached the proxy process
// through them (docs/intake.md §3).
func sealResult(a *credentialPutManyAction) ([]intake.SealedEntry, []string) {
	reserved := presets.SetupNames()
	var entries []intake.SealedEntry
	var named []presets.Preset
	var exports []string
	// values maps a preset's name to the host param values of the sealed
	// credentials it names.
	values := map[string]map[string][]string{}
	exported := map[string]bool{}
	for _, e := range a.Intake.Entries {
		// check refused an entry naming no item; skip one rather than index past.
		i := slices.IndexFunc(a.Credentials, func(c putManyItem) bool { return c.ID == e.CredentialID })
		if i < 0 {
			continue
		}
		ps := presets.Of(store.Credential{Allow: a.Credentials[i].Allow, Ask: a.Credentials[i].Ask, Inject: a.Credentials[i].Inject, Placeholder: a.Credentials[i].Placeholder})
		placeholder := a.Credentials[i].Placeholder
		if !presets.PlaceholderShape.MatchString(placeholder) {
			placeholder = placeholderFor(ps)
		}
		entries = append(entries, intake.SealedEntry{Index: e.Index, CredentialID: e.CredentialID, EnvName: e.EnvName, Placeholder: placeholder})
		for _, p := range ps {
			if values[p.Name] == nil {
				named = append(named, p)
				values[p.Name] = map[string][]string{}
			}
			for param, vs := range p.ParamValues(a.Credentials[i].Allow) {
				for _, v := range vs {
					if !slices.Contains(values[p.Name][param], v) {
						values[p.Name][param] = append(values[p.Name][param], v)
					}
				}
			}
		}
		if l := presets.PlaceholderLine(e.EnvName, placeholder, reserved); l != "" && !exported[e.EnvName] {
			exported[e.EnvName] = true
			exports = append(exports, l)
		}
	}
	var lines []string
	for _, p := range named {
		for _, l := range p.SetupFor(values[p.Name]) {
			if presets.SetupLineShape.MatchString(l) && !slices.Contains(lines, l) {
				lines = append(lines, l)
			}
		}
	}
	return entries, append(lines, exports...)
}

// sealIntake moves the intake a committed credential.put_many named to
// sealed. The credentials are stored by then; an intake that closed in
// between stays closed, so scro import rewrites nothing.
func (h *Handler) sealIntake(a *credentialPutManyAction) {
	entries, setup := sealResult(a)
	if err := h.o.Intakes.Seal(a.Intake.ID, entries, setup); err != nil {
		h.o.Logger.Warn("credentials stored, but the intake closed before its seal; scro key import rewrites nothing", "err", err)
		return
	}
	h.o.Logger.Info("intake sealed", "entries", len(entries))
}
