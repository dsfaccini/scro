package admin

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/audit"
	"github.com/dsfaccini/scro/proxy/internal/keybox"
	"github.com/dsfaccini/scro/proxy/internal/sshkey"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
)

const (
	// MaxSSHOffers bounds the SSH key offers, and the SSH target offers, that
	// wait at once.
	MaxSSHOffers = 16
	// SSHOfferTTL is how long an SSH offer lives from its send, stored or not.
	SSHOfferTTL = 15 * time.Minute

	sshKeyOfferCodeDomain    = "scro/v1/ssh-key-offer-code\x00"
	sshTargetOfferCodeDomain = "scro/v1/ssh-target-offer-code\x00"
)

func checkSSHKeyRequest(r keybox.SSHKeyRequest) error {
	if !credentialIDPattern.MatchString(r.ID) {
		return errors.New("id must be 1 to 64 of a-z, 0-9, '.', '_', '-', starting with a letter or digit")
	}
	if !slices.Contains(sshkey.GenerateTypes, r.Type) {
		return fmt.Errorf("type must be one of %v", sshkey.GenerateTypes)
	}
	return store.ValidateLabel(r.Label)
}

// SSHOffer is one SSH key or SSH target a machine asks the person to store.
type SSHOffer[T any] struct {
	ID        string
	Code      string
	Sender    keybox.Sender
	Body      T
	ExpiresAt time.Time
	State     keybox.OfferState
	// StoredID is the credential or target id the person stored, "" in any
	// other state.
	StoredID string
}

// sshOffers holds SSH offers in memory until they expire or the vault closes.
type sshOffers[T any] struct {
	mu     sync.Mutex
	now    func() time.Time
	domain string
	offers map[string]SSHOffer[T]
}

func newSSHOffers[T any](now func() time.Time, domain string) *sshOffers[T] {
	return &sshOffers[T]{now: now, domain: domain, offers: map[string]SSHOffer[T]{}}
}

func (b *sshOffers[T]) clear() {
	b.mu.Lock()
	defer b.mu.Unlock()
	clear(b.offers)
}

func (b *sshOffers[T]) sweepLocked() {
	now := b.now()
	for id, o := range b.offers {
		if !now.Before(o.ExpiresAt) {
			delete(b.offers, id)
		}
	}
}

// put stores an offer of body. digest is the SHA-256 of what the person will
// sign, which the offer code covers.
func (b *sshOffers[T]) put(body T, digest []byte, sender keybox.Sender) (SSHOffer[T], error) {
	raw := make([]byte, keybox.IDSize)
	if _, err := rand.Read(raw); err != nil {
		return SSHOffer[T]{}, err
	}
	h := sha256.New()
	h.Write([]byte(b.domain))
	h.Write(raw)
	h.Write(digest)
	n := binary.BigEndian.Uint32(h.Sum(nil)) % 100_000_000
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweepLocked()
	waiting := 0
	for _, o := range b.offers {
		if o.State == keybox.Waiting {
			waiting++
		}
	}
	if waiting >= MaxSSHOffers {
		return SSHOffer[T]{}, keybox.ErrSSHOffersFull
	}
	o := SSHOffer[T]{
		ID: base64.RawURLEncoding.EncodeToString(raw), Code: fmt.Sprintf("%04d %04d", n/10_000, n%10_000),
		Sender: sender, Body: body, ExpiresAt: b.now().Add(SSHOfferTTL).UTC(),
	}
	b.offers[o.ID] = o
	return o, nil
}

func (b *sshOffers[T]) get(id string) (SSHOffer[T], bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweepLocked()
	o, ok := b.offers[id]
	return o, ok
}

// stored moves the offer to stored under storedID. An offer that expired
// since the action began has no machine left to tell.
func (b *sshOffers[T]) stored(id, storedID string) {
	_ = b.move(id, keybox.EventStore, storedID)
}

// reject ends a waiting offer and frees its slot. The machine reads the
// rejection until the offer expires.
func (b *sshOffers[T]) reject(id string) error {
	return b.move(id, keybox.EventReject, "")
}

func (b *sshOffers[T]) move(id string, event keybox.OfferEvent, storedID string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweepLocked()
	o, ok := b.offers[id]
	if !ok {
		return keybox.ErrNoSSHOffer
	}
	next, err := keybox.Transition(o.State, event)
	if err != nil {
		return keybox.ErrNoSSHOffer
	}
	o.State, o.StoredID = next, storedID
	b.offers[id] = o
	return nil
}

func offerReply[T any](o SSHOffer[T]) keybox.SSHOfferReply {
	return keybox.SSHOfferReply{OfferID: o.ID, State: o.State.String(), Code: o.Code, ExpiresAt: o.ExpiresAt, Stored: o.StoredID}
}

func (h *Handler) sshOffersOpen() error {
	if h.sshKeyOffers == nil {
		return keybox.ErrSSHBrokerDisabled
	}
	if h.o.Vault.State() != vault.Unlocked {
		return vault.ErrLocked
	}
	return nil
}

// OfferSSHKey holds a machine's request for a new SSH key until the person
// answers it on the vault page.
func (h *Handler) OfferSSHKey(r keybox.SSHKeyRequest, sender keybox.Sender) (keybox.SSHOfferReply, error) {
	if err := h.sshOffersOpen(); err != nil {
		return keybox.SSHOfferReply{}, err
	}
	if r.Type == "" {
		r.Type = sshkey.DefaultType
	}
	if err := checkSSHKeyRequest(r); err != nil {
		return keybox.SSHOfferReply{}, err
	}
	if stored, retired := h.o.Store.Snapshot().CredentialIDTaken(r.ID); stored || retired {
		return keybox.SSHOfferReply{}, fmt.Errorf("a credential with the id %s is stored or was; pick another id", r.ID)
	}
	sum := sha256.Sum256([]byte(r.ID + "\x00" + r.Type + "\x00" + r.Label))
	o, err := h.sshKeyOffers.put(r, sum[:], sender)
	if err != nil {
		return keybox.SSHOfferReply{}, err
	}
	return offerReply(o), nil
}

// OfferSSHTarget holds a machine's proposed SSH target until the person
// answers it on the vault page. It fills what the machine left out: the
// schema, the port, the approver requirement, the next revision, and each
// host key's algorithm and fingerprint.
func (h *Handler) OfferSSHTarget(t store.SSHTarget, sender keybox.Sender) (keybox.SSHOfferReply, error) {
	if err := h.sshOffersOpen(); err != nil {
		return keybox.SSHOfferReply{}, err
	}
	st := h.o.Store.Snapshot()
	t, err := completeSSHTarget(t, st.SSHTargets)
	if err != nil {
		return keybox.SSHOfferReply{}, err
	}
	if err := checkSSHTargetPut(st, t); err != nil {
		return keybox.SSHOfferReply{}, err
	}
	contract, err := t.ContractSHA256()
	if err != nil {
		return keybox.SSHOfferReply{}, err
	}
	o, err := h.sshTargetOffers.put(t, []byte(contract), sender)
	if err != nil {
		return keybox.SSHOfferReply{}, err
	}
	return offerReply(o), nil
}

func completeSSHTarget(t store.SSHTarget, stored []store.SSHTarget) (store.SSHTarget, error) {
	t = t.Clone()
	if t.Schema == "" {
		t.Schema = store.SSHTargetSchema
	}
	if t.Label == "" {
		t.Label = t.ID
	}
	if t.Port == 0 {
		t.Port = store.DefaultSSHPort
	}
	if t.ApproverRequirement == "" {
		t.ApproverRequirement = store.ApproverIOSIfPaired
	}
	if t.DialHost != "" {
		canonicalHost, err := store.CanonicalSSHHost(strings.ToLower(t.DialHost))
		if err != nil {
			return t, fmt.Errorf("dial_host: %w", err)
		}
		t.DialHost = canonicalHost
	}
	if t.Revision == 0 {
		t.Revision = 1
		if i := slices.IndexFunc(stored, func(s store.SSHTarget) bool { return s.ID == t.ID }); i >= 0 {
			t.Revision = stored[i].Revision + 1
		}
	}
	for i, k := range t.HostKeys {
		blob, err := k.Blob()
		if err != nil {
			return t, fmt.Errorf("host_keys[%d]: public_key_b64 is not base64", i)
		}
		pub, err := sshkey.ParsePublicKey(blob)
		if err != nil {
			return t, fmt.Errorf("host_keys[%d]: %w", i, err)
		}
		if k.Algorithm == "" {
			t.HostKeys[i].Algorithm = pub.Algorithm()
		}
		if k.FingerprintSHA256 == "" {
			t.HostKeys[i].FingerprintSHA256 = pub.Fingerprint()
		}
	}
	return t, nil
}

// SSHKeyOfferResult reads an SSH key offer for the machine that sent it.
func (h *Handler) SSHKeyOfferResult(id, tokenID string) (keybox.SSHOfferReply, error) {
	if err := h.sshOffersOpen(); err != nil {
		return keybox.SSHOfferReply{}, err
	}
	o, ok := h.sshKeyOffers.get(id)
	if !ok || o.Sender.TokenID != tokenID {
		return keybox.SSHOfferReply{}, keybox.ErrNoSSHOffer
	}
	reply := offerReply(o)
	for _, c := range h.o.Store.Snapshot().Credentials {
		if c.ID == o.StoredID && c.SSH != nil {
			reply.PublicKey, reply.FingerprintSHA256 = c.SSH.PublicKey, c.SSH.FingerprintSHA256
		}
	}
	return reply, nil
}

// SSHTargetOfferResult reads an SSH target offer for the machine that sent it.
func (h *Handler) SSHTargetOfferResult(id, tokenID string) (keybox.SSHOfferReply, error) {
	if err := h.sshOffersOpen(); err != nil {
		return keybox.SSHOfferReply{}, err
	}
	o, ok := h.sshTargetOffers.get(id)
	if !ok || o.Sender.TokenID != tokenID {
		return keybox.SSHOfferReply{}, keybox.ErrNoSSHOffer
	}
	return offerReply(o), nil
}

// ClearSSHOffers drops every SSH offer (Vault.OnClose).
func (h *Handler) ClearSSHOffers() {
	if h.sshKeyOffers != nil {
		h.sshKeyOffers.clear()
		h.sshTargetOffers.clear()
	}
}

// sshOfferView is an SSH offer as the vault page shows it.
type sshOfferView struct {
	OfferID   string                `json:"offer_id"`
	Code      string                `json:"code"`
	State     string                `json:"state"`
	AgentID   string                `json:"agent_id"`
	TokenID   string                `json:"token_id"`
	ExpiresAt time.Time             `json:"expires_at"`
	Key       *keybox.SSHKeyRequest `json:"key,omitempty"`
	Target    *store.SSHTarget      `json:"target,omitempty"`
	// Replaces is the stored target the offer changes, absent for a new one.
	Replaces *store.SSHTarget `json:"replaces,omitempty"`
}

func viewSSHOffer[T any](o SSHOffer[T]) sshOfferView {
	return sshOfferView{OfferID: o.ID, Code: o.Code, State: o.State.String(), AgentID: o.Sender.AgentID, TokenID: o.Sender.TokenID, ExpiresAt: o.ExpiresAt}
}

func sshBrokerOff() error {
	return &apiError{http.StatusServiceUnavailable, "ssh_broker_disabled", keybox.ErrSSHBrokerDisabled.Error()}
}

func noSSHOffer() error {
	return &apiError{http.StatusNotFound, "not_found", keybox.ErrNoSSHOffer.Error()}
}

// sshKeyOfferRead serves GET /v1/ssh-key-offers/{offer_id} to a read session.
func (h *Handler) sshKeyOfferRead(w http.ResponseWriter, r *http.Request) {
	if h.sshKeyOffers == nil {
		h.writeError(w, sshBrokerOff())
		return
	}
	o, ok := h.sshKeyOffers.get(r.PathValue("offer_id"))
	if !ok {
		h.writeError(w, noSSHOffer())
		return
	}
	v := viewSSHOffer(o)
	v.Key = &o.Body
	writeJSON(w, http.StatusOK, v)
}

// sshTargetOfferRead serves GET /v1/ssh-target-offers/{offer_id} to a read session.
func (h *Handler) sshTargetOfferRead(w http.ResponseWriter, r *http.Request) {
	if h.sshTargetOffers == nil {
		h.writeError(w, sshBrokerOff())
		return
	}
	o, ok := h.sshTargetOffers.get(r.PathValue("offer_id"))
	if !ok {
		h.writeError(w, noSSHOffer())
		return
	}
	v := viewSSHOffer(o)
	target := o.Body.Clone()
	v.Target = &target
	for _, t := range h.o.Store.Snapshot().SSHTargets {
		if t.ID == target.ID {
			t.MAC = nil
			v.Replaces = &t
		}
	}
	writeJSON(w, http.StatusOK, v)
}

// sshOfferReject serves DELETE of one waiting SSH offer. Like a batch offer's
// rejection it only drops what waits in memory, so it takes a reader and no
// assertion, and holds h.mu, so an offer is stored or rejected, never both.
func sshOfferReject[T any](h *Handler, offers *sshOffers[T]) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if offers == nil {
			h.writeError(w, sshBrokerOff())
			return
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		if err := offers.reject(r.PathValue("offer_id")); err != nil {
			h.writeError(w, noSSHOffer())
			return
		}
		h.o.Logger.Info("SSH offer rejected")
		writeJSON(w, http.StatusOK, okResponse)
	}
}

// sshTargetsList serves GET /v1/ssh-targets to a read session.
func (h *Handler) sshTargetsList(w http.ResponseWriter, _ *http.Request) {
	out := []store.SSHTargetSummary{}
	for _, t := range h.o.Store.Snapshot().SSHTargets {
		s, err := t.Summary()
		if err != nil {
			h.writeError(w, err)
			return
		}
		out = append(out, s)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ssh_targets": out})
}

// sshKeyMember is the member credential.add carries for an imported SSH key.
type sshKeyMember struct {
	// PublicKey is the authorized_keys line without a comment. The sealed
	// private key must be its other half.
	PublicKey          string `json:"public_key"`
	AllowLegacyUnbound bool   `json:"allow_legacy_unbound,omitempty"`
	PinnedTargetID     string `json:"pinned_target_id,omitempty"`
}

func (m sshKeyMember) meta() (*store.SSHKeyMeta, error) {
	meta, err := store.NewSSHKeyMeta(m.PublicKey, m.AllowLegacyUnbound, m.PinnedTargetID)
	if err != nil {
		return nil, err
	}
	if meta.PublicKey != m.PublicKey {
		return nil, errors.New("ssh.public_key must be the key's authorized_keys line without a comment")
	}
	return meta, nil
}

// sshSecretCheck checks that the sealed secret is the private half of meta's
// public key.
func sshSecretCheck(meta store.SSHKeyMeta, failed *error) func([]byte) error {
	return func(secret []byte) error {
		*failed = func() error {
			want, err := meta.Key()
			if err != nil {
				return err
			}
			key, err := sshkey.ParsePrivateKey(secret)
			if err != nil {
				return err
			}
			defer key.Destroy()
			if !bytes.Equal(key.Public().Blob(), want.Blob()) {
				return errors.New("it is another key than the public key shown")
			}
			return nil
		}()
		return *failed
	}
}

// checkNotSSH refuses a change that an SSH key credential does not take.
func checkNotSSH(st store.State, id, what string) error {
	if slices.ContainsFunc(st.Credentials, func(c store.Credential) bool { return c.ID == id && c.SSH != nil }) {
		return conflict("ssh_key", "credential "+id+" is an SSH key, which "+what+"; to change the key, store a new one under another id and delete this one")
	}
	return nil
}

// checkSSHTargetCreds refuses a credential change that leaves an SSH target
// naming a key that is gone.
func checkSSHTargetCreds(targets []store.SSHTarget, id string) error {
	for _, t := range targets {
		if slices.Contains(t.AllowedCredentialIDs, id) {
			return conflict("credential_in_use", fmt.Sprintf("SSH target %s allows this key; change or delete the target first", t.ID))
		}
	}
	return nil
}

type sshKeyGenerateAction struct {
	kindField
	keybox.SSHKeyRequest
	// Offer is the machine's request this answers, absent for none.
	Offer string `json:"offer_id,omitempty"`
	// Tokens are the stored tokens that gain the key, sorted, unique.
	Tokens []string `json:"tokens,omitempty"`
}

func (a *sshKeyGenerateAction) check(limits) error {
	if err := checkSSHKeyRequest(a.SSHKeyRequest); err != nil {
		return err
	}
	return checkTokenIDs(a.Tokens)
}

func (a *sshKeyGenerateAction) fields() addFields {
	return addFields{ID: a.ID, Gate: store.SSHGate, Tokens: a.Tokens, Label: a.Label}
}

type sshTargetPutAction struct {
	kindField
	OfferID string          `json:"offer_id,omitempty"`
	Target  store.SSHTarget `json:"target"`
}

func (a *sshTargetPutAction) check(limits) error {
	if len(a.Target.MAC) != 0 || !a.Target.CreatedAt.IsZero() || !a.Target.UpdatedAt.IsZero() {
		return errors.New("target carries no mac, created_at or updated_at: the proxy process sets them")
	}
	return store.ValidateSSHTarget(a.Target)
}

type sshTargetDeleteAction struct {
	kindField
	ID string `json:"id"`
}

func (a *sshTargetDeleteAction) check(limits) error {
	if a.ID == "" {
		return errors.New("id must name an SSH target")
	}
	return nil
}

// checkSSHKeyGenerate checks ssh_key.generate against the state, at the
// challenge and again at the action.
func (h *Handler) checkSSHKeyGenerate(st store.State, a *sshKeyGenerateAction) error {
	if h.sshKeyOffers == nil {
		return sshBrokerOff()
	}
	if a.Offer != "" {
		o, ok := h.sshKeyOffers.get(a.Offer)
		if !ok || o.State != keybox.Waiting {
			return noSSHOffer()
		}
		if o.Body.ID != a.ID || o.Body.Type != a.Type {
			return badRequest("the action names another id or type than the offer")
		}
	}
	return h.checkNewCredentials(st, []addFields{a.fields()}, []store.Credential{{ID: a.ID, Gate: store.SSHGate}})
}

// sshKeyGenerate makes an SSH key in memory, seals it under the vault key and
// stores it. The response, like every later read, carries its public half only.
func (h *Handler) sshKeyGenerate(a parsedAction, body *sshKeyGenerateAction, req *actionRequest, signer store.Passkey) (any, error) {
	if err := h.requireUnlocked(); err != nil {
		return nil, err
	}
	st := h.o.Store.Snapshot()
	if err := h.checkSSHKeyGenerate(st, body); err != nil {
		return nil, err
	}
	key, err := sshkey.Generate(body.Type)
	if err != nil {
		return nil, err
	}
	defer key.Destroy()
	meta, err := store.NewSSHKeyMeta(key.Public().AuthorizedKey(""), false, "")
	if err != nil {
		return nil, err
	}
	file, err := key.MarshalOpenSSH("")
	if err != nil {
		return nil, err
	}
	defer clear(file)
	info := vault.AddInfo(body.ID)
	enc, ciphertext, err := h.o.Vault.SealToSealKey(info, file)
	if errors.Is(err, vault.ErrLocked) {
		return nil, conflict("vault_locked", "this action needs an unlocked vault")
	}
	if err != nil {
		return nil, err
	}
	sum := vault.SealedSHA256(enc, ciphertext)
	f := body.fields().fields()
	f.CiphertextSHA256, f.SSH = hex.EncodeToString(sum[:]), meta
	cred, ciphertextSHA256, err := h.openNewCredential(f, body.Label, keybox.Offer{}, sealedFor{info, enc, ciphertext}, time.Now())
	if err != nil {
		return nil, err
	}
	toks := gainingTokens(st, []addFields{body.fields()})
	if err := h.sealTokens(toks); err != nil {
		return nil, err
	}
	if err := h.recordEntry(a, signer.CredentialID, req, audit.Entry{CiphertextSHA256: ciphertextSHA256}); err != nil {
		return nil, err
	}
	err = h.commit(func(st *store.State) error {
		setSignCount(st, signer)
		return commitNewCredentials(st, []store.Credential{cred}, toks)
	})
	if err != nil {
		return nil, err
	}
	h.sshKeyOffers.stored(body.Offer, cred.ID)
	return map[string]any{"ok": true, "id": cred.ID, "ssh": meta, "tokens": addedTokens(toks)}, nil
}

// checkSSHTargetPut checks a target against the state: the key ids it names,
// a host key another target pins, and a revision past the stored one's.
func checkSSHTargetPut(st store.State, t store.SSHTarget) error {
	t.MAC = make([]byte, 32)
	next := slices.Clone(st.SSHTargets)
	i := slices.IndexFunc(next, func(s store.SSHTarget) bool { return s.ID == t.ID })
	if i < 0 {
		next = append(next, t)
	} else {
		if t.Revision <= next[i].Revision {
			return &apiError{http.StatusConflict, "stale_target_revision", fmt.Sprintf("revision %d must be over the stored revision %d", t.Revision, next[i].Revision)}
		}
		next[i] = t
	}
	if err := store.CheckSSHTargets(next, st.Credentials); err != nil {
		return badRequest(err.Error())
	}
	return nil
}

func (h *Handler) checkSSHTargetPutAction(st store.State, a *sshTargetPutAction) error {
	if h.sshTargetOffers == nil {
		return sshBrokerOff()
	}
	if a.OfferID != "" {
		if o, ok := h.sshTargetOffers.get(a.OfferID); !ok || o.State != keybox.Waiting {
			return noSSHOffer()
		}
	}
	return checkSSHTargetPut(st, a.Target)
}

func (h *Handler) sshTargetPut(a parsedAction, body *sshTargetPutAction, req *actionRequest, signer store.Passkey) (any, error) {
	if err := h.requireUnlocked(); err != nil {
		return nil, err
	}
	st := h.o.Store.Snapshot()
	if err := h.checkSSHTargetPutAction(st, body); err != nil {
		return nil, err
	}
	target := body.Target.Clone()
	target.UpdatedAt = h.o.Now().UTC()
	target.CreatedAt = target.UpdatedAt
	if i := slices.IndexFunc(st.SSHTargets, func(t store.SSHTarget) bool { return t.ID == target.ID }); i >= 0 {
		target.CreatedAt = st.SSHTargets[i].CreatedAt
	}
	if err := h.seal(&target.MAC, target.MACMessage); err != nil {
		return nil, err
	}
	if err := h.record(a, signer.CredentialID, req, req.Assertion, 0); err != nil {
		return nil, err
	}
	err := h.commit(func(st *store.State) error {
		if err := checkSSHTargetPut(*st, target); err != nil {
			return err
		}
		setSignCount(st, signer)
		if i := slices.IndexFunc(st.SSHTargets, func(t store.SSHTarget) bool { return t.ID == target.ID }); i >= 0 {
			st.SSHTargets[i] = target
		} else {
			st.SSHTargets = append(st.SSHTargets, target)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if h.o.OnSSHTargetChanged != nil {
		h.o.OnSSHTargetChanged(target.ID)
	}
	h.sshTargetOffers.stored(body.OfferID, target.ID)
	summary, err := target.Summary()
	if err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "ssh_target": summary}, nil
}

func checkSSHTargetDelete(st store.State, id string) error {
	if !slices.ContainsFunc(st.SSHTargets, func(t store.SSHTarget) bool { return t.ID == id }) {
		return &apiError{http.StatusNotFound, "not_found", "no SSH target with this id"}
	}
	return nil
}

func (h *Handler) sshTargetDelete(a parsedAction, body *sshTargetDeleteAction, req *actionRequest, signer store.Passkey) error {
	if err := h.requireUnlocked(); err != nil {
		return err
	}
	if err := checkSSHTargetDelete(h.o.Store.Snapshot(), body.ID); err != nil {
		return err
	}
	if err := h.record(a, signer.CredentialID, req, req.Assertion, 0); err != nil {
		return err
	}
	err := h.commit(func(st *store.State) error {
		setSignCount(st, signer)
		st.SSHTargets = slices.DeleteFunc(st.SSHTargets, func(t store.SSHTarget) bool { return t.ID == body.ID })
		return nil
	})
	if err == nil && h.o.OnSSHTargetChanged != nil {
		h.o.OnSSHTargetChanged(body.ID)
	}
	return err
}

// CheckSSHOffer checks what a credential offer of an SSH key names: the id it
// proposes and the key's public half.
func CheckSSHOffer(o keybox.SSHOffer) error {
	if !credentialIDPattern.MatchString(o.CredentialID) {
		return errors.New("ssh.credential_id must be 1 to 64 of a-z, 0-9, '.', '_', '-', starting with a letter or digit")
	}
	_, err := sshKeyMember{o.PublicKey, o.AllowLegacyUnbound, o.PinnedTargetID}.meta()
	return err
}

func sameSSHOffer(o keybox.SSHOffer, m sshKeyMember) bool {
	return o.PublicKey == m.PublicKey && o.AllowLegacyUnbound == m.AllowLegacyUnbound && o.PinnedTargetID == m.PinnedTargetID
}
