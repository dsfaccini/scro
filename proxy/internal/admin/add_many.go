package admin

import (
	"context"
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
	"github.com/dsfaccini/scro/proxy/internal/keycheck"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// credentialAddManyAction stores every credential of a batch offer (scro key
// add-batch) with one assertion, or none of them (C-batch-key-add).
// Credentials holds one item per entry of the offer, in the offer's order;
// items that share a value name the same sealed_sha256.
type credentialAddManyAction struct {
	kindField
	Offer       webauthn.Base64URL `json:"offer"`
	Credentials []addFields        `json:"credentials"`
}

func (a *credentialAddManyAction) check(limits) error {
	if len(a.Offer) != keybox.IDSize {
		return errors.New("offer must be a 16-byte credential offer id")
	}
	if len(a.Credentials) < 2 || len(a.Credentials) > keybox.MaxBatchEntries {
		return fmt.Errorf("credentials must hold 2 to %d credentials", keybox.MaxBatchEntries)
	}
	for i, c := range a.Credentials {
		if err := c.check(c.fields()); err != nil {
			return fmt.Errorf("credentials[%d]: %w", i, err)
		}
		if slices.ContainsFunc(a.Credentials[:i], func(o addFields) bool { return o.ID == c.ID }) {
			return fmt.Errorf("credentials[%d]: another credential of this action has the same id", i)
		}
	}
	return nil
}

func (a *credentialAddManyAction) records() []store.Credential {
	creds := make([]store.Credential, len(a.Credentials))
	for i, c := range a.Credentials {
		creds[i] = c.fields().credential()
	}
	return creds
}

// checkAddMany checks credential.add_many against the state, at the challenge
// and again at the action: what checkAdd checks, over every item together,
// and that the items are the waiting batch offer's entries, each with a key
// whose service check did not fail. It returns the offer.
func (h *Handler) checkAddMany(st store.State, a *credentialAddManyAction) (keybox.Offer, error) {
	fail := func(err error) (keybox.Offer, error) { return keybox.Offer{}, err }
	if err := h.checkNewCredentials(st, a.Credentials, a.records()); err != nil {
		return fail(err)
	}
	o, err := h.waitingBatch(a.Offer)
	if err != nil {
		return fail(err)
	}
	if len(a.Credentials) != len(o.Batch.Entries) {
		return fail(badRequest("credentials must hold one credential per entry of the batch, in its order"))
	}
	for i, c := range a.Credentials {
		entry := o.Batch.Entries[i]
		if hex.EncodeToString(o.Batch.Values[entry.Value].SealedSHA256[:]) != c.SealedSHA256 {
			return fail(prefixError(i, badRequest("sealed_sha256 is not the sealed value of this entry of the batch")))
		}
		if err := checkOfferReach(entry.Offer, c); err != nil {
			return fail(prefixError(i, err))
		}
		if !store.MatchesPlaceholderFormat(c.fields().credential(), entry.Offer.PlaceholderFormat) {
			return fail(prefixError(i, badRequest("the action placeholder format does not match the offer's placeholder_format")))
		}
		switch entry.Check {
		case keybox.CheckPassed:
		case keybox.CheckFailed:
			return fail(prefixError(i, conflict("key_check_failed", "its key failed the check, so nothing of the batch is stored; check the keys again, or reject the batch")))
		default:
			return fail(prefixError(i, conflict("key_unchecked", "its key was not checked yet; check the batch's keys first")))
		}
	}
	return o, nil
}

// waitingBatch is the waiting batch offer id names.
func (h *Handler) waitingBatch(id []byte) (keybox.Offer, error) {
	if h.o.Keys == nil {
		return keybox.Offer{}, keysOff()
	}
	o, err := h.o.Keys.Offer(id)
	if err != nil || o.State != keybox.Waiting || o.Batch == nil {
		return keybox.Offer{}, noCredentialOffer()
	}
	return o, nil
}

type addManyResponse struct {
	Credentials []addResponse `json:"credentials"`
}

// credentialAddMany stores every credential of a batch offer. It opens,
// checks and reseals each one first, and writes them, the tokens that gain
// them and the signer's count in one commit, so an error at any entry stores
// nothing. One vault audit record holds the action and each stored
// ciphertext's SHA-256.
func (h *Handler) credentialAddMany(a parsedAction, body *credentialAddManyAction, req *actionRequest, signer store.Passkey) (any, error) {
	if err := h.requireUnlocked(); err != nil {
		return nil, err
	}
	st := h.o.Store.Snapshot()
	offer, err := h.checkAddMany(st, body)
	if err != nil {
		return nil, err
	}
	readBy := time.Now().Add(hintReadTimeout)
	creds := make([]store.Credential, len(body.Credentials))
	sums := make([]string, len(body.Credentials))
	for i, item := range body.Credentials {
		entry := offer.Batch.Entries[i]
		creds[i], sums[i], err = h.openNewCredential(item.fields(), item.Label, entry.Offer, batchValue(offer, entry.Value), readBy)
		if err != nil {
			return nil, prefixError(i, err)
		}
	}
	toks := gainingTokens(st, body.Credentials)
	if err := h.sealTokens(toks); err != nil {
		return nil, err
	}
	if err := h.recordEntry(a, signer.CredentialID, req, audit.Entry{CiphertextsSHA256: sums}); err != nil {
		return nil, err
	}
	err = h.commit(func(st *store.State) error {
		setSignCount(st, signer)
		return commitNewCredentials(st, creds, toks)
	})
	if err != nil {
		return nil, err
	}
	resp := addManyResponse{}
	var results []keybox.StoredResult
	for i, cred := range creds {
		added := addResponse{ID: cred.ID, Tokens: []addedToToken{}}
		var agents []string
		for _, tok := range toks {
			if slices.Contains(body.Credentials[i].Tokens, tok.ID) {
				added.Tokens = append(added.Tokens, addedToToken{tok.ID, tok.CanonicalAgentID()})
				agents = append(agents, tok.CanonicalAgentID())
			}
		}
		resp.Credentials = append(resp.Credentials, added)
		results = append(results, keybox.StoredResult{CredentialID: cred.ID, Agents: agents, Env: cred.Env})
	}
	if err := h.o.Keys.StoreBatch(body.Offer, results); err != nil {
		h.o.Logger.Warn("credentials stored, but their batch offer closed before the store; scro key add-batch reads no result", "err", err)
	}
	return resp, nil
}

// batchValue is value i of the batch offer o, with the info it opens for.
func batchValue(o keybox.Offer, i int) sealedFor {
	v := o.Batch.Values[i]
	return sealedFor{vault.OfferInfo(o.ID, keybox.BatchValueUse(i)), v.Enc, v.Ciphertext}
}

// CheckBatchOverlap checks whether storing the entries of a batch together
// would give a stored token one placeholder name twice, from a credential it
// has or from another entry. It returns the refusal's code and message, ""
// for none.
func (h *Handler) CheckBatchOverlap(entries []keybox.BatchEntry) (code, message string) {
	st := h.o.Store.Snapshot()
	items := make([]addFields, len(entries))
	creds := make([]store.Credential, len(entries))
	for i, e := range entries {
		id := fmt.Sprintf("credentials[%d] (%s)", i, e.Label)
		cand := store.Credential{ID: id, Env: e.Env}
		if p, ok := presets.Named(e.Preset); ok {
			cand.Gate = p.Gate
			if len(cand.Env) == 0 {
				cand.Env = p.Env
			}
		}
		creds[i], items[i].ID = cand, id
		for _, tok := range st.Tokens {
			if slices.Contains(e.For, tok.CanonicalAgentID()) {
				items[i].Tokens = append(items[i].Tokens, tok.ID)
			}
		}
	}
	ids := make([]string, len(items))
	for i, item := range items {
		ids[i] = item.ID
	}
	var ae *apiError
	if errors.As(checkNamesOnce(gainingTokens(st, items), putCredentials(st.Credentials, creds...), ids...), &ae) {
		return ae.code, strings.Replace(ae.message, "with Edit placeholders", "with env", 1)
	}
	return "", ""
}

// batchEntryView is one entry of a batch offer as the vault page reads it:
// the credential offer it proposes, with its value's hash and length, and the
// index of that value, which entries that share it have in common.
type batchEntryView struct {
	credentialOfferView
	Value int `json:"value"`
}

func viewBatch(o keybox.Offer) []batchEntryView {
	if o.Batch == nil {
		return nil
	}
	views := make([]batchEntryView, len(o.Batch.Entries))
	for i, e := range o.Batch.Entries {
		one, v := e.Offer, o.Batch.Values[e.Value]
		one.ID, one.Sender, one.SentAt, one.ExpiresAt, one.State = o.ID, o.Sender, o.SentAt, o.ExpiresAt, o.State
		one.Ciphertext, one.SealedSHA256 = v.Ciphertext, v.SealedSHA256
		views[i] = batchEntryView{viewCredentialOffer(one), e.Value}
	}
	return views
}

// credentialOfferReject serves DELETE /v1/credential-offers/{offer_id}: the
// person rejects a batch offer or an SSH key's, which can then store nothing. Like a machine
// offer's dismissal it only drops what waits in memory, so it takes a reader
// and no assertion. It holds h.mu, so an offer is stored or rejected, never
// both.
func (h *Handler) credentialOfferReject(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "offer_id")
	if !ok {
		h.writeError(w, noCredentialOffer())
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.o.Keys == nil {
		h.writeError(w, keysOff())
		return
	}
	if err := h.o.Keys.Reject(id); err != nil {
		h.writeError(w, noCredentialOffer())
		return
	}
	h.o.Logger.Info("credential offer rejected")
	writeJSON(w, http.StatusOK, okResponse)
}

// maxBatchChecks bounds the service checks of one batch that run at once.
const maxBatchChecks = 4

// checkBatchKeys checks each key of the waiting batch offer o against its
// service and records the outcomes, which checkAddMany reads. Entries with
// the same value, preset and names take one check. It returns one result per
// entry, in order.
func (h *Handler) checkBatchKeys(ctx context.Context, o keybox.Offer) ([]keycheck.Result, error) {
	entries := o.Batch.Entries
	results := make([]keycheck.Result, len(entries))
	errs := make([]error, len(entries))
	same := make([]int, len(entries))
	var running sync.WaitGroup
	slots := make(chan struct{}, maxBatchChecks)
	for i, e := range entries {
		same[i] = slices.IndexFunc(entries, func(x keybox.BatchEntry) bool {
			return x.Value == e.Value && x.Preset == e.Preset && slices.Equal(x.Env, e.Env)
		})
		if same[i] != i {
			continue
		}
		running.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			results[i], errs[i] = h.checkSealed(ctx, keycheck.Input{Preset: e.Preset, Env: e.Env}, batchValue(o, e.Value))
		})
	}
	running.Wait()
	if i := slices.IndexFunc(errs, func(err error) bool { return err != nil }); i >= 0 {
		return nil, errs[i]
	}
	checks := make([]keybox.CheckState, len(entries))
	for i := range entries {
		results[i] = results[same[i]]
		checks[i] = keybox.CheckPassed
		if results[i].Status == keycheck.StatusFailed {
			checks[i] = keybox.CheckFailed
		}
	}
	if err := h.o.Keys.SetChecks(o.ID, checks); err != nil {
		return nil, noCredentialOffer()
	}
	return results, nil
}
