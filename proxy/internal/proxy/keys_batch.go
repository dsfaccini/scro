package proxy

import (
	"fmt"
	"net/http"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/azure"
	"github.com/dsfaccini/scro/proxy/internal/intake"
	"github.com/dsfaccini/scro/proxy/internal/keybox"
	"github.com/dsfaccini/scro/proxy/internal/mcp"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/sigv4"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
	"github.com/dsfaccini/scro/proxy/internal/workspace"
)

// batchBody is POST /v1/credential-offers/batch (scro key add-batch): the
// values, each sealed once for the offer id and its index
// (keybox.BatchValueUse), and the entries that store them.
type batchBody struct {
	OfferID webauthn.Base64URL `json:"offer_id"`
	Values  []struct {
		Enc        webauthn.Base64URL `json:"enc"`
		Ciphertext webauthn.Base64URL `json:"ciphertext"`
	} `json:"values"`
	Credentials []batchEntryBody `json:"credentials"`
}

// batchCheckBody is POST /v1/credential-offers/batch/check: the entries,
// which scro key add-batch checks before it reads a key.
type batchCheckBody struct {
	Credentials []batchEntryBody `json:"credentials"`
}

// batchEntryBody is one entry: an offer's proposals and the index of the
// value it stores.
type batchEntryBody struct {
	Value    int              `json:"value"`
	Preset   string           `json:"preset"`
	Label    string           `json:"label"`
	Folder   string           `json:"folder"`
	For      []string         `json:"for"`
	Regions  []string         `json:"regions"`
	Allow    []allowlist.Rule `json:"allow"`
	DropDeny []allowlist.Rule `json:"drop_deny"`
	customFields
	Gate string `json:"gate,omitempty"`
}

var keysBadBatch = intakeRefusal{http.StatusBadRequest, "bad_request", "this batch is refused"}

// secretShape groups presets whose keys the CLI reads and seals in one form:
// entries share a value only within a shape.
func secretShape(preset string) string {
	p, ok := presets.Named(preset)
	switch {
	case ok && p.Gate == sigv4.Gate:
		return "aws"
	case preset == "cloudflare-r2":
		return "r2"
	case preset == "fly":
		return "fly"
	}
	return ""
}

// checkBatch checks a batch's entries: 2 to keybox.MaxBatchEntries, each as
// an offer of its own, of a preset whose key is typed; the values numbered by
// first use, so none is unused; and no placeholder name twice on a machine.
func (p *Proxy) checkBatch(in []batchEntryBody) ([]keybox.BatchEntry, *intakeRefusal, string) {
	if len(in) < 2 || len(in) > keybox.MaxBatchEntries {
		return nil, &keysBadBatch, fmt.Sprintf("a batch holds 2 to %d credentials", keybox.MaxBatchEntries)
	}
	var shapes []string
	entries := make([]keybox.BatchEntry, len(in))
	for i, e := range in {
		at := fmt.Sprintf("credentials[%d]: ", i)
		if preset, ok := presets.Named(e.Preset); e.Preset == mcp.Gate || ok && (sealsGoogle(preset) || workspace.SealsRoot(preset.Gate) || preset.Gate == azure.Gate) {
			return nil, &keysBadBatch, at + "a batch takes no " + e.Preset + " credential: add it on its own"
		}
		body := offerBody{Preset: e.Preset, Label: e.Label, Folder: e.Folder, For: e.For, Regions: e.Regions, Allow: e.Allow, DropDeny: e.DropDeny,
			customFields: e.customFields, Gate: e.Gate}
		agents, regions, refused, detail := p.checkOfferBody(body)
		if refused != nil {
			if detail == "" {
				detail = refused.message
			}
			return nil, &keysBadBatch, at + detail
		}
		if len(e.Fields) > 0 {
			return nil, &keysBadBatch, at + "a batch takes no credential with fields: add it on its own"
		}
		if e.Label == "" {
			return nil, &keysBadBatch, at + "label is empty"
		}
		shape := secretShape(e.Preset)
		switch {
		case e.Value == len(shapes):
			shapes = append(shapes, shape)
		case e.Value < 0 || e.Value > len(shapes):
			return nil, &keysBadBatch, at + "value must number the values by first use, from 0"
		case shapes[e.Value] != shape:
			return nil, &keysBadBatch, at + "an AWS or Fly.io key shares its value only with entries of the same service"
		}
		entries[i] = keybox.BatchEntry{Offer: body.proposal(agents, regions), Value: e.Value}
	}
	if code, msg := p.cfg.Keys.CheckBatchOverlap(entries); code != "" {
		return nil, &intakeRefusal{http.StatusConflict, code, msg}, ""
	}
	return entries, nil, ""
}

// serveBatch serves the batch routes: the check, and the send of a batch
// offer, which waits, closes and is read as any credential offer.
func (p *Proxy) serveBatch(path string, body []byte, sender keybox.Sender, answer func(int, any) bool, refuse func(intakeRefusal, string) bool, fail func(error) bool) bool {
	if path == batchCheckPath {
		var in batchCheckBody
		if err := intake.DecodeStrict(body, &in); err != nil {
			return refuse(keysBadBody, "")
		}
		if _, refused, detail := p.checkBatch(in.Credentials); refused != nil {
			return refuse(*refused, detail)
		}
		return answer(http.StatusOK, struct{}{})
	}
	var in batchBody
	if err := intake.DecodeStrict(body, &in); err != nil {
		return refuse(keysBadBody, "")
	}
	values := make([]keybox.SealedValue, len(in.Values))
	for i, v := range in.Values {
		defer clear(v.Ciphertext)
		if vault.CheckSealed(v.Enc, v.Ciphertext) != nil {
			return refuse(keysBadOffer, fmt.Sprintf("values[%d]", i))
		}
		values[i] = keybox.SealedValue{Enc: v.Enc, Ciphertext: v.Ciphertext, SealedSHA256: vault.SealedSHA256(v.Enc, v.Ciphertext)}
	}
	if len(in.OfferID) != keybox.IDSize {
		return refuse(keysBadOffer, "")
	}
	entries, refused, detail := p.checkBatch(in.Credentials)
	if refused != nil {
		return refuse(*refused, detail)
	}
	used := 0
	for _, e := range entries {
		used = max(used, e.Value+1)
	}
	if used != len(values) {
		return refuse(keysBadBatch, "values must hold exactly the values the credentials use")
	}
	o, err := p.cfg.Keys.Send(keybox.Offer{
		ID: in.OfferID, Preset: keybox.BatchPreset, SealedSHA256: keybox.BatchSHA256(values), Sender: sender,
		Batch: &keybox.Batch{Values: values, Entries: entries},
	}, vault.OfferCode)
	if err != nil {
		return fail(err)
	}
	return answer(http.StatusCreated, struct {
		OfferID   webauthn.Base64URL `json:"offer_id"`
		Code      string             `json:"code"`
		ExpiresAt time.Time          `json:"expires_at"`
	}{o.ID, o.Code, o.ExpiresAt})
}
