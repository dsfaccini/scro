package proxy

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/keybox"
	"github.com/dsfaccini/scro/proxy/internal/vault"
)

const (
	batchRoute      = "/v1/credential-offers/batch"
	batchCheckRoute = "/v1/credential-offers/batch/check"
)

func batchEntry(preset, label string, value int, extra map[string]any) map[string]any {
	m := map[string]any{"value": value, "preset": preset, "label": label, "folder": "", "for": []string{"buildbox"}, "regions": []string{},
		"allow": []allowlist.Rule{}, "drop_deny": []allowlist.Rule{}}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func asJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// batchJSON is a batch of entries with each of secrets sealed for its place.
func batchJSON(t *testing.T, pk, id []byte, secrets []string, entries []map[string]any) string {
	t.Helper()
	values := []map[string]any{}
	for i, secret := range secrets {
		enc, ct, err := vault.SealToKey(pk, vault.OfferInfo(id, keybox.BatchValueUse(i)), []byte(secret))
		if err != nil {
			t.Fatal(err)
		}
		values = append(values, map[string]any{"enc": b64u(enc), "ciphertext": b64u(ct)})
	}
	return asJSON(t, map[string]any{"offer_id": b64u(id), "values": values, "credentials": entries})
}

// TestBatchRoutes: a batch's entries are checked before any key is read, then
// sent as one offer whose code covers every value; its result says what each
// entry became, or that the person rejected it.
func TestBatchRoutes(t *testing.T) {
	t.Parallel()
	h, box, pk := newKeysHarness(t)
	entries := []map[string]any{
		batchEntry("typesafe", "read", 0, map[string]any{"env": []string{"READ_API_KEY"}}),
		batchEntry("typesafe", "write", 0, map[string]any{"env": []string{"WRITE_API_KEY"}}),
		batchEntry("openai", "ci", 1, nil),
	}
	if r := h.intakePost("POST", batchCheckRoute, asJSON(t, map[string]any{"credentials": entries})); r.status != http.StatusOK {
		t.Fatalf("check = %d %s", r.status, r.body)
	}
	if n := len(box.Offers()); n != 0 {
		t.Fatalf("a check left %d offers", n)
	}
	id := bytes.Repeat([]byte{1}, keybox.IDSize)
	r := h.intakePost("POST", batchRoute, batchJSON(t, pk, id, []string{"ts_live_x", "sk-y"}, entries))
	var sent struct {
		OfferID string `json:"offer_id"`
		Code    string `json:"code"`
	}
	if err := json.Unmarshal([]byte(r.body), &sent); r.status != http.StatusCreated || err != nil || sent.OfferID != b64u(id) {
		t.Fatalf("batch = %d %s", r.status, r.body)
	}
	o, err := box.Offer(id)
	if err != nil || len(o.Batch.Values) != 2 || len(o.Batch.Entries) != 3 || o.Batch.Entries[1].Value != 0 || o.Batch.Entries[1].Label != "write" ||
		!slices.Equal(o.Batch.Entries[2].For, []string{"buildbox"}) || o.Sender.TokenID != h.tokenID {
		t.Fatalf("recorded %+v, %v", o, err)
	}
	if sent.Code != vault.OfferCode(id, keybox.BatchSHA256(o.Batch.Values)) {
		t.Errorf("the code %s does not cover the values", sent.Code)
	}

	result := `{"offer_id":"` + b64u(id) + `"}`
	if r := h.intakePost("POST", "/v1/credential-offers/result", result); strings.TrimSpace(r.body) != `{"state":"waiting","credential_id":"","agents":[],"env":[]}` {
		t.Errorf("result while waiting = %d %s", r.status, r.body)
	}
	if err := box.StoreBatch(id, []keybox.StoredResult{{CredentialID: "a", Agents: []string{"buildbox"}, Env: []string{"A"}}, {CredentialID: "b"}, {CredentialID: "c"}}); err != nil {
		t.Fatal(err)
	}
	if r := h.intakePost("POST", "/v1/credential-offers/result", result); strings.TrimSpace(r.body) !=
		`{"state":"stored","credential_id":"","agents":[],"env":[],"credentials":[{"credential_id":"a","agents":["buildbox"],"env":["A"]},{"credential_id":"b","agents":[],"env":[]},{"credential_id":"c","agents":[],"env":[]}]}` {
		t.Errorf("result once stored = %d %s", r.status, r.body)
	}

	other := bytes.Repeat([]byte{2}, keybox.IDSize)
	if r := h.intakePost("POST", batchRoute, batchJSON(t, pk, other, []string{"ts_live_x", "sk-y"}, entries)); r.status != http.StatusCreated {
		t.Fatalf("second batch = %d %s", r.status, r.body)
	}
	if err := box.Reject(other); err != nil {
		t.Fatal(err)
	}
	if r := h.intakePost("POST", "/v1/credential-offers/result", `{"offer_id":"`+b64u(other)+`"}`); strings.TrimSpace(r.body) != `{"state":"rejected","credential_id":"","agents":[],"env":[]}` {
		t.Errorf("result once rejected = %d %s", r.status, r.body)
	}
}

// TestBatchRouteRefusals: one bad entry refuses the batch and names itself,
// at the check and at the send, and nothing waits.
func TestBatchRouteRefusals(t *testing.T) {
	t.Parallel()
	h, box, pk := newKeysHarness(t)
	id := bytes.Repeat([]byte{1}, keybox.IDSize)
	good := batchEntry("typesafe", "read", 0, nil)
	for name, c := range map[string]struct {
		second map[string]any
		says   string
	}{
		"no such preset":         {batchEntry("no-such", "x", 1, nil), "credentials[1]: "},
		"a key that is a file":   {batchEntry("gcp", "x", 1, nil), "a batch takes no gcp credential"},
		"a sign-in":              {batchEntry("google-workspace", "x", 1, nil), "a batch takes no google-workspace credential"},
		"a service principal":    {batchEntry("azure", "x", 1, nil), "a batch takes no azure credential"},
		"an MCP server":          {batchEntry("mcp", "x", 1, nil), "a batch takes no mcp credential"},
		"no label":               {batchEntry("openai", "", 1, nil), "credentials[1]: label is empty"},
		"a refused name":         {batchEntry("openai", "x", 1, map[string]any{"env": []string{"PATH"}}), "credentials[1]: "},
		"a value skipped":        {batchEntry("openai", "x", 2, nil), "credentials[1]: value must number"},
		"a negative value":       {batchEntry("openai", "x", -1, nil), "credentials[1]: value must number"},
		"an AWS pair as one key": {batchEntry("aws", "x", 0, map[string]any{"regions": []string{"us-east-1"}}), "shares its value only"},
	} {
		entries := []map[string]any{good, c.second}
		for route, body := range map[string]string{
			batchCheckRoute: asJSON(t, map[string]any{"credentials": entries}),
			batchRoute:      batchJSON(t, pk, id, []string{"one", "two"}, entries),
		} {
			r := h.intakePost("POST", route, body)
			intakeRefused(t, name, r, http.StatusBadRequest, "bad_request")
			if !strings.Contains(r.body, c.says) {
				t.Errorf("%s at %s: %s does not say %q", name, route, r.body, c.says)
			}
		}
	}
	two := []map[string]any{good, batchEntry("openai", "ci", 1, nil)}
	for name, body := range map[string]string{
		"one entry":          batchJSON(t, pk, id, []string{"one"}, two[:1]),
		"a value unused":     batchJSON(t, pk, id, []string{"one", "two", "three"}, two),
		"a value missing":    batchJSON(t, pk, id, []string{"one"}, two),
		"too many entries":   batchJSON(t, pk, id, []string{"one"}, slices.Repeat([]map[string]any{good}, keybox.MaxBatchEntries+1)),
		"an unknown member":  strings.Replace(batchJSON(t, pk, id, []string{"one", "two"}, two), `"value":0`, `"value":0,"replaces":"x"`, 1),
		"a root in an entry": strings.Replace(batchJSON(t, pk, id, []string{"one", "two"}, two), `"value":0`, `"value":0,"google_root":{}`, 1),
	} {
		intakeRefused(t, name, h.intakePost("POST", batchRoute, body), http.StatusBadRequest, "bad_request")
	}
	if n := len(box.Offers()); n != 0 {
		t.Fatalf("%d offers wait after refusals", n)
	}
}

// TestBatchTakesItsLargest: the route's bound admits as many keys as a batch
// holds, each of the largest size a key may have, sealed to ML-KEM's longer enc.
func TestBatchTakesItsLargest(t *testing.T) {
	t.Parallel()
	h, box, _ := newKeysHarness(t)
	id := bytes.Repeat([]byte{3}, keybox.IDSize)
	values, entries := []map[string]any{}, []map[string]any{}
	for i := range keybox.MaxBatchEntries {
		values = append(values, map[string]any{"enc": b64u(make([]byte, 1120)), "ciphertext": b64u(make([]byte, 8<<10+16))})
		entries = append(entries, batchEntry("openai", "key", i, map[string]any{"for": []string{}}))
	}
	if r := h.intakePost("POST", batchRoute, asJSON(t, map[string]any{"offer_id": b64u(id), "values": values, "credentials": entries})); r.status != http.StatusCreated {
		t.Fatalf("largest batch = %d %s", r.status, r.body)
	}
	if o, err := box.Offer(id); err != nil || len(o.Batch.Values) != keybox.MaxBatchEntries {
		t.Fatalf("recorded %d values, %v", len(o.Batch.Values), err)
	}
}
