package proxy

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/keybox"
	"github.com/dsfaccini/scro/proxy/internal/mcp"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
)

// testKeys is the key routes' backend in these tests: a real box and a seal
// key pair.
type testKeys struct {
	*keybox.Box
	pk                []byte
	pkPQ              []byte
	release           func(tokenID, agentAddr string, credIDs []string) ([]string, []string, []string, error)
	overlap           func(preset string, env, forAgents []string) (code, credentialID, message string)
	setCredentialsOff *bool
}

func (k testKeys) SealKey() ([]byte, error)   { return k.pk, nil }
func (k testKeys) SealKeyPQ() ([]byte, error) { return k.pkPQ, nil }

func (k testKeys) CheckCustomOffer(o keybox.Offer) error { return admin.CheckCustomOffer(o) }

func (k testKeys) CheckSetRules(c store.Credential, allow, ask, deny []allowlist.Rule, inject []store.Injection) error {
	return admin.CheckSetRules(c, allow, ask, deny, inject)
}

func (k testKeys) CheckOfferOverlap(preset string, env, forAgents []string) (code, credentialID, message string) {
	if k.overlap != nil {
		return k.overlap(preset, env, forAgents)
	}
	return "", "", ""
}

func (k testKeys) CheckBatchOverlap([]keybox.BatchEntry) (code, message string) { return "", "" }

func (k testKeys) ReleaseCredentials(tokenID, agentAddr string, credIDs []string) ([]string, []string, []string, error) {
	if k.release != nil {
		return k.release(tokenID, agentAddr, credIDs)
	}
	return nil, credIDs, nil, nil
}

func (k testKeys) SetCredentialsOff() bool {
	return k.setCredentialsOff != nil && *k.setCredentialsOff
}

func newKeysHarness(t *testing.T) (*harness, *keybox.Box, []byte) {
	t.Helper()
	sk, err := hpke.DHKEM(ecdh.P256()).GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	skPQ, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	var box *keybox.Box
	var h *harness
	h = newHarness(t, func(c *Config) {
		if box, err = keybox.New(keybox.Options{Now: c.Now, Unlocked: c.Vault.Unlocked}); err != nil {
			t.Fatal(err)
		}
		tk := testKeys{
			Box:  box,
			pk:   sk.PublicKey().Bytes(),
			pkPQ: skPQ.PublicKey().Bytes(),
			release: func(tokenID, _ string, credIDs []string) ([]string, []string, []string, error) {
				if !c.Vault.Unlocked() {
					return nil, nil, nil, vault.ErrLocked
				}
				h.state.mu.Lock()
				defer h.state.mu.Unlock()
				tok := h.state.tokens[tokenID]
				var released, notUsed, left []string
				for _, cid := range credIDs {
					if tok.MayUse(cid) {
						released = append(released, cid)
					} else {
						notUsed = append(notUsed, cid)
					}
				}
				for _, cid := range tok.Credentials {
					if !slices.Contains(released, cid) {
						left = append(left, cid)
					}
				}
				if len(released) > 0 {
					slices.Sort(released)
					tok.Credentials = left
					h.state.tokens[tokenID] = tok
					box.RecordReleases(tokenID, released)
				}
				return released, notUsed, left, nil
			},
		}
		c.Keys, c.CAHash, c.VaultOrigin = tk, "a1b2c3d4", "https://vault.example.com"
	})
	return h, box, sk.PublicKey().Bytes()
}

func offerJSON(id []byte, preset string, extra map[string]any, enc, ct []byte) string {
	m := map[string]any{"offer_id": b64u(id), "preset": preset, "label": "", "folder": "", "for": []string{"buildbox"}, "regions": []string{},
		"allow": []allowlist.Rule{}, "drop_deny": []allowlist.Rule{}, "enc": b64u(enc), "ciphertext": b64u(ct)}
	for k, v := range extra {
		m[k] = v
	}
	b, _ := json.Marshal(m)
	return string(b)
}

// TestKeyRoutes: the seal key, an offer sent and its result, and the setup
// lines as scro add-key and scro setup env call them, served by the proxy
// process itself; the sender's agent id, token and address recorded; nothing
// reaches the gate process.
func TestKeyRoutes(t *testing.T) {
	t.Parallel()
	h, box, pk := newKeysHarness(t)
	r := h.intakePost("GET", "/v1/seal-key", "")
	var skReply struct {
		SealKey   string `json:"seal_key"`
		SealKeyPQ string `json:"seal_key_mlkem768_x25519"`
	}
	if err := json.Unmarshal([]byte(r.body), &skReply); r.status != http.StatusOK || err != nil || skReply.SealKey != b64u(pk) || skReply.SealKeyPQ == "" {
		t.Fatalf("seal key = %d %s", r.status, r.body)
	}
	pkPQ, err := base64.RawURLEncoding.DecodeString(skReply.SealKeyPQ)
	if err != nil || len(pkPQ) != vault.SealedPQPublicKeySize {
		t.Fatalf("seal_key_mlkem768_x25519 len = %d, err = %v", len(pkPQ), err)
	}

	// An MLKEM768-X25519-sealed offer is accepted too.
	pqID := bytes.Repeat([]byte{2}, keybox.IDSize)
	pqEnc, pqCT, err := vault.SealToKey(pkPQ, vault.OfferInfo(pqID, "typesafe"), []byte("ts_live_pq"))
	if err != nil {
		t.Fatal(err)
	}
	if r := h.intakePost("POST", "/v1/credential-offers", offerJSON(pqID, "typesafe", nil, pqEnc, pqCT)); r.status != http.StatusCreated {
		t.Fatalf("PQ offer = %d %s", r.status, r.body)
	}
	if o, err := box.Offer(pqID); err != nil || len(o.Enc) != vault.SealedPQEncSize || !bytes.Equal(o.Ciphertext, pqCT) {
		t.Fatalf("PQ offer recorded %+v, %v", o, err)
	}

	id := bytes.Repeat([]byte{1}, keybox.IDSize)
	enc, ct, err := vault.SealToKey(pk, vault.OfferInfo(id, "typesafe"), []byte("ts_live_x"))
	if err != nil {
		t.Fatal(err)
	}
	r = h.intakePost("POST", "/v1/credential-offers", offerJSON(id, "typesafe", nil, enc, ct))
	var sent struct {
		OfferID string   `json:"offer_id"`
		Code    string   `json:"code"`
		For     []string `json:"for"`
		Answers any      `json:"answers"`
	}
	if err := json.Unmarshal([]byte(r.body), &sent); r.status != http.StatusCreated || err != nil || sent.OfferID != b64u(id) ||
		sent.Code != vault.OfferCode(id, vault.SealedSHA256(enc, ct)) || !slices.Equal(sent.For, []string{"buildbox"}) || sent.Answers != nil {
		t.Fatalf("offer = %d %s", r.status, r.body)
	}
	o, err := box.Offer(id)
	if err != nil || o.Sender.AgentID != agentID || o.Sender.TokenID != h.tokenID || o.Sender.AgentAddr != "127.0.0.1" || !bytes.Equal(o.Ciphertext, ct) {
		t.Fatalf("recorded %+v, %v", o, err)
	}
	intakeRefused(t, "the same offer id", h.intakePost("POST", "/v1/credential-offers", offerJSON(id, "typesafe", nil, enc, ct)), http.StatusConflict, "offer_exists")
	result := `{"offer_id":"` + b64u(id) + `"}`
	if r := h.intakePost("POST", "/v1/credential-offers/result", result); r.status != http.StatusOK ||
		strings.TrimSpace(r.body) != `{"state":"waiting","credential_id":"","agents":[],"env":[]}` {
		t.Fatalf("result while waiting = %d %s", r.status, r.body)
	}
	if err := box.Store(id, keybox.StoredResult{CredentialID: "typesafe-k3n9x2ab", Agents: []string{"buildbox"}, Env: []string{"TYPESAFE_API_KEY"}}); err != nil {
		t.Fatal(err)
	}
	if r := h.intakePost("POST", "/v1/credential-offers/result", result); r.status != http.StatusOK ||
		strings.TrimSpace(r.body) != `{"state":"stored","credential_id":"typesafe-k3n9x2ab","agents":["buildbox"],"env":["TYPESAFE_API_KEY"]}` {
		t.Fatalf("result once stored = %d %s", r.status, r.body)
	}
	intakeRefused(t, "an unknown offer's result", h.intakePost("POST", "/v1/credential-offers/result", `{"offer_id":"`+b64u(bytes.Repeat([]byte{9}, 16))+`"}`), http.StatusNotFound, "not_found")

	// The token's setup lines as stored: its credentials have no env.
	// Without X-Scro-No-Proxy-Hosts: 1, release-assets.githubusercontent.com is
	// omitted for compatibility with already-released CLIs.
	r = h.intakePost("GET", "/v1/setup-lines", "")
	var lines struct {
		Lines []string `json:"lines"`
	}
	legacyNoProxy := slices.DeleteFunc(slices.Clone(NoProxy()), func(e string) bool { return e == presets.ReleaseAssetsHost })
	want := presets.SetupLines(presets.TokenCredentials(h.state.tokens[h.tokenID], h.state.creds), "a1b2c3d4", legacyNoProxy)
	// Released CLIs admit this exact line when refreshing, including through scro run.
	want[1] = `cat "$roots" "$HOME/.config/scro/ca.pem" > "$HOME/.config/scro/ca-bundle.pem.$$"; mv -f "$HOME/.config/scro/ca-bundle.pem.$$" "$HOME/.config/scro/ca-bundle.pem"`
	if err := json.Unmarshal([]byte(r.body), &lines); r.status != http.StatusOK || err != nil || !slices.Equal(lines.Lines, want) {
		t.Fatalf("setup lines = %d %s", r.status, r.body)
	}

	h.mu.Lock()
	forwarded := len(h.agent)
	h.mu.Unlock()
	if forwarded != 0 || len(h.authorizeCalls()) != 0 {
		t.Fatalf("a key route reached the gate process: %d agent calls", forwarded)
	}
}

// TestKeyRouteRefusals: each route's method, the query string, strict bodies,
// an unknown preset, an offer's proposals checked against its preset.
func TestKeyRouteRefusals(t *testing.T) {
	t.Parallel()
	h, _, pk := newKeysHarness(t)
	id := bytes.Repeat([]byte{2}, keybox.IDSize)
	enc, ct, _ := vault.SealToKey(pk, vault.OfferInfo(id, "cloudflare"), []byte("cf_x"))
	cf := presets.Cloudflare()
	tunnel := cf.Deny[slices.IndexFunc(cf.Deny, func(r allowlist.Rule) bool { return strings.Contains(r.Path, "cfd_tunnel") })]
	for name, c := range map[string]struct {
		method, target, body string
		status               int
		code                 string
	}{
		"POST seal key":           {"POST", "/v1/seal-key", "{}", 405, "method_not_allowed"},
		"GET offers":              {"GET", "/v1/credential-offers", "", 405, "method_not_allowed"},
		"query":                   {"GET", "/v1/setup-lines?x=1", "", 400, "bad_request"},
		"extra member":            {"POST", "/v1/credential-offers/result", `{"offer_id":"` + b64u(id) + `","x":1}`, 400, "bad_request"},
		"offer, unknown preset":   {"POST", "/v1/credential-offers", offerJSON(id, "nope", nil, enc, ct), 400, "bad_request"},
		"offer, short id":         {"POST", "/v1/credential-offers", offerJSON(id[:8], "cloudflare", nil, enc, ct), 400, "bad_request"},
		"offer, bad machine name": {"POST", "/v1/credential-offers", offerJSON(id, "cloudflare", map[string]any{"for": []string{"-x"}}, enc, ct), 400, "bad_request"},
		"offer, regions":          {"POST", "/v1/credential-offers", offerJSON(id, "cloudflare", map[string]any{"regions": []string{"us-east-1"}}, enc, ct), 400, "bad_request"},
		"aws, no region":          {"POST", "/v1/credential-offers", offerJSON(id, "aws", nil, enc, ct), 400, "bad_request"},
		"allow on another host":   {"POST", "/v1/credential-offers", offerJSON(id, "cloudflare", map[string]any{"allow": []allowlist.Rule{{Host: "api.openai.com", Methods: []string{"*"}, Path: "/**"}}}, enc, ct), 400, "bad_request"},
		"drop a deny it lacks":    {"POST", "/v1/credential-offers", offerJSON(id, "cloudflare", map[string]any{"drop_deny": []allowlist.Rule{{Host: "api.cloudflare.com", Methods: []string{"*"}, Path: "/nope"}}}, enc, ct), 400, "bad_request"},
		"short ciphertext":        {"POST", "/v1/credential-offers", offerJSON(id, "cloudflare", nil, enc, ct[:4]), 400, "bad_request"},
	} {
		intakeRefused(t, name, h.intakePost(c.method, c.target, c.body), c.status, c.code)
	}
	// An offer may carry a rule change on its preset's hosts: dropping the
	// preset's tunnel token deny rule is what a bootstrap needs.
	r := h.intakePost("POST", "/v1/credential-offers", offerJSON(id, "cloudflare", map[string]any{"drop_deny": []allowlist.Rule{tunnel}}, enc, ct))
	if r.status != http.StatusCreated {
		t.Fatalf("an offer that drops a preset deny rule = %d %s", r.status, r.body)
	}
}

// TestGoogleRootOffer: an offer of the preset gcp carries its locations as
// regions and names its Google root, which the box keeps for the vault
// page; no other offer names one.
func TestGoogleRootOffer(t *testing.T) {
	t.Parallel()
	h, box, pk := newKeysHarness(t)
	id := bytes.Repeat([]byte{4}, keybox.IDSize)
	enc, ct, _ := vault.SealToKey(pk, vault.OfferInfo(id, "gcp"), []byte(`{"type":"authorized_user"}`))
	root := map[string]any{"type": "authorized_user", "client_id": "764086051850.apps.googleusercontent.com"}
	for name, extra := range map[string]map[string]any{
		"no google_root":        {"regions": []string{"us-central1"}},
		"client_email for user": {"google_root": map[string]any{"type": "authorized_user", "client_email": "a@b.iam.gserviceaccount.com"}},
		"another type":          {"google_root": map[string]any{"type": "external_account", "client_id": "x"}},
		"an AWS region":         {"google_root": root, "regions": []string{"us-east-1x"}},
	} {
		intakeRefused(t, name, h.intakePost("POST", "/v1/credential-offers", offerJSON(id, "gcp", extra, enc, ct)), 400, "bad_request")
	}
	intakeRefused(t, "google_root on typesafe", h.intakePost("POST", "/v1/credential-offers", offerJSON(id, "typesafe", map[string]any{"google_root": root}, enc, ct)), 400, "bad_request")
	r := h.intakePost("POST", "/v1/credential-offers", offerJSON(id, "gcp", map[string]any{"google_root": root, "regions": []string{"us-central1", "eu"}}, enc, ct))
	if r.status != http.StatusCreated {
		t.Fatalf("gcp offer = %d %s", r.status, r.body)
	}
	o, err := box.Offer(id)
	if err != nil || o.GoogleRoot == nil || o.GoogleRoot.ClientID != "764086051850.apps.googleusercontent.com" || !slices.Equal(o.Regions, []string{"eu", "us-central1"}) {
		t.Fatalf("recorded %+v, %v", o, err)
	}
}

// TestGoogleWorkspaceOffer: an offer of the preset google-workspace names the
// account and scopes of its sign-in, and never cloud-platform; a gcp offer
// names neither.
func TestGoogleWorkspaceOffer(t *testing.T) {
	t.Parallel()
	h, box, pk := newKeysHarness(t)
	id := bytes.Repeat([]byte{5}, keybox.IDSize)
	enc, ct, _ := vault.SealToKey(pk, vault.OfferInfo(id, "google-workspace"), []byte(`{"type":"authorized_user"}`))
	root := func(change map[string]any) map[string]any {
		m := map[string]any{"type": "authorized_user", "client_id": "ws.apps.googleusercontent.com", "account": "ana@example.com",
			"scopes": []string{"https://www.googleapis.com/auth/gmail.modify", "openid"}}
		maps.Copy(m, change)
		return map[string]any{"google_root": m}
	}
	for name, extra := range map[string]map[string]any{
		"no google_root":    nil,
		"no account":        root(map[string]any{"account": ""}),
		"no scopes":         root(map[string]any{"scopes": []string{}}),
		"unsorted scopes":   root(map[string]any{"scopes": []string{"openid", "email"}}),
		"cloud-platform":    root(map[string]any{"scopes": []string{"https://www.googleapis.com/auth/cloud-platform"}}),
		"a service account": root(map[string]any{"type": "service_account", "client_id": "", "client_email": "a@b.iam.gserviceaccount.com"}),
	} {
		intakeRefused(t, name, h.intakePost("POST", "/v1/credential-offers", offerJSON(id, "google-workspace", extra, enc, ct)), 400, "bad_request")
	}
	intakeRefused(t, "an account on gcp", h.intakePost("POST", "/v1/credential-offers", offerJSON(id, "gcp", root(nil), enc, ct)), 400, "bad_request")
	if r := h.intakePost("POST", "/v1/credential-offers", offerJSON(id, "google-workspace", root(nil), enc, ct)); r.status != http.StatusCreated {
		t.Fatalf("offer = %d %s", r.status, r.body)
	}
	if o, err := box.Offer(id); err != nil || o.GoogleRoot == nil || o.GoogleRoot.Account != "ana@example.com" || len(o.GoogleRoot.Scopes) != 2 {
		t.Fatalf("recorded %+v, %v", o, err)
	}
	if kind := secretKindOf(store.Credential{Gate: "googleworkspace", Inject: []store.Injection{{Scheme: store.SchemeGoogleOAuth}}}, "google-workspace"); kind != "google-workspace" {
		t.Errorf("secret_kind %q", kind)
	}
}

// TestGoogleSearchConsoleOffer: an offer of the preset google-search-console
// requires a Google root (service_account or authorized_user, with neither
// account nor scopes), and secretKindOf reports "gcp" for replace.
func TestGoogleSearchConsoleOffer(t *testing.T) {
	t.Parallel()
	h, box, pk := newKeysHarness(t)
	id := bytes.Repeat([]byte{6}, keybox.IDSize)
	enc, ct, _ := vault.SealToKey(pk, vault.OfferInfo(id, "google-search-console"), []byte(`{"type":"service_account"}`))
	saRoot := map[string]any{"type": "service_account", "client_email": "gsc@demo.iam.gserviceaccount.com"}
	for name, extra := range map[string]map[string]any{
		"no google_root":      nil,
		"with account":        {"google_root": map[string]any{"type": "authorized_user", "client_id": "cid", "account": "a@example.com"}},
		"with scopes":         {"google_root": map[string]any{"type": "authorized_user", "client_id": "cid", "scopes": []string{"openid"}}},
		"with regions":        {"google_root": saRoot, "regions": []string{"us-central1"}},
		"missing client_mail": {"google_root": map[string]any{"type": "service_account", "client_id": "cid"}},
	} {
		intakeRefused(t, name, h.intakePost("POST", "/v1/credential-offers", offerJSON(id, "google-search-console", extra, enc, ct)), 400, "bad_request")
	}
	if r := h.intakePost("POST", "/v1/credential-offers", offerJSON(id, "google-search-console", map[string]any{"google_root": saRoot}, enc, ct)); r.status != http.StatusCreated {
		t.Fatalf("offer = %d %s", r.status, r.body)
	}
	if o, err := box.Offer(id); err != nil || o.GoogleRoot == nil || o.GoogleRoot.ClientEmail != "gsc@demo.iam.gserviceaccount.com" {
		t.Fatalf("recorded %+v, %v", o, err)
	}
	if kind := secretKindOf(store.Credential{Inject: []store.Injection{{Host: "searchconsole.googleapis.com", Scheme: store.SchemeGoogleOAuth}}}, "google-search-console"); kind != "gcp" {
		t.Errorf("secret_kind %q, want gcp", kind)
	}
}

// TestAzureRootOffer: an offer of the preset azure carries its Key Vaults as
// regions, or none, and names its Azure root; no other offer names one.
func TestAzureRootOffer(t *testing.T) {
	t.Parallel()
	h, box, pk := newKeysHarness(t)
	id := bytes.Repeat([]byte{4}, keybox.IDSize)
	enc, ct, _ := vault.SealToKey(pk, vault.OfferInfo(id, "azure"), []byte(`{"tenant_id":"x"}`))
	const tenant, client = "11111111-2222-3333-4444-555555555555", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	root := map[string]any{"type": "client_secret", "tenant_id": tenant, "client_id": client}
	for name, extra := range map[string]map[string]any{
		"no azure_root":        {"regions": []string{"my-vault"}},
		"a tenant domain":      {"azure_root": map[string]any{"type": "client_secret", "tenant_id": "contoso.com", "client_id": client}},
		"another type":         {"azure_root": map[string]any{"type": "password", "tenant_id": tenant, "client_id": client}},
		"not a vault name":     {"azure_root": root, "regions": []string{"My_Vault"}},
		"google_root as well":  {"azure_root": root, "google_root": map[string]any{"type": "authorized_user", "client_id": "x"}},
		"the secret beside it": {"azure_root": map[string]any{"type": "client_secret", "tenant_id": tenant, "client_id": client, "client_secret": "s"}},
	} {
		intakeRefused(t, name, h.intakePost("POST", "/v1/credential-offers", offerJSON(id, "azure", extra, enc, ct)), 400, "bad_request")
	}
	intakeRefused(t, "azure_root on typesafe", h.intakePost("POST", "/v1/credential-offers", offerJSON(id, "typesafe", map[string]any{"azure_root": root}, enc, ct)), 400, "bad_request")
	r := h.intakePost("POST", "/v1/credential-offers", offerJSON(id, "azure", map[string]any{"azure_root": root, "regions": []string{"team-kv1", "my-vault"}}, enc, ct))
	if r.status != http.StatusCreated {
		t.Fatalf("azure offer = %d %s", r.status, r.body)
	}
	o, err := box.Offer(id)
	if err != nil || o.AzureRoot == nil || o.AzureRoot.ClientID != client || !slices.Equal(o.Regions, []string{"my-vault", "team-kv1"}) {
		t.Fatalf("recorded %+v, %v", o, err)
	}
	other := bytes.Repeat([]byte{5}, keybox.IDSize)
	if r := h.intakePost("POST", "/v1/credential-offers", offerJSON(other, "azure", map[string]any{"azure_root": root}, enc, ct)); r.status != http.StatusCreated {
		t.Fatalf("azure offer with no vault = %d %s", r.status, r.body)
	}
}

// customOffer is the members a Custom offer for team.example.com adds to offerJSON's (C297).
func customOffer(change func(map[string]any)) map[string]any {
	m := map[string]any{
		"hosts":  []string{"team.example.com"},
		"allow":  []allowlist.Rule{{Host: "team.example.com", Methods: []string{"GET"}, Path: "/api/**"}},
		"inject": []store.Injection{{Host: "team.example.com", Scheme: store.SchemeBearer}},
		"env":    []string{"TEAM_API_KEY"},
	}
	if change != nil {
		change(m)
	}
	return m
}

// TestCustomOffer: a key for a service with no preset, its hosts, rules,
// injection and placeholder names in the offer, checked by the credential
// form's rules before the phone hears of it, and by the check route that
// scro add-key calls before it reads the key (C297).
func TestCustomOffer(t *testing.T) {
	t.Parallel()
	h, box, pk := newKeysHarness(t)
	id := bytes.Repeat([]byte{3}, keybox.IDSize)
	enc, ct, err := vault.SealToKey(pk, vault.OfferInfo(id, presets.Custom), []byte("pw_x"))
	if err != nil {
		t.Fatal(err)
	}
	r := h.intakePost("POST", "/v1/credential-offers", offerJSON(id, presets.Custom, customOffer(nil), enc, ct))
	if r.status != http.StatusCreated {
		t.Fatalf("custom offer = %d %s", r.status, r.body)
	}
	o, err := box.Offer(id)
	if err != nil || o.Preset != presets.Custom || !slices.Equal(o.Hosts, []string{"team.example.com"}) || !slices.Equal(o.Env, []string{"TEAM_API_KEY"}) ||
		len(o.Inject) != 1 || o.Inject[0].Scheme != store.SchemeBearer || len(o.Allow) != 1 || len(o.Deny) != 0 {
		t.Fatalf("recorded %+v, %v", o, err)
	}
	check := func(m map[string]any) string {
		delete(m, "offer_id")
		b, _ := json.Marshal(m)
		return string(b)
	}
	if r := h.intakePost("POST", "/v1/credential-offers/check", check(customOffer(nil))); r.status != http.StatusOK || strings.TrimSpace(r.body) != "{}" {
		t.Fatalf("check = %d %s", r.status, r.body)
	}
	other := bytes.Repeat([]byte{4}, keybox.IDSize)
	for name, c := range map[string]struct {
		change func(map[string]any)
		says   string
	}{
		"a host of a preset with a gate": {func(m map[string]any) {
			m["hosts"] = []string{"api.github.com"}
			m["allow"] = []allowlist.Rule{{Host: "api.github.com", Methods: []string{"GET"}, Path: "/**"}}
			m["inject"] = []store.Injection{{Host: "api.github.com", Scheme: store.SchemeBearer}}
		}, "gate github"},
		"a host of the sigv4 host table": {func(m map[string]any) {
			m["hosts"] = []string{"s3.us-east-1.amazonaws.com"}
			m["allow"] = []allowlist.Rule{{Host: "s3.us-east-1.amazonaws.com", Methods: []string{"GET"}, Path: "/**"}}
			m["inject"] = []store.Injection{{Host: "s3.us-east-1.amazonaws.com", Scheme: store.SchemeBearer}}
		}, "sigv4 host table"},
		"a refused placeholder name (C204)": {func(m map[string]any) { m["env"] = []string{"GIT_SSL_NO_VERIFY"} }, "C204"},
		"a name outside D150":               {func(m map[string]any) { m["env"] = []string{"1KEY"} }, "env"},
		"a rule on a host it does not name": {func(m map[string]any) {
			m["allow"] = []allowlist.Rule{{Host: "team.example.com", Methods: []string{"GET"}, Path: "/**"}, {Host: "api.openai.com", Methods: []string{"GET"}, Path: "/**"}}
		}, "does not name"},
		"a host with no injection": {func(m map[string]any) { delete(m, "inject") }, "injection"},
		"no host":                  {func(m map[string]any) { delete(m, "hosts") }, "1 to 16 hosts"},
		"a preset deny rule dropped": {func(m map[string]any) {
			m["drop_deny"] = []allowlist.Rule{{Host: "team.example.com", Methods: []string{"*"}, Path: "/**"}}
		}, "drops no preset deny rule"},
	} {
		body := offerJSON(other, presets.Custom, customOffer(c.change), enc, ct)
		r := h.intakePost("POST", "/v1/credential-offers", body)
		intakeRefused(t, name, r, http.StatusBadRequest, "bad_request")
		if !strings.Contains(r.body, c.says) {
			t.Errorf("%s: %s does not say %q", name, r.body, c.says)
		}
		if name == "a preset deny rule dropped" {
			continue
		}
		var m map[string]any
		_ = json.Unmarshal([]byte(body), &m)
		for _, k := range []string{"preset", "label", "folder", "for", "regions", "drop_deny", "enc", "ciphertext"} {
			delete(m, k)
		}
		intakeRefused(t, name+", checked", h.intakePost("POST", "/v1/credential-offers/check", check(m)), http.StatusBadRequest, "bad_request")
	}
	// A preset's offer names none of a Custom offer's members.
	intakeRefused(t, "a preset offer with hosts", h.intakePost("POST", "/v1/credential-offers", offerJSON(other, "typesafe", map[string]any{"hosts": []string{"api.typesafe.dev"}}, enc, ct)), http.StatusBadRequest, "bad_request")
}

// TestStaticMCPKeyOffer verifies that static-key preset "mcp" offers carrying
// custom MCP hosts, allow rules, and bearer/header injections pass both
// POST /v1/credential-offers/check and POST /v1/credential-offers, and pass
// the "mcp" preset name to CheckOfferOverlap.
func TestStaticMCPKeyOffer(t *testing.T) {
	t.Parallel()
	var overlapPreset string
	h, box, pk := newKeysHarness(t)
	prev := h.proxy.cfg.Keys.(testKeys)
	prev.overlap = func(preset string, _, _ []string) (string, string, string) {
		overlapPreset = preset
		return "", "", ""
	}
	h.proxy.cfg.Keys = prev

	type staticMCPOfferCheckBody struct {
		Preset string            `json:"preset"`
		Hosts  []string          `json:"hosts"`
		Allow  []allowlist.Rule  `json:"allow"`
		Inject []store.Injection `json:"inject"`
	}
	type staticMCPOfferBody struct {
		OfferID    string            `json:"offer_id"`
		Preset     string            `json:"preset"`
		Label      string            `json:"label"`
		Folder     string            `json:"folder"`
		For        []string          `json:"for"`
		Regions    []string          `json:"regions"`
		Hosts      []string          `json:"hosts"`
		Allow      []allowlist.Rule  `json:"allow"`
		DropDeny   []allowlist.Rule  `json:"drop_deny"`
		Inject     []store.Injection `json:"inject"`
		Enc        string            `json:"enc"`
		Ciphertext string            `json:"ciphertext"`
	}
	bearerSpec := staticMCPOfferCheckBody{
		Preset: mcp.Gate,
		Hosts:  []string{"mcp.team.example.com"},
		Allow:  []allowlist.Rule{{Host: "mcp.team.example.com", Methods: []string{"*"}, Path: "/**"}},
		Inject: []store.Injection{{Host: "mcp.team.example.com", Scheme: store.SchemeBearer}},
	}
	checkBody, _ := json.Marshal(bearerSpec)
	if r := h.intakePost("POST", "/v1/credential-offers/check", string(checkBody)); r.status != http.StatusOK || strings.TrimSpace(r.body) != "{}" {
		t.Fatalf("mcp check (bearer) = %d %s", r.status, r.body)
	}
	if overlapPreset != mcp.Gate {
		t.Fatalf("CheckOfferOverlap preset = %q, want %q", overlapPreset, mcp.Gate)
	}

	idBearer := bytes.Repeat([]byte{0x11}, keybox.IDSize)
	encB, ctB, err := vault.SealToKey(pk, vault.OfferInfo(idBearer, mcp.Gate), []byte("mcp_bearer_secret"))
	if err != nil {
		t.Fatal(err)
	}
	bearerOffer := staticMCPOfferBody{
		OfferID:    b64u(idBearer),
		Preset:     bearerSpec.Preset,
		For:        []string{"buildbox"},
		Regions:    []string{},
		Hosts:      bearerSpec.Hosts,
		Allow:      bearerSpec.Allow,
		DropDeny:   []allowlist.Rule{},
		Inject:     bearerSpec.Inject,
		Enc:        b64u(encB),
		Ciphertext: b64u(ctB),
	}
	bearerJSON, _ := json.Marshal(bearerOffer)
	if r := h.intakePost("POST", "/v1/credential-offers", string(bearerJSON)); r.status != http.StatusCreated {
		t.Fatalf("mcp offer (bearer) = %d %s", r.status, r.body)
	}
	ob, err := box.Offer(idBearer)
	if err != nil || ob.Preset != mcp.Gate || !slices.Equal(ob.Hosts, []string{"mcp.team.example.com"}) || len(ob.Inject) != 1 || ob.Inject[0].Scheme != store.SchemeBearer {
		t.Fatalf("recorded bearer offer = %+v, %v", ob, err)
	}

	headerSpec := staticMCPOfferCheckBody{
		Preset: mcp.Gate,
		Hosts:  []string{"api.mcp.example.com"},
		Allow:  []allowlist.Rule{{Host: "api.mcp.example.com", Methods: []string{"POST"}, Path: "/mcp"}},
		Inject: []store.Injection{{Host: "api.mcp.example.com", Scheme: store.SchemeHeader, Name: "X-API-Key"}},
	}
	checkHeaderBody, _ := json.Marshal(headerSpec)
	if r := h.intakePost("POST", "/v1/credential-offers/check", string(checkHeaderBody)); r.status != http.StatusOK || strings.TrimSpace(r.body) != "{}" {
		t.Fatalf("mcp check (header) = %d %s", r.status, r.body)
	}
	idHeader := bytes.Repeat([]byte{0x12}, keybox.IDSize)
	encH, ctH, err := vault.SealToKey(pk, vault.OfferInfo(idHeader, mcp.Gate), []byte("mcp_header_secret"))
	if err != nil {
		t.Fatal(err)
	}
	headerOffer := staticMCPOfferBody{
		OfferID:    b64u(idHeader),
		Preset:     headerSpec.Preset,
		For:        []string{"buildbox"},
		Regions:    []string{},
		Hosts:      headerSpec.Hosts,
		Allow:      headerSpec.Allow,
		DropDeny:   []allowlist.Rule{},
		Inject:     headerSpec.Inject,
		Enc:        b64u(encH),
		Ciphertext: b64u(ctH),
	}
	headerJSON, _ := json.Marshal(headerOffer)
	if r := h.intakePost("POST", "/v1/credential-offers", string(headerJSON)); r.status != http.StatusCreated {
		t.Fatalf("mcp offer (header) = %d %s", r.status, r.body)
	}
	oh, err := box.Offer(idHeader)
	if err != nil || oh.Preset != mcp.Gate || !slices.Equal(oh.Hosts, []string{"api.mcp.example.com"}) || len(oh.Inject) != 1 || oh.Inject[0].Scheme != store.SchemeHeader || oh.Inject[0].Name != "X-API-Key" {
		t.Fatalf("recorded header offer = %+v, %v", oh, err)
	}
}

// TestPresetOfferNames: a preset's offer may name its own placeholder names,
// which replace the preset's, checked by D150 and C204 at the offer and by
// the check route with the preset, before scro add-key reads the key.
func TestPresetOfferNames(t *testing.T) {
	t.Parallel()
	h, box, pk := newKeysHarness(t)
	id := bytes.Repeat([]byte{5}, keybox.IDSize)
	enc, ct, err := vault.SealToKey(pk, vault.OfferInfo(id, "gemini"), []byte("AIza_x"))
	if err != nil {
		t.Fatal(err)
	}
	named := map[string]any{"env": []string{"EAP_GOOGLE_API_KEY"}}
	if r := h.intakePost("POST", "/v1/credential-offers", offerJSON(id, "gemini", named, enc, ct)); r.status != http.StatusCreated {
		t.Fatalf("a gemini offer with its own names = %d %s", r.status, r.body)
	}
	if o, err := box.Offer(id); err != nil || !slices.Equal(o.Env, []string{"EAP_GOOGLE_API_KEY"}) || len(o.Hosts) != 0 {
		t.Fatalf("recorded %+v, %v", o, err)
	}
	if r := h.intakePost("POST", "/v1/credential-offers/check", `{"preset":"gemini","allow":[],"env":["EAP_GOOGLE_API_KEY"]}`); r.status != http.StatusOK {
		t.Fatalf("check = %d %s", r.status, r.body)
	}
	other := bytes.Repeat([]byte{6}, keybox.IDSize)
	for name, c := range map[string]struct {
		env  []string
		says string
	}{
		"a refused placeholder name (C204)": {[]string{"GIT_SSL_NO_VERIFY"}, "C204"},
		"a name outside D150":               {[]string{"1KEY"}, "env"},
	} {
		r := h.intakePost("POST", "/v1/credential-offers", offerJSON(other, "gemini", map[string]any{"env": c.env}, enc, ct))
		intakeRefused(t, name, r, http.StatusBadRequest, "bad_request")
		if !strings.Contains(r.body, c.says) {
			t.Errorf("%s: %s does not say %q", name, r.body, c.says)
		}
		b, _ := json.Marshal(map[string]any{"preset": "gemini", "allow": []allowlist.Rule{}, "env": c.env})
		intakeRefused(t, name+", checked", h.intakePost("POST", "/v1/credential-offers/check", string(b)), http.StatusBadRequest, "bad_request")
	}
	intakeRefused(t, "check, unknown preset", h.intakePost("POST", "/v1/credential-offers/check", `{"preset":"nope","allow":[],"env":["X_KEY"]}`), http.StatusBadRequest, "bad_request")
	intakeRefused(t, "check, a preset with hosts", h.intakePost("POST", "/v1/credential-offers/check", `{"preset":"gemini","allow":[],"hosts":["a.example.com"]}`), http.StatusBadRequest, "bad_request")
}

// TestTokenRoute: GET /v1/token serves the calling token's metadata and its
// credentials in order, stored and deleted, with hosts only and in-memory
// upstream status, and never leaks secrets, paths, deny rules or other tokens.
func TestTokenRoute(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	setNow := func(t time.Time) { h.mu.Lock(); h.now = t; h.mu.Unlock() }
	setNow(now)

	gh := presets.GitHub()
	updated := now.Add(-time.Hour)
	stored := store.Credential{
		ID:          "github-a1b2c3d4",
		Ciphertext:  []byte("sealed-secret-bytes"),
		Allow:       gh.Allow,
		Deny:        gh.Deny,
		Inject:      gh.Inject,
		Gate:        "github",
		Group:       "github",
		Label:       "work",
		Env:         []string{"GH_TOKEN", "GITHUB_TOKEN"},
		Placeholder: "scro-github-a1b2c3d4",
		UpdatedAt:   updated,
		MAC:         []byte("record-mac-bytes"),
	}
	otherCred := store.Credential{
		ID:          "openai-other",
		Ciphertext:  []byte("other-secret"),
		Allow:       []allowlist.Rule{{Host: "api.openai.com", Methods: []string{"*"}, Path: "/v1/secret-path"}},
		Inject:      []store.Injection{{Host: "api.openai.com", Scheme: store.SchemeBearer}},
		Placeholder: "scro-openai-other",
	}
	h.state.creds = []store.Credential{stored, otherCred}
	tok := h.state.tokens[h.tokenID]
	tok.Label = "laptop-main"
	tok.BoundAt = now.Add(-2 * time.Hour)
	tok.ExpiresAt = now.Add(24 * time.Hour)
	tok.Credentials = []string{"github-a1b2c3d4", "github-deadbeef"}
	h.state.tokens[h.tokenID] = tok
	h.state.tokens["other-tok"] = store.Token{ID: "other-tok", AgentID: "other-agent", Credentials: []string{"openai-other"}}

	r := h.intakePost("GET", "/v1/token", "")
	if r.status != http.StatusOK {
		t.Fatalf("GET /v1/token = %d %s", r.status, r.body)
	}
	var got tokenReplyBody
	if err := json.Unmarshal([]byte(r.body), &got); err != nil {
		t.Fatalf("decode /v1/token: %v (%s)", err, r.body)
	}
	if got.Token.ID != h.tokenID || got.Token.AgentID != agentID || got.Token.Label != "laptop-main" ||
		got.Token.BoundAt == nil || !got.Token.BoundAt.Equal(tok.BoundAt) {
		t.Fatalf("token = %+v", got.Token)
	}
	if len(got.Credentials) != 2 {
		t.Fatalf("credentials = %+v", got.Credentials)
	}
	c0, c1 := got.Credentials[0], got.Credentials[1]
	if c0.ID != "github-a1b2c3d4" || c0.Status != "stored" || c0.Preset != "github" ||
		c0.Gate != "github" || c0.Group != "github" || c0.Label != "work" ||
		!slices.Equal(c0.Env, []string{"GH_TOKEN", "GITHUB_TOKEN"}) ||
		c0.Placeholder != "scro-github-a1b2c3d4" ||
		!slices.Equal(c0.Hosts, []string{"api.github.com", "github.com", "uploads.github.com"}) ||
		c0.UpdatedAt == nil || !c0.UpdatedAt.Equal(updated) || c0.Upstream != nil {
		t.Fatalf("stored credential = %+v", c0)
	}
	if c1.ID != "github-deadbeef" || c1.Status != "deleted" || c1.Gate != "" || len(c1.Hosts) != 0 || c1.Upstream != nil {
		t.Fatalf("deleted credential = %+v", c1)
	}
	// Never leaks other tokens, secrets, ciphertext, MACs, stamps, paths or deny rules.
	for _, secret := range []string{"other-tok", "other-agent", "openai-other", "sealed-secret", "record-mac", stored.Stamp(), "/repos/", "graphql", "bearer"} {
		if strings.Contains(r.body, secret) {
			t.Errorf("/v1/token leaked %q: %s", secret, r.body)
		}
	}

	// Upstream status tracking: 200 -> 401 -> 200 keeps last_401_at; stamp change clears it.
	h.proxy.RecordUpstream(stored.ID, stored.Stamp(), http.StatusOK)
	r = h.intakePost("GET", "/v1/token", "")
	got = tokenReplyBody{}
	if err := json.Unmarshal([]byte(r.body), &got); err != nil || got.Credentials[0].Upstream == nil ||
		got.Credentials[0].Upstream.LastStatus != 200 || got.Credentials[0].Upstream.Last401At != nil {
		t.Fatalf("after 200 = %+v", got.Credentials[0].Upstream)
	}
	t401 := now.Add(time.Minute)
	setNow(t401)
	h.proxy.RecordUpstream(stored.ID, stored.Stamp(), http.StatusUnauthorized)
	t200 := now.Add(2 * time.Minute)
	setNow(t200)
	h.proxy.RecordUpstream(stored.ID, stored.Stamp(), http.StatusOK)
	r = h.intakePost("GET", "/v1/token", "")
	got = tokenReplyBody{}
	if err := json.Unmarshal([]byte(r.body), &got); err != nil || got.Credentials[0].Upstream == nil ||
		got.Credentials[0].Upstream.LastStatus != 200 || !got.Credentials[0].Upstream.LastAt.Equal(t200) ||
		got.Credentials[0].Upstream.Last401At == nil || !got.Credentials[0].Upstream.Last401At.Equal(t401) {
		t.Fatalf("after 401 then 200 = %+v", got.Credentials[0].Upstream)
	}
	// Replacing ciphertext changes stamp and clears stale upstream record.
	h.state.creds[0].Ciphertext = []byte("rotated-secret-bytes")
	r = h.intakePost("GET", "/v1/token", "")
	got = tokenReplyBody{}
	if err := json.Unmarshal([]byte(r.body), &got); err != nil || got.Credentials[0].Upstream != nil {
		t.Fatalf("after rotation = %+v", got.Credentials[0].Upstream)
	}

	// Method and query refusals; never forwards to the gate process.
	intakeRefused(t, "POST /v1/token", h.intakePost("POST", "/v1/token", "{}"), http.StatusMethodNotAllowed, "method_not_allowed")
	intakeRefused(t, "query /v1/token", h.intakePost("GET", "/v1/token?x=1", ""), http.StatusBadRequest, "bad_request")
	h.mu.Lock()
	forwarded := len(h.agent)
	h.mu.Unlock()
	if forwarded != 0 {
		t.Fatalf("/v1/token reached the gate process: %d agent calls", forwarded)
	}
}

// TestAgentsRoute: GET /v1/agents lists the stored tokens' agent ids, sorted
// and unique, only while unlocked, and never reaches the gate process.
func TestAgentsRoute(t *testing.T) {
	t.Parallel()
	h, _, _ := newKeysHarness(t)
	h.state.mu.Lock()
	h.state.tokens["tok-b"] = store.Token{ID: "tok-b", AgentID: "zebra"}
	h.state.tokens["tok-a"] = store.Token{ID: "tok-a", AgentID: "alpha"}
	h.state.tokens["tok-dup"] = store.Token{ID: "tok-dup", AgentID: agentID}
	h.state.mu.Unlock()

	r := h.intakePost("GET", "/v1/agents", "")
	var out struct {
		Agents      []string `json:"agents"`
		VaultOrigin string   `json:"vault_origin"`
	}
	if err := json.Unmarshal([]byte(r.body), &out); r.status != http.StatusOK || err != nil || !slices.Equal(out.Agents, []string{"alpha", agentID, "zebra"}) || out.VaultOrigin != "https://vault.example.com" {
		t.Fatalf("GET /v1/agents = %d %s", r.status, r.body)
	}
	hNoOrigin := newHarness(t, func(c *Config) {
		c.Keys = testKeys{}
	})
	if rNoOrigin := hNoOrigin.intakePost("GET", "/v1/agents", ""); rNoOrigin.status != http.StatusOK || strings.Contains(rNoOrigin.body, "vault_origin") {
		t.Fatalf("GET /v1/agents without VaultOrigin = %d %s", rNoOrigin.status, rNoOrigin.body)
	}
	intakeRefused(t, "POST agents", h.intakePost("POST", "/v1/agents", "{}"), http.StatusMethodNotAllowed, "method_not_allowed")
	intakeRefused(t, "query agents", h.intakePost("GET", "/v1/agents?x=1", ""), http.StatusBadRequest, "bad_request")

	h.state.setUnlocked(false)
	intakeRefused(t, "locked agents", h.intakePost("GET", "/v1/agents", ""), http.StatusServiceUnavailable, "vault_locked")

	h.mu.Lock()
	forwarded := len(h.agent)
	h.mu.Unlock()
	if forwarded != 0 || len(h.authorizeCalls()) != 0 {
		t.Fatalf("GET /v1/agents reached the gate process: %d agent calls", forwarded)
	}
}

// TestStoredCapitalizedAgentID: a stored token with
// capitals in AgentID authenticates with either case, emits lowercase to
// GET /v1/token, GET /v1/agents, credential offers, authorize calls and the
// agent host signature, and deduplicates with any lowercase token of the same name.
func TestStoredCapitalizedAgentID(t *testing.T) {
	t.Parallel()
	h, box, pk := newKeysHarness(t)
	h.state.mu.Lock()
	tok := h.state.tokens[h.tokenID]
	tok.AgentID = "Mac-Laptop"
	h.state.tokens[h.tokenID] = tok
	h.state.tokens["tok-lower"] = store.Token{ID: "tok-lower", AgentID: "mac-laptop"}
	h.state.mu.Unlock()

	reqAs := func(user, target, host, method, path, body string) result {
		t.Helper()
		conn, br := h.terminatedAs(target, user)
		defer conn.Close()
		return raw(t, conn, br, fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
			method, path, host, len(body), body))
	}

	for _, user := range []string{"Mac-Laptop", "mac-laptop"} {
		got := reqAs(user, agentHostName+":443", agentHostName, "GET", "/v1/token", "")
		var body struct {
			Token struct {
				AgentID string `json:"agent_id"`
			} `json:"token"`
		}
		if err := json.Unmarshal([]byte(got.body), &body); got.status != http.StatusOK || err != nil || body.Token.AgentID != "mac-laptop" {
			t.Fatalf("GET /v1/token as %q = %d %s", user, got.status, got.body)
		}
		got = reqAs(user, agentHostName+":443", agentHostName, "GET", "/v1/agents", "")
		var agents struct {
			Agents []string `json:"agents"`
		}
		if err := json.Unmarshal([]byte(got.body), &agents); got.status != http.StatusOK || err != nil || !slices.Equal(agents.Agents, []string{"mac-laptop"}) {
			t.Fatalf("GET /v1/agents as %q = %d %s", user, got.status, got.body)
		}
	}

	// Offer sent by the stored capitalized token records lowercased sender and for.
	id := bytes.Repeat([]byte{7}, keybox.IDSize)
	enc, ct, err := vault.SealToKey(pk, vault.OfferInfo(id, "typesafe"), []byte("ts_live_cap"))
	if err != nil {
		t.Fatal(err)
	}
	r := reqAs("Mac-Laptop", agentHostName+":443", agentHostName, "POST", "/v1/credential-offers", offerJSON(id, "typesafe", map[string]any{"for": []string{"Mac-Laptop"}}, enc, ct))
	if r.status != http.StatusCreated {
		t.Fatalf("offer = %d %s", r.status, r.body)
	}
	o, err := box.Offer(id)
	if err != nil || o.Sender.AgentID != "mac-laptop" || !slices.Equal(o.For, []string{"mac-laptop"}) {
		t.Fatalf("recorded offer = %+v, %v", o, err)
	}
	// Agent API forwarding carries lowercased X-Scro-Agent-Id.
	r = reqAs("Mac-Laptop", agentHostName+":443", agentHostName, "GET", "/v1/agent/whoami", "")
	if r.status != http.StatusOK {
		t.Fatalf("whoami = %d %s", r.status, r.body)
	}
	h.mu.Lock()
	lastAgent := h.agent[len(h.agent)-1]
	h.mu.Unlock()
	if lastAgent.header.Get("X-Scro-Agent-Id") != "mac-laptop" {
		t.Fatalf("X-Scro-Agent-Id = %q, want mac-laptop", lastAgent.header.Get("X-Scro-Agent-Id"))
	}
	// Authorize call carries lowercased agent_id.
	_ = reqAs("Mac-Laptop", h.ghHost, h.ghHost, "GET", "/gated/ping", "")
	calls := h.authorizeCalls()
	if len(calls) == 0 || calls[len(calls)-1].req["agent_id"] != "mac-laptop" {
		t.Fatalf("authorize agent_id = %v, want mac-laptop", calls)
	}
}

// TestReplaceOfferRoute: POST /v1/credential-offers/check
// verifies a stored credential for in-place replacement and reports name overlaps;
// POST /v1/credential-offers accepts a replace offer with no add fields and
// does not consume an open request-key of the same preset.
func TestReplaceOfferRoute(t *testing.T) {
	t.Parallel()
	h, box, pk := newKeysHarness(t)
	h.state.mu.Lock()
	ts := presets.TypeSafe()
	h.state.creds = append(h.state.creds, store.Credential{
		ID: "typesafe-k3n9x2ab", Label: "work", Allow: ts.Allow, Deny: ts.Deny, Inject: ts.Inject, Env: ts.Env,
	})
	h.state.mu.Unlock()

	call := func(method, path, body string) result {
		t.Helper()
		conn, br := h.terminated(agentHostName + ":443")
		defer conn.Close()
		return raw(t, conn, br, fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
			method, path, agentHostName, len(body), body))
	}

	// Replace check finds stored credential and returns its preset, label and secret_kind.
	r := call("POST", "/v1/credential-offers/check", `{"replace":"typesafe-k3n9x2ab"}`)
	var info struct {
		ID         string `json:"id"`
		Preset     string `json:"preset"`
		Label      string `json:"label"`
		SecretKind string `json:"secret_kind"`
	}
	if err := json.Unmarshal([]byte(r.body), &info); r.status != http.StatusOK || err != nil || info.ID != "typesafe-k3n9x2ab" || info.Preset != "typesafe" || info.Label != "work" || info.SecretKind != "secret" {
		t.Fatalf("replace check = %d %s", r.status, r.body)
	}
	if miss := call("POST", "/v1/credential-offers/check", `{"replace":"typesafe-missing"}`); miss.status != http.StatusNotFound {
		t.Fatalf("replace check missing = %d %s, want 404", miss.status, miss.body)
	}

	// Replace offer refuses add fields like label or for.
	id := bytes.Repeat([]byte{9}, keybox.IDSize)
	enc, ct, err := vault.SealToKey(pk, vault.OfferInfo(id, "typesafe"), []byte("ts_live_new"))
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	badBody, _ := json.Marshal(map[string]any{
		"offer_id": b64(id), "preset": "typesafe", "replaces": "typesafe-k3n9x2ab",
		"label": "new-label", "enc": b64(enc), "ciphertext": b64(ct),
	})
	if bad := call("POST", "/v1/credential-offers", string(badBody)); bad.status != http.StatusBadRequest {
		t.Fatalf("replace offer with label = %d %s, want 400", bad.status, bad.body)
	}

	// Clean replace offer succeeds and records Replaces without answering open requests.
	goodBody, _ := json.Marshal(map[string]any{
		"offer_id": b64(id), "preset": "typesafe", "replaces": "typesafe-k3n9x2ab",
		"enc": b64(enc), "ciphertext": b64(ct),
	})
	if ok := call("POST", "/v1/credential-offers", string(goodBody)); ok.status != http.StatusCreated {
		t.Fatalf("replace offer = %d %s, want 201", ok.status, ok.body)
	}
	o, err := box.Offer(id)
	if err != nil || o.Replaces != "typesafe-k3n9x2ab" || o.Preset != "typesafe" || o.Answers != nil {
		t.Fatalf("recorded replace offer = %+v, %v", o, err)
	}
}

func TestLlmOfferGateValidation(t *testing.T) {
	t.Parallel()
	h, box, pk := newKeysHarness(t)
	call := func(method, path, body string) result {
		t.Helper()
		conn, br := h.terminated(agentHostName + ":443")
		defer conn.Close()
		return raw(t, conn, br, fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
			method, path, agentHostName, len(body), body))
	}

	// Check route accepts gate "llm" on Tier-1 presets and rejects non-Tier-1 / unknown gates.
	for _, tc := range []struct {
		name string
		body string
		want int
	}{
		{"openai llm ok", `{"preset":"openai","allow":[],"gate":"llm"}`, http.StatusOK},
		{"anthropic llm ok", `{"preset":"anthropic","allow":[],"gate":"llm"}`, http.StatusOK},
		{"gemini llm ok", `{"preset":"gemini","allow":[],"gate":"llm"}`, http.StatusOK},
		{"openrouter llm ok", `{"preset":"openrouter","allow":[],"gate":"llm"}`, http.StatusOK},
		{"groq llm refused", `{"preset":"groq","allow":[],"gate":"llm"}`, http.StatusBadRequest},
		{"custom llm refused", `{"preset":"custom","allow":[{"host":"api.openai.com","methods":["POST"],"path":"/v1/chat/completions"}],"hosts":["api.openai.com"],"inject":[{"host":"api.openai.com","scheme":"bearer"}],"gate":"llm"}`, http.StatusBadRequest},
		{"unknown gate refused", `{"preset":"openai","allow":[],"gate":"bogus"}`, http.StatusBadRequest},
	} {
		if r := call("POST", "/v1/credential-offers/check", tc.body); r.status != tc.want {
			t.Fatalf("%s: status = %d %s, want %d", tc.name, r.status, r.body, tc.want)
		}
	}

	// Offer route persists gate "llm" for Tier-1 presets and rejects non-Tier-1 / unknown gates.
	id := bytes.Repeat([]byte{0x42}, keybox.IDSize)
	enc, ct, err := vault.SealToKey(pk, vault.OfferInfo(id, "openai"), []byte("sk-live"))
	if err != nil {
		t.Fatal(err)
	}
	if r := call("POST", "/v1/credential-offers", offerJSON(id, "openai", map[string]any{"gate": "llm"}, enc, ct)); r.status != http.StatusCreated {
		t.Fatalf("openai llm offer = %d %s, want 201", r.status, r.body)
	}
	o, err := box.Offer(id)
	if err != nil || o.Gate != "llm" {
		t.Fatalf("stored offer gate = %q, err=%v", o.Gate, err)
	}

	badID := bytes.Repeat([]byte{0x43}, keybox.IDSize)
	badEnc, badCT, _ := vault.SealToKey(pk, vault.OfferInfo(badID, "groq"), []byte("gsk-live"))
	if r := call("POST", "/v1/credential-offers", offerJSON(badID, "groq", map[string]any{"gate": "llm"}, badEnc, badCT)); r.status != http.StatusBadRequest {
		t.Fatalf("groq llm offer = %d %s, want 400", r.status, r.body)
	}
	badGateID := bytes.Repeat([]byte{0x44}, keybox.IDSize)
	bgEnc, bgCT, _ := vault.SealToKey(pk, vault.OfferInfo(badGateID, "openai"), []byte("sk-live"))
	if r := call("POST", "/v1/credential-offers", offerJSON(badGateID, "openai", map[string]any{"gate": "unknown"}, bgEnc, bgCT)); r.status != http.StatusBadRequest {
		t.Fatalf("unknown gate offer = %d %s, want 400", r.status, r.body)
	}
}
