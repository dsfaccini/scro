package admin_test

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/server"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// TestCredentialPlaceholderAndFolder: credential.put and credential.put_many
// carry an optional placeholder and folder, which the proxy process checks,
// stores, covers by the record MAC and serves. A placeholder another stored
// credential, or another item of the same put_many, holds is refused
// (docs/design/import-and-mint.md §1, §3).
func TestCredentialPlaceholderAndFolder(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)
	ct, _ := vault.SealCredential(vaultKey, "openai", []byte("sk-x"))
	put := func(id string, ct []byte, placeholder, folder string) map[string]any {
		a := presetPut(id, presets.OpenAI(), ct, []string{"OPENAI_API_KEY"})
		if placeholder != "" {
			a["placeholder"] = placeholder
		}
		if folder != "" {
			a["folder"] = folder
		}
		return a
	}
	for name, a := range map[string]map[string]any{
		"empty placeholder":    func() map[string]any { a := put("openai", ct, "", ""); a["placeholder"] = ""; return a }(),
		"empty folder":         func() map[string]any { a := put("openai", ct, "", ""); a["folder"] = ""; return a }(),
		"placeholder space":    put("openai", ct, "scro openai", ""),
		"placeholder shell":    put("openai", ct, "scro$(id)", ""),
		"placeholder 257":      put("openai", ct, "scro"+strings.Repeat("a", 253), ""),
		"placeholder unicode":  put("openai", ct, "crém", ""),
		"placeholder not text": func() map[string]any { a := put("openai", ct, "", ""); a["placeholder"] = 7; return a }(),
		"folder leading space": put("openai", ct, "", " folder-1"),
		"folder control":       put("openai", ct, "", "folder\n1"),
		"folder 65":            put("openai", ct, "", strings.Repeat("f", 65)),
	} {
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": a})
		wantError(t, name, status, resp, 400, "bad_request")
	}
	two, _ := putMany(
		withMembers(presetItem(t, vaultKey, "anthropic", presets.Anthropic(), "sk-ant-x", false), "scro-one", ""),
		withMembers(presetItem(t, vaultKey, "gemini", presets.Gemini(), "AIza-x", false), "scro-one", ""))
	status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": two})
	wantError(t, "put_many items with one placeholder", status, resp, 400, "bad_request")

	// Incompatible gates/schemes/presets refuse JWT-shaped placeholders.
	jwtPAIG, err := store.FormatJWTPlaceholder("pylf_v1_eu_scro-paig")
	if err != nil {
		t.Fatal(err)
	}
	jwtSlack, err := store.FormatJWTPlaceholder("scro-slack-bot")
	if err != nil {
		t.Fatal(err)
	}
	jwtAWS, err := store.FormatJWTPlaceholder("scro-aws-prod")
	if err != nil {
		t.Fatal(err)
	}
	paigCT, _ := vault.SealCredential(vaultKey, "paig", []byte("pylf_v1_eu_secret"))
	slackCT, _ := vault.SealCredential(vaultKey, "slack", []byte("xoxb-123-secret"))
	awsCT, _ := vault.SealCredential(vaultKey, "aws-jwt", []byte("AKIAIOSFODNN7EXAMPLE:wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"))
	for name, a := range map[string]map[string]any{
		"jwt on pydantic-ai-gateway": func() map[string]any {
			a := presetPut("paig", presets.PydanticAIGateway(), paigCT, []string{"PYDANTIC_AI_GATEWAY_API_KEY"})
			a["placeholder"] = jwtPAIG
			return a
		}(),
		"jwt on slack": func() map[string]any {
			a := presetPut("slack", presets.Slack(), slackCT, []string{"SLACK_BOT_TOKEN"})
			a["placeholder"] = jwtSlack
			return a
		}(),
		"jwt on aws": func() map[string]any {
			a := presetPut("aws-jwt", presets.AWS().Fill(map[string][]string{presets.RegionParam: {"us-east-1"}}, nil), awsCT, []string{"AWS_ACCESS_KEY_ID"})
			a["placeholder"] = jwtAWS
			return a
		}(),
	} {
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": a})
		wantError(t, name, status, resp, 400, "bad_request")
	}

	e.mustAct(put("openai", ct, "scro-openai", "folder-1"), first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
	c, _ := e.store.Credential("openai")
	if c.Placeholder != "scro-openai" || c.Folder != "folder-1" {
		t.Fatalf("stored = %+v", c)
	}
	if _, err := store.OpenCredential(e.vault, c); err != nil {
		t.Fatalf("record MAC: %v", err)
	}
	for _, f := range []func(*store.Credential){
		func(c *store.Credential) { c.Placeholder = "scro-other" },
		func(c *store.Credential) { c.Folder = "" },
	} {
		changed := c
		f(&changed)
		if _, err := store.OpenCredential(e.vault, changed); err == nil {
			t.Fatal("a changed placeholder or folder left the record MAC valid")
		}
	}

	// Another credential may not take the placeholder, by put or put_many;
	// the credential that holds it may keep it when replaced.
	records := countAudit(t, e)
	other, _ := vault.SealCredential(vaultKey, "openai-backup", []byte("sk-y"))
	status, resp = e.act(put("openai-backup", other, "scro-openai", ""), first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(other)})
	wantError(t, "put of a placeholder held", status, resp, 409, "placeholder_taken")
	a, x := putMany(withMembers(presetItem(t, vaultKey, "openai-backup", presets.OpenAI(), "sk-y", false), "scro-openai", ""))
	status, resp = e.act(a, first.cred, nil, x)
	wantError(t, "put_many of a placeholder held", status, resp, 409, "placeholder_taken")
	if got := countAudit(t, e); got != records {
		t.Fatalf("refused puts wrote %d audit records", got-records)
	}
	again, _ := vault.SealCredential(vaultKey, "openai", []byte("sk-z"))
	replace := put("openai", again, "scro-openai", "")
	replace["replaces"] = true
	e.mustAct(replace, first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(again)})
	a, x = putMany(withMembers(presetItem(t, vaultKey, "openai-backup", presets.OpenAI(), "sk-y", false), "scro-openai-backup", "folder-2"))
	e.mustAct(a, first.cred, nil, x)

	_, resp = e.do("GET", "/v1/credentials", nil)
	got := map[string][2]any{}
	for _, c := range resp["credentials"].([]any) {
		c := c.(map[string]any)
		got[c["id"].(string)] = [2]any{c["placeholder"], c["folder"]}
	}
	if want := map[string][2]any{"openai": {"scro-openai", ""}, "openai-backup": {"scro-openai-backup", "folder-2"}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("GET /v1/credentials placeholder and folder = %v, want %v", got, want)
	}
	raw, err := os.ReadFile(filepath.Join(e.dir, store.FileName))
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(raw), `"folder"`); n != 1 {
		t.Fatalf("state.json holds folder %d times, want 1: an empty folder is absent", n)
	}
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatal(err)
	}
}

// withMembers sets a put_many item's placeholder and folder, each left out
// when empty.
func withMembers(it bulkItem, placeholder, folder string) bulkItem {
	if placeholder != "" {
		it.fields["placeholder"] = placeholder
	}
	if folder != "" {
		it.fields["folder"] = folder
	}
	return it
}

func setFolder(folder string, ids ...string) map[string]any {
	return map[string]any{"kind": admin.KindCredentialSetFolder, "ids": ids, "folder": folder}
}

// TestCredentialSetFolder: credential.set_folder moves stored credentials into
// a folder, or out with "", with one tap while unlocked, and changes nothing
// else of their records.
func TestCredentialSetFolder(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	status, resp := e.act(setFolder("folder-1", "openai"), first.cred, nil, nil)
	wantError(t, "set_folder while locked", status, resp, 409, "vault_locked")
	e.unlock(first, 3600)
	for _, id := range []string{"anthropic", "openai"} {
		ct, _ := vault.SealCredential(vaultKey, id, []byte("sk-"+id))
		e.mustAct(presetPut(id, presets.OpenAI(), ct, []string{}), first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
	}
	for name, a := range map[string]map[string]any{
		"no ids":       setFolder("f"),
		"unsorted":     setFolder("f", "openai", "anthropic"),
		"duplicate":    setFolder("f", "openai", "openai"),
		"invalid id":   setFolder("f", "OpenAI"),
		"bad folder":   setFolder("f\t", "openai"),
		"no folder":    {"kind": admin.KindCredentialSetFolder, "ids": []string{"openai"}},
		"extra member": {"kind": admin.KindCredentialSetFolder, "ids": []string{"openai"}, "folder": "f", "id": "openai"},
	} {
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": a})
		wantError(t, name, status, resp, 400, "bad_request")
	}
	records := countAudit(t, e)
	status, resp = e.act(setFolder("f", "mistral", "openai"), first.cred, nil, nil)
	wantError(t, "unknown credential", status, resp, 400, "bad_request")
	if got := countAudit(t, e); got != records {
		t.Fatalf("refused set_folder wrote %d audit records", got-records)
	}

	before := e.store.Snapshot()
	e.clock.Advance(time.Minute)
	e.mustAct(setFolder("Work keys", "anthropic", "openai"), first.cred, nil, nil)
	after := e.store.Snapshot()
	if after.StateSeq != before.StateSeq+1 {
		t.Fatalf("state_seq = %d, want %d", after.StateSeq, before.StateSeq+1)
	}
	for i, c := range after.Credentials {
		if c.Folder != "Work keys" {
			t.Fatalf("%s folder = %q", c.ID, c.Folder)
		}
		if _, err := store.OpenCredential(e.vault, c); err != nil {
			t.Fatalf("%s record MAC: %v", c.ID, err)
		}
		same := c
		same.Folder, same.MAC = before.Credentials[i].Folder, before.Credentials[i].MAC
		if !reflect.DeepEqual(same, before.Credentials[i]) {
			t.Fatalf("set_folder changed more than the folder:\n%+v\n%+v", c, before.Credentials[i])
		}
	}
	e.mustAct(setFolder("", "openai"), first.cred, nil, nil)
	if c, _ := e.store.Credential("openai"); c.Folder != "" {
		t.Fatalf("openai folder = %q after a move out", c.Folder)
	}
	_, resp = e.do("GET", "/v1/audit?limit=1", nil)
	if last := resp["records"].([]any)[0].(map[string]any); last["kind"] != admin.KindCredentialSetFolder {
		t.Fatalf("last audit record = %v", last)
	}
	if err := e.store.Snapshot().CheckRecords(e.vault); err != nil {
		t.Fatal(err)
	}
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatal(err)
	}
}

// TestTokenLabelAndCIDRs: token.mint takes an optional label; token.set_label
// and token.set_cidrs change a stored token's label and source CIDRs with one
// tap while unlocked, under mint's checks, and keep the rest of the record,
// its secret hash included. The proxy listener checks the new CIDRs on the
// next request.
func TestTokenLabelAndCIDRs(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)
	ct, _ := vault.SealCredential(vaultKey, "github-main", []byte("ghp_x"))
	e.mustAct(credentialPut("github-main", ct), first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
	for name, label := range map[string]any{"control": "laptop\x07", "101": strings.Repeat("l", 101), "empty": "", "number": 1} {
		a := tokenMint()
		a["label"] = label
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": a})
		wantError(t, "mint label "+name, status, resp, 400, "bad_request")
	}
	unlabeled, _, _ := store.ParseToken(e.mustAct(tokenMint(), first.cred, nil, nil)["token"].(string))
	if tok, _ := e.store.Token(unlabeled); tok.Label != "" {
		t.Fatalf("unlabeled label = %q", tok.Label)
	}
	mint := tokenMint()
	mint["label"] = "Laptop · Claude"
	id, secret, err := store.ParseToken(e.mustAct(mint, first.cred, nil, nil)["token"].(string))
	if err != nil {
		t.Fatal(err)
	}
	minted, _ := e.store.Token(id)
	if minted.Label != "Laptop · Claude" {
		t.Fatalf("minted label = %q", minted.Label)
	}

	setLabel := func(id string, label any) map[string]any {
		return map[string]any{"kind": admin.KindTokenSetLabel, "id": id, "label": label}
	}
	setCIDRs := func(id string, cidrs ...string) map[string]any {
		return map[string]any{"kind": admin.KindTokenSetCIDRs, "id": id, "source_cidrs": cidrs}
	}
	for name, a := range map[string]map[string]any{
		"label control":     setLabel(id, "a\nb"),
		"label 101":         setLabel(id, strings.Repeat("é", 101)),
		"label missing":     {"kind": admin.KindTokenSetLabel, "id": id},
		"label bad id":      setLabel("short", "x"),
		"cidrs none":        setCIDRs(id),
		"cidrs null":        {"kind": admin.KindTokenSetCIDRs, "id": id, "source_cidrs": nil},
		"cidrs not canonic": setCIDRs(id, "203.0.113.9/24"),
		"cidrs garbage":     setCIDRs(id, "laptop"),
		"cidrs extra":       {"kind": admin.KindTokenSetCIDRs, "id": id, "source_cidrs": []string{"10.0.0.0/8"}, "ttl_s": 60},
	} {
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": a})
		wantError(t, name, status, resp, 400, "bad_request")
	}
	status, resp := e.act(setLabel("AAAAAAAAAAA", "x"), first.cred, nil, nil)
	wantError(t, "set_label unknown token", status, resp, 404, "not_found")
	status, resp = e.act(setCIDRs("AAAAAAAAAAA", "10.0.0.0/8"), first.cred, nil, nil)
	wantError(t, "set_cidrs unknown token", status, resp, 404, "not_found")

	resp = e.mustAct(setLabel(id, "Desktop"), first.cred, nil, nil)
	if resp["id"] != id || resp["agent_id"] != "laptop-claude" || resp["label"] != "Desktop" {
		t.Fatalf("set_label response = %v", resp)
	}
	resp = e.mustAct(setCIDRs(id, "198.51.100.0/24", "2001:db8::/32"), first.cred, nil, nil)
	if !reflect.DeepEqual(resp["source_cidrs"], []any{"198.51.100.0/24", "2001:db8::/32"}) {
		t.Fatalf("set_cidrs response = %v", resp)
	}
	changed, _ := e.store.Token(id)
	if changed.Label != "Desktop" || len(changed.SourceCIDRs) != 2 {
		t.Fatalf("stored = %+v", changed)
	}
	same := changed
	same.Label, same.SourceCIDRs, same.MAC = minted.Label, minted.SourceCIDRs, minted.MAC
	if !reflect.DeepEqual(same, minted) {
		t.Fatalf("the edits changed more than label and source CIDRs:\n%+v\n%+v", changed, minted)
	}
	if bytes.Equal(changed.MAC, minted.MAC) || store.CheckTokenMAC(e.vault, changed) != nil {
		t.Fatal("the token's record MAC was not recomputed")
	}
	now := e.clock.Now()
	if changed.Accepts(secret, now, netip.MustParseAddr("203.0.113.9")) || !changed.Accepts(secret, now, netip.MustParseAddr("198.51.100.7")) {
		t.Fatal("the stored token does not take its new source CIDRs")
	}
	e.mustAct(setLabel(id, ""), first.cred, nil, nil)
	_, resp = e.do("GET", "/v1/tokens", nil)
	labels := map[string]any{}
	for _, tok := range resp["tokens"].([]any) {
		tok := tok.(map[string]any)
		labels[tok["id"].(string)] = tok["label"]
	}
	if want := map[string]any{unlabeled: "", id: ""}; !reflect.DeepEqual(labels, want) {
		t.Fatalf("GET /v1/tokens labels = %v, want %v", labels, want)
	}
	raw, err := os.ReadFile(filepath.Join(e.dir, store.FileName))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"label"`) {
		t.Fatal("state.json holds an empty label")
	}
	if err := e.store.Snapshot().CheckRecords(e.vault); err != nil {
		t.Fatal(err)
	}
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatal(err)
	}
}

// GET /v1/status reports the port of SCRO_PROXY_PROXY_ADDR, which the setup
// lines print.
func TestStatusProxyPort(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.proxyPort = 8443
	e.open()
	e.setUp()
	if _, resp := e.do("GET", "/v1/status", nil); resp["proxy_port"] != float64(8443) {
		t.Fatalf("status proxy_port = %v, want 8443", resp["proxy_port"])
	}
}

// GET /v1/status reports the proxy CA's subject hash, which names it in the
// agent machine's SSL_CERT_DIR, "" for none.
func TestStatusCAHash(t *testing.T) {
	t.Parallel()
	for _, want := range []string{"", "a34fd6f2"} {
		e := newEnv(t)
		e.staticCA = true
		e.caHash = want
		e.open()
		e.setUp()
		if _, resp := e.do("GET", "/v1/status", nil); resp["ca_hash"] != want {
			t.Fatalf("status ca_hash = %v, want %q", resp["ca_hash"], want)
		}
	}
}

// GET /v1/status reports the setup lines' NO_PROXY entries, [] for none.
func TestStatusNoProxy(t *testing.T) {
	t.Parallel()
	for _, want := range [][]string{nil, {"localhost", "::1", "10.0.0.0/8"}} {
		e := newEnv(t)
		e.noProxy = want
		e.open()
		e.setUp()
		_, resp := e.do("GET", "/v1/status", nil)
		got, ok := resp["no_proxy"].([]any)
		if !ok || len(got) != len(want) {
			t.Fatalf("status no_proxy = %v, want %v", resp["no_proxy"], want)
		}
		for i, w := range want {
			if got[i] != w {
				t.Errorf("status no_proxy[%d] = %v, want %s", i, got[i], w)
			}
		}
	}
}

// TestTokenAlerts: token.mint and token.replace take expiry alerts, absent
// for none; token.set_alerts replaces a stored token's alerts with one tap
// while unlocked and keeps the rest of the record; GET /v1/tokens serves them,
// [] for none, and renewal keeps them (C179).
func TestTokenAlerts(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	setAlerts := func(id string, alerts any) map[string]any {
		return map[string]any{"kind": admin.KindTokenSetAlerts, "id": id, "alerts_s": alerts}
	}
	status, resp := e.act(setAlerts("AAAAAAAAAAA", []int64{3600}), first.cred, nil, nil)
	wantError(t, "set_alerts while locked", status, resp, 409, "vault_locked")
	e.unlock(first, 3600)
	ct, _ := vault.SealCredential(vaultKey, "github-main", []byte("ghp_x"))
	e.mustAct(credentialPut("github-main", ct), first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
	maxTTL := int64(admin.DefaultMaxTokenTTL / time.Second)
	for name, alerts := range map[string]any{
		"empty": []int64{}, "shortest first": []int64{3600, 86400}, "twice": []int64{3600, 3600}, "under 5 minutes": []int64{299},
		"five": []int64{5000, 4000, 3000, 2000, 1000}, "over the longest lifetime": []int64{maxTTL + 1}, "text": "1d",
	} {
		a := tokenMint()
		a["alerts_s"] = alerts
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": a})
		wantError(t, "mint alerts "+name, status, resp, 400, "bad_request")
	}
	plain := e.mustAct(tokenMint(), first.cred, nil, nil)["id"].(string)
	mint := tokenMint()
	mint["alerts_s"] = []int64{86400, 14400}
	id := e.mustAct(mint, first.cred, nil, nil)["id"].(string)
	minted, _ := e.store.Token(id)
	if !reflect.DeepEqual(minted.Alerts, []int64{86400, 14400}) {
		t.Fatalf("minted alerts = %v", minted.Alerts)
	}
	replace := tokenReplace(plain)
	replace["alerts_s"] = []int64{maxTTL}
	replaced := e.mustAct(replace, first.cred, nil, nil)["id"].(string)
	if tok, _ := e.store.Token(replaced); !reflect.DeepEqual(tok.Alerts, []int64{maxTTL}) {
		t.Fatalf("replaced alerts = %v", tok.Alerts)
	}

	for name, a := range map[string]map[string]any{
		"missing":   {"kind": admin.KindTokenSetAlerts, "id": id},
		"null":      setAlerts(id, nil),
		"unsorted":  setAlerts(id, []int64{300, 600}),
		"bad id":    setAlerts("short", []int64{3600}),
		"too early": setAlerts(id, []int64{maxTTL + 1}),
		"extra":     {"kind": admin.KindTokenSetAlerts, "id": id, "alerts_s": []int64{3600}, "label": "x"},
	} {
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": a})
		wantError(t, "set_alerts "+name, status, resp, 400, "bad_request")
	}
	status, resp = e.act(setAlerts("AAAAAAAAAAA", []int64{3600}), first.cred, nil, nil)
	wantError(t, "set_alerts unknown token", status, resp, 404, "not_found")

	resp = e.mustAct(setAlerts(id, []int64{3600}), first.cred, nil, nil)
	if resp["id"] != id || resp["agent_id"] != "laptop-claude" || !reflect.DeepEqual(resp["alerts_s"], []any{float64(3600)}) {
		t.Fatalf("set_alerts response = %v", resp)
	}
	changed, _ := e.store.Token(id)
	same := changed
	same.Alerts, same.MAC = minted.Alerts, minted.MAC
	if !reflect.DeepEqual(same, minted) || bytes.Equal(changed.MAC, minted.MAC) || store.CheckTokenMAC(e.vault, changed) != nil {
		t.Fatalf("set_alerts changed more than the alerts, or its record MAC is stale:\n%+v\n%+v", changed, minted)
	}
	e.mustAct(tokenRenew(id, 7200), first.cred, nil, nil)
	if renewed, _ := e.store.Token(id); !reflect.DeepEqual(renewed.Alerts, []int64{3600}) {
		t.Fatalf("renewal changed the alerts: %v", renewed.Alerts)
	}
	e.mustAct(setAlerts(id, []int64{}), first.cred, nil, nil)
	_, resp = e.do("GET", "/v1/tokens", nil)
	alerts := map[string]any{}
	for _, tok := range resp["tokens"].([]any) {
		tok := tok.(map[string]any)
		alerts[tok["id"].(string)] = tok["alerts_s"]
	}
	if want := map[string]any{id: []any{}, replaced: []any{float64(maxTTL)}}; !reflect.DeepEqual(alerts, want) {
		t.Fatalf("GET /v1/tokens alerts = %v, want %v", alerts, want)
	}
	raw, err := os.ReadFile(filepath.Join(e.dir, store.FileName))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(raw), `"alerts_s"`) != 1 {
		t.Fatal("state.json holds empty alerts, or lost the replaced token's")
	}
	if err := e.store.Snapshot().CheckRecords(e.vault); err != nil {
		t.Fatal(err)
	}
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatal(err)
	}
}
