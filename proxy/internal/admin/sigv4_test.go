package admin_test

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// The example key pair of AWS's IAM documentation, never a real key.
const (
	awsKeyID  = "AKIAIOSFODNN7EXAMPLE"
	awsSecret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
)

// awsPut is a credential.put for an AWS credential on two table hosts, signed
// with sigv4 and carrying gate aws (docs/design/aws-proxy.md §6).
func awsPut(id string, ciphertext []byte) map[string]any {
	sum := sha256.Sum256(ciphertext)
	runtime, iam := "bedrock-runtime.us-east-1.amazonaws.com", "iam.amazonaws.com"
	return map[string]any{
		"kind":              admin.KindCredentialPut,
		"id":                id,
		"ciphertext_sha256": hex.EncodeToString(sum[:]),
		"allow": []allowlist.Rule{
			{Host: runtime, Methods: []string{"*"}, Path: "/**"},
			{Host: iam, Methods: []string{"POST"}, Path: "/"},
		},
		"deny":   []allowlist.Rule{{Host: runtime, Methods: []string{"*"}, Path: "/model/*/invoke-with-bidirectional-stream"}},
		"inject": []store.Injection{{Host: runtime, Scheme: store.SchemeSigV4}, {Host: iam, Scheme: store.SchemeSigV4}},
		"gate":   "aws",
		"group":  "",
		"env":    []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"},
	}
}

// TestCredentialPutSigV4: credential.put stores an AWS key pair with sigv4 on
// hosts of the sigv4 host table and gate aws, and refuses a secret that is no
// long-term key pair once it opens, and every injection or gate the table rules out.
func TestCredentialPutSigV4(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 600)
	put := func(id, secret string, edit func(map[string]any)) (int, map[string]any) {
		ct, err := vault.SealCredential(vaultKey, id, []byte(secret))
		if err != nil {
			t.Fatal(err)
		}
		a := awsPut(id, ct)
		if edit != nil {
			edit(a)
		}
		return e.act(a, first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
	}

	for name, secret := range map[string]string{
		"temporary ASIA key": "ASIAIOSFODNN7EXAMPLE:" + awsSecret,
		"no ':'":             awsKeyID + awsSecret,
		"key id too short":   "AKIA12345:" + awsSecret,
		"empty secret key":   awsKeyID + ":",
		"space in the key":   awsKeyID + ":wJalr XUtn",
		"a bearer token":     "ghp_generated",
	} {
		status, resp := put("aws-main", secret, nil)
		wantError(t, name, status, resp, 400, "bad_request")
		msg, _ := resp["message"].(string)
		if !strings.Contains(msg, "not an AWS key pair sigv4 can sign with") {
			t.Errorf("%s: message %q", name, msg)
		}
	}
	if status, resp := put("aws-main", "ASIAIOSFODNN7EXAMPLE:"+awsSecret, nil); status != 400 || !strings.Contains(resp["message"].(string), "ASIA") {
		t.Errorf("ASIA refusal does not say why: %v", resp)
	}

	for name, edit := range map[string]func(a map[string]any){
		"no gate": func(a map[string]any) { a["gate"] = "" },
		"bearer on a table host": func(a map[string]any) {
			a["inject"] = []store.Injection{{Host: "bedrock-runtime.us-east-1.amazonaws.com", Scheme: store.SchemeBearer}, {Host: "iam.amazonaws.com", Scheme: store.SchemeSigV4}}
		},
		"sigv4 with a name": func(a map[string]any) {
			a["inject"] = []store.Injection{{Host: "bedrock-runtime.us-east-1.amazonaws.com", Scheme: store.SchemeSigV4, Name: "x"}, {Host: "iam.amazonaws.com", Scheme: store.SchemeSigV4}}
		},
		"sigv4 on a FIPS host": func(a map[string]any) {
			fips := "bedrock-runtime-fips.us-east-1.amazonaws.com"
			a["allow"] = []allowlist.Rule{{Host: fips, Methods: []string{"*"}, Path: "/**"}}
			a["deny"] = []allowlist.Rule{}
			a["inject"] = []store.Injection{{Host: fips, Scheme: store.SchemeSigV4}}
		},
		"gate aws off the table": func(a map[string]any) {
			a["allow"] = []allowlist.Rule{{Host: "api.example.com", Methods: []string{"*"}, Path: "/**"}}
			a["deny"] = []allowlist.Rule{}
			a["inject"] = []store.Injection{{Host: "api.example.com", Scheme: store.SchemeBearer}}
		},
	} {
		a := awsPut("aws-main", []byte("x"))
		edit(a)
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": a})
		wantError(t, name, status, resp, 400, "bad_request")
	}
	if n := len(e.store.Snapshot().Credentials); n != 0 {
		t.Fatalf("%d refused puts were stored", n)
	}

	pair := awsKeyID + ":" + awsSecret
	if status, resp := put("aws-main", pair, nil); status != 200 {
		t.Fatalf("put: %d %v", status, resp)
	}
	creds := e.store.Snapshot().Credentials
	if len(creds) != 1 || creds[0].Gate != "aws" || creds[0].Inject[0].Scheme != store.SchemeSigV4 {
		t.Fatalf("stored %+v", creds)
	}
	for _, out := range append(e.responses, e.logs.String()) {
		if strings.Contains(out, awsKeyID) || strings.Contains(out, awsSecret) {
			t.Fatalf("a response or the log names the key pair: %s", out)
		}
	}
}

// awsPreset is the preset aws filled for us-east-1 and one bucket, as the
// vault page fills it.
func awsPreset() presets.Preset {
	return presets.AWS().Fill(map[string][]string{presets.RegionParam: {"us-east-1"}, presets.BucketParam: {"my-bucket"}}, nil)
}

// TestCredentialPutManyAWS: credential.put_many takes a new credential from
// the preset aws (C31, amending C11), checks its secret as credential.put
// does once it opens, and still never replaces one that carries a gate.
func TestCredentialPutManyAWS(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 600)
	pair := awsKeyID + ":" + awsSecret

	// A temporary key is refused once it opens, and nothing is stored.
	action, extra := putMany(presetItem(t, vaultKey, "aws", awsPreset(), "ASIAIOSFODNN7EXAMPLE:"+awsSecret, false))
	status, resp := e.act(action, first.cred, nil, extra)
	wantError(t, "an ASIA key", status, resp, 400, "bad_request")
	if msg, _ := resp["message"].(string); !strings.HasPrefix(msg, "credentials[0]: ") || !strings.Contains(msg, "ASIA") {
		t.Fatalf("ASIA refusal = %q", msg)
	}

	action, extra = putMany(
		presetItem(t, vaultKey, "aws", awsPreset(), pair, false),
		presetItem(t, vaultKey, "openai", presets.OpenAI(), "sk-proj-bulk", false),
	)
	e.mustAct(action, first.cred, nil, extra)
	c, ok := e.store.Credential("aws")
	if !ok || c.Gate != "aws" || len(c.Inject) != len(awsPreset().Inject) || c.Inject[0].Scheme != store.SchemeSigV4 {
		t.Fatalf("stored = %+v", c)
	}
	if got := string(must(store.OpenCredential(e.vault, c))); got != pair {
		t.Fatal("the stored secret is not the joined key pair")
	}

	// Never as a replacement: not of the stored credential with gate aws,
	// nor of one with no gate. credential.put replaces it.
	for name, id := range map[string]string{"the stored aws credential": "aws", "a credential with no gate": "openai"} {
		action, _ = putMany(presetItem(t, vaultKey, id, awsPreset(), pair, true))
		status, resp = e.do("POST", "/v1/challenges", map[string]any{"action": action})
		wantError(t, name, status, resp, 400, "bad_request")
		if msg, _ := resp["message"].(string); !strings.Contains(msg, "only as a new one (C31)") {
			t.Fatalf("%s: message %q", name, msg)
		}
	}
	for name, edit := range map[string]func(map[string]any){
		"no gate":     func(f map[string]any) { f["gate"] = "" },
		"gate github": func(f map[string]any) { f["gate"] = "github" },
		"a GitHub host": func(f map[string]any) {
			f["allow"] = append(f["allow"].([]allowlist.Rule), allowlist.Rule{Host: "github.com", Methods: []string{"GET"}, Path: "/*/*/info/refs"})
		},
		"bearer on a host": func(f map[string]any) {
			f["inject"] = append([]store.Injection{{Host: "iam.amazonaws.com", Scheme: store.SchemeBearer}}, f["inject"].([]store.Injection)[1:]...)
		},
	} {
		item := presetItem(t, vaultKey, "aws-2", awsPreset(), pair, false)
		item.fields["inject"] = slices.Clone(item.fields["inject"].([]store.Injection))
		edit(item.fields)
		action, _ = putMany(item)
		status, resp = e.do("POST", "/v1/challenges", map[string]any{"action": action})
		wantError(t, name, status, resp, 400, "bad_request")
	}
	if n := len(e.store.Snapshot().Credentials); n != 2 {
		t.Fatalf("%d credentials stored, want 2", n)
	}
}

// TestPutRefusesReservedBuckets: credential.put and each credential.put_many
// item refuse a bucket host whose bucket ends with a suffix S3 reserves for
// another kind of resource (docs/design/aws-proxy.md §5).
func TestPutRefusesReservedBuckets(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for _, bucket := range []string{"photos-s3alias", "photos--ol-s3", "photos--x-s3", "photos--table-s3"} {
		for _, host := range []string{bucket + ".s3.amazonaws.com", bucket + ".s3.eu-west-1.amazonaws.com"} {
			a := awsPut("aws-main", []byte("x"))
			a["allow"] = append(a["allow"].([]allowlist.Rule), allowlist.Rule{Host: host, Methods: []string{"*"}, Path: "/**"})
			a["inject"] = append(a["inject"].([]store.Injection), store.Injection{Host: host, Scheme: store.SchemeSigV4})
			status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": a})
			wantError(t, host, status, resp, 400, "bad_request")
			if msg, _ := resp["message"].(string); !strings.Contains(msg, "reserves for another kind of resource") {
				t.Errorf("%s: message %q", host, msg)
			}
			item := awsPut("aws-main", []byte("x"))
			delete(item, "kind")
			item["allow"], item["inject"], item["replaces"] = a["allow"], a["inject"], false
			status, resp = e.do("POST", "/v1/challenges", map[string]any{"action": map[string]any{"kind": admin.KindCredentialPutMany, "credentials": []map[string]any{item}}})
			wantError(t, "put_many "+host, status, resp, 400, "bad_request")
		}
	}
	// A bucket that only holds a suffix elsewhere passes.
	a := awsPut("aws-main", []byte("x"))
	host := "s3alias-photos.s3.amazonaws.com"
	a["allow"] = append(a["allow"].([]allowlist.Rule), allowlist.Rule{Host: host, Methods: []string{"*"}, Path: "/**"})
	a["inject"] = append(a["inject"].([]store.Injection), store.Injection{Host: host, Scheme: store.SchemeSigV4})
	if status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": a}); status != 200 {
		t.Fatalf("%s: %d %v", host, status, resp)
	}
}
