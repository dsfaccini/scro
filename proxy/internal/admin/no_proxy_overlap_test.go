package admin_test

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/keybox"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/proxy"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

func TestReleaseAssetsNoProxyCredentialBoundary(t *testing.T) {
	t.Parallel()

	overlappingHosts := []string{
		presets.ReleaseAssetsHost,
		presets.ReleaseAssetsHost + ":8443",
		"sub." + presets.ReleaseAssetsHost,
		"a.b." + presets.ReleaseAssetsHost + ":443",
	}

	t.Run("CheckCustomOffer rejects overlapping hosts and accepts sibling hosts", func(t *testing.T) {
		for _, host := range overlappingHosts {
			err := admin.CheckCustomOffer(keybox.Offer{
				Preset: presets.Custom,
				Hosts:  []string{host},
				Allow:  []allowlist.Rule{{Host: host, Methods: []string{"GET"}, Path: "/**"}},
				Deny:   []allowlist.Rule{},
				Inject: []store.Injection{{Host: host, Scheme: store.SchemeBearer}},
				Env:    []string{"CUSTOM_TOKEN"},
			})
			if err == nil || !strings.Contains(err.Error(), presets.ReleaseAssetsHost) {
				t.Errorf("CheckCustomOffer(%s) = %v, want error naming %s", host, err, presets.ReleaseAssetsHost)
			}
		}
		for _, host := range []string{"objects.githubusercontent.com", "evilrelease-assets.githubusercontent.com", "githubusercontent.com"} {
			err := admin.CheckCustomOffer(keybox.Offer{
				Preset: presets.Custom,
				Hosts:  []string{host},
				Allow:  []allowlist.Rule{{Host: host, Methods: []string{"GET"}, Path: "/**"}},
				Deny:   []allowlist.Rule{},
				Inject: []store.Injection{{Host: host, Scheme: store.SchemeBearer}},
				Env:    []string{"CUSTOM_TOKEN"},
			})
			if err != nil {
				t.Errorf("CheckCustomOffer(%s) = %v, want nil", host, err)
			}
		}
	})

	t.Run("credential.put, credential.put_many, credential.add and credential.set_rules reject overlapping hosts", func(t *testing.T) {
		e := newEnv(t)
		first, vaultKey := e.setUp()
		e.unlock(first, 3600)

		// Store a valid custom credential first so we can test later rule edits.
		ct, _ := vault.SealCredential(vaultKey, "custom-api", []byte("secret-value"))
		sum := sha256.Sum256(ct)
		validPut := map[string]any{
			"kind":              admin.KindCredentialPut,
			"id":                "custom-api",
			"ciphertext_sha256": hex.EncodeToString(sum[:]),
			"allow":             []allowlist.Rule{{Host: "api.example.com", Methods: []string{"GET"}, Path: "/**"}},
			"deny":              []allowlist.Rule{},
			"inject":            []store.Injection{{Host: "api.example.com", Scheme: store.SchemeBearer}},
			"gate":              "",
			"group":             "",
			"env":               []string{"CUSTOM_API_KEY"},
		}
		e.mustAct(validPut, first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})

		for _, host := range overlappingHosts {
			ct2, _ := vault.SealCredential(vaultKey, "overlap-cred", []byte("secret-value"))
			sum2 := sha256.Sum256(ct2)
			allowRule := []allowlist.Rule{{Host: host, Methods: []string{"GET"}, Path: "/**"}}
			inject := []store.Injection{{Host: host, Scheme: store.SchemeBearer}}

			putAction := map[string]any{
				"kind":              admin.KindCredentialPut,
				"id":                "overlap-cred",
				"ciphertext_sha256": hex.EncodeToString(sum2[:]),
				"allow":             allowRule,
				"deny":              []allowlist.Rule{},
				"inject":            inject,
				"gate":              "",
				"group":             "",
				"env":               []string{"OVERLAP_TOKEN"},
			}
			status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": putAction})
			wantError(t, "credential.put "+host, status, resp, 400, "bad_request")

			// Deny rule alone targeting the host is also refused.
			denyPut := map[string]any{
				"kind":              admin.KindCredentialPut,
				"id":                "overlap-cred",
				"ciphertext_sha256": hex.EncodeToString(sum2[:]),
				"allow":             []allowlist.Rule{{Host: "api.example.com", Methods: []string{"GET"}, Path: "/**"}},
				"deny":              allowRule,
				"inject":            []store.Injection{{Host: "api.example.com", Scheme: store.SchemeBearer}},
				"gate":              "",
				"group":             "",
				"env":               []string{"OVERLAP_TOKEN"},
			}
			status, resp = e.do("POST", "/v1/challenges", map[string]any{"action": denyPut})
			wantError(t, "credential.put deny "+host, status, resp, 400, "bad_request")

			// credential.put_many
			putMany := map[string]any{
				"kind": admin.KindCredentialPutMany,
				"credentials": []map[string]any{{
					"id":                "overlap-cred",
					"ciphertext_sha256": hex.EncodeToString(sum2[:]),
					"allow":             allowRule,
					"deny":              []allowlist.Rule{},
					"inject":            inject,
					"gate":              "",
					"group":             "",
					"env":               []string{"OVERLAP_TOKEN"},
					"replaces":          false,
				}},
			}
			status, resp = e.do("POST", "/v1/challenges", map[string]any{"action": putMany})
			wantError(t, "credential.put_many "+host, status, resp, 400, "bad_request")

			// credential.add
			addAction := map[string]any{
				"kind":          admin.KindCredentialAdd,
				"id":            "overlap-cred",
				"sealed_sha256": hex.EncodeToString(sum2[:]),
				"allow":         allowRule,
				"deny":          []allowlist.Rule{},
				"inject":        inject,
				"gate":          "",
				"group":         "",
				"env":           []string{"OVERLAP_TOKEN"},
			}
			status, resp = e.do("POST", "/v1/challenges", map[string]any{"action": addAction})
			wantError(t, "credential.add "+host, status, resp, 400, "bad_request")

			// credential.set_rules later changing an existing custom credential to overlap
			editRules := map[string]any{
				"kind":   admin.KindCredentialSetRules,
				"id":     "custom-api",
				"allow":  allowRule,
				"deny":   []allowlist.Rule{},
				"inject": inject,
			}
			status, resp = e.do("POST", "/v1/challenges", map[string]any{"action": editRules})
			wantError(t, "credential.set_rules "+host, status, resp, 400, "bad_request")

			// ask-only rule overlapping release-assets host
			editAsk := map[string]any{
				"kind":   admin.KindCredentialSetRules,
				"id":     "custom-api",
				"allow":  []allowlist.Rule{},
				"ask":    allowRule,
				"deny":   []allowlist.Rule{},
				"inject": inject,
			}
			status, resp = e.do("POST", "/v1/challenges", map[string]any{"action": editAsk})
			wantError(t, "credential.set_rules ask "+host, status, resp, 400, "bad_request")
		}
	})

	t.Run("legacy stored overlapping credential removes release-assets from status no_proxy and cannot be assigned to tokens", func(t *testing.T) {
		e := newEnv(t)
		e.noProxy = proxy.NoProxy()
		e.open()
		first, vaultKey := e.setUp()
		e.unlock(first, 3600)

		// Before any legacy credential exists, GET /v1/status includes release-assets.githubusercontent.com.
		_, stResp := e.do("GET", "/v1/status", nil)
		gotNoProxy := stResp["no_proxy"].([]any)
		if !slices.ContainsFunc(gotNoProxy, func(v any) bool { return v == presets.ReleaseAssetsHost }) {
			t.Fatalf("status no_proxy = %v, want %s", gotNoProxy, presets.ReleaseAssetsHost)
		}

		// Simulate a credential stored before the NO_PROXY overlap check existed.
		ct, _ := vault.SealCredential(vaultKey, "legacy-release", []byte("legacy-secret"))
		legacy := store.Credential{
			ID:         "legacy-release",
			Ciphertext: ct,
			Allow:      []allowlist.Rule{{Host: "sub." + presets.ReleaseAssetsHost, Methods: []string{"GET"}, Path: "/**"}},
			Deny:       []allowlist.Rule{},
			Inject:     []store.Injection{{Host: "sub." + presets.ReleaseAssetsHost, Scheme: store.SchemeBearer}},
			Env:        []string{"LEGACY_TOKEN"},
			UpdatedAt:  e.clock.now,
		}
		msg, err := legacy.MACMessage()
		if err != nil {
			t.Fatal(err)
		}
		mac, err := e.vault.RecordMAC(msg)
		if err != nil {
			t.Fatal(err)
		}
		legacy.MAC = mac
		if err := e.store.Update(func(st *store.State) error {
			st.Credentials = append(st.Credentials, legacy)
			return st.Seal(e.vault)
		}); err != nil {
			t.Fatal(err)
		}

		// GET /v1/status now omits release-assets.githubusercontent.com.
		_, stResp = e.do("GET", "/v1/status", nil)
		gotNoProxy = stResp["no_proxy"].([]any)
		if slices.ContainsFunc(gotNoProxy, func(v any) bool { return v == presets.ReleaseAssetsHost }) {
			t.Fatalf("status no_proxy = %v, want %s omitted with legacy overlapping credential", gotNoProxy, presets.ReleaseAssetsHost)
		}

		// token.mint refuses assigning the legacy overlapping credential at the challenge already.
		mint := map[string]any{
			"kind":         admin.KindTokenMint,
			"agent_id":     "laptop",
			"credentials":  []string{"legacy-release"},
			"ttl_s":        int64(3600),
			"source_cidrs": []string{"127.0.0.1/32"},
		}
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": mint})
		wantError(t, "token.mint legacy overlap", status, resp, 400, "bad_request")

		// jwt_trust.put also refuses assigning the legacy overlapping credential at the challenge.
		jwtPut := map[string]any{
			"kind":         admin.KindJWTTrustPut,
			"id":           "ci-trust",
			"label":        "CI",
			"agent_id":     "ci-job",
			"issuer":       "https://token.actions.githubusercontent.com",
			"jwks_url":     "https://token.actions.githubusercontent.com/.well-known/jwks",
			"audience":     "scro",
			"match_claims": map[string][]string{"repository": {"acme/tool"}},
			"credentials":  []string{"legacy-release"},
			"max_ttl_s":    int64(900),
		}
		status, resp = e.do("POST", "/v1/challenges", map[string]any{"action": jwtPut})
		wantError(t, "jwt_trust.put legacy overlap", status, resp, 400, "bad_request")

		// Mint a clean token, then verify token.set_credentials and credential.set_tokens refuse adding legacy-release.
		cleanMint := map[string]any{
			"kind":         admin.KindTokenMint,
			"agent_id":     "laptop",
			"credentials":  []string{},
			"ttl_s":        int64(3600),
			"source_cidrs": []string{"127.0.0.1/32"},
		}
		minted := e.mustAct(cleanMint, first.cred, nil, nil)
		tokID := minted["id"].(string)

		setCreds := map[string]any{
			"kind":        admin.KindTokenSetCredentials,
			"id":          tokID,
			"credentials": []string{"legacy-release"},
		}
		status, resp = e.do("POST", "/v1/challenges", map[string]any{"action": setCreds})
		wantError(t, "token.set_credentials legacy overlap", status, resp, 400, "bad_request")

		tok, ok := e.store.Token(tokID)
		if !ok {
			t.Fatal("minted token not found")
		}
		stamp, err := tok.Stamp(e.clock.now)
		if err != nil {
			t.Fatal(err)
		}
		setToks := map[string]any{
			"kind": admin.KindCredentialSetTokens,
			"id":   "legacy-release",
			"add":  []map[string]string{{"id": tokID, "stamp": stamp}},
		}
		status, resp = e.do("POST", "/v1/challenges", map[string]any{"action": setToks})
		wantError(t, "credential.set_tokens legacy overlap", status, resp, 400, "bad_request")
	})
}
