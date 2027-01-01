package admin

import (
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/keybox"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

func TestJWTPlaceholderEligibilityMatrixAcrossEntryPoints(t *testing.T) {
	t.Parallel()
	jwtPH, err := store.FormatJWTPlaceholder("scro-matrix")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name      string
		gate      string
		allow     []allowlist.Rule
		inject    []store.Injection
		fields    []store.Field
		env       []string
		wantAllow bool
		// customOK controls whether CheckCustomOffer is expected to allow when
		// wantAllow is true (some preset-gated hosts are refused by CheckCustomOffer
		// regardless of placeholder format).
		customOK bool
	}{
		{
			name:      "custom bearer host",
			allow:     []allowlist.Rule{{Host: "api.example.com", Methods: []string{"GET"}, Path: "/**"}},
			inject:    []store.Injection{{Host: "api.example.com", Scheme: store.SchemeBearer}},
			env:       []string{"EXAMPLE_API_KEY"},
			wantAllow: true,
			customOK:  true,
		},
		{
			name:      "custom fields credential",
			allow:     []allowlist.Rule{{Host: "api.example.com", Methods: []string{"GET"}, Path: "/**"}},
			inject:    []store.Injection{{Host: "api.example.com", Scheme: store.SchemeFields, Place: []store.Placement{{In: store.PlaceHeader, Name: "X-Key", Value: "{app_key}"}}}},
			fields:    []store.Field{{Name: "app_key", Kind: store.FieldSecret, Env: "EXAMPLE_APP_KEY"}},
			env:       []string{"EXAMPLE_APP_KEY"},
			wantAllow: true,
			customOK:  true,
		},
		{
			name:      "pydantic-ai-gateway single region US",
			allow:     []allowlist.Rule{{Host: "gateway-us.pydantic.dev", Methods: []string{"POST"}, Path: "/proxy/**"}},
			inject:    []store.Injection{{Host: "gateway-us.pydantic.dev", Scheme: store.SchemeBearer}},
			env:       []string{"PYDANTIC_AI_GATEWAY_API_KEY"},
			wantAllow: false,
		},
		{
			name:      "pydantic-ai-gateway staging",
			allow:     []allowlist.Rule{{Host: "gateway.pydantic.info", Methods: []string{"POST"}, Path: "/proxy/**"}},
			inject:    []store.Injection{{Host: "gateway.pydantic.info", Scheme: store.SchemeBearer}},
			env:       []string{"PYDANTIC_AI_GATEWAY_API_KEY"},
			wantAllow: false,
		},
		{
			name: "pydantic-ai-gateway multi region",
			allow: []allowlist.Rule{
				{Host: "gateway-us.pydantic.dev", Methods: []string{"POST"}, Path: "/proxy/**"},
				{Host: "gateway-eu.pydantic.dev", Methods: []string{"POST"}, Path: "/proxy/**"},
			},
			inject: []store.Injection{
				{Host: "gateway-us.pydantic.dev", Scheme: store.SchemeBearer},
				{Host: "gateway-eu.pydantic.dev", Scheme: store.SchemeBearer},
			},
			env:       []string{"PYDANTIC_AI_GATEWAY_API_KEY"},
			wantAllow: false,
		},
		{
			name:      "pydantic-ai-gateway with explicit port 443",
			allow:     []allowlist.Rule{{Host: "gateway-eu.pydantic.dev:443", Methods: []string{"POST"}, Path: "/proxy/**"}},
			inject:    []store.Injection{{Host: "gateway-eu.pydantic.dev:443", Scheme: store.SchemeBearer}},
			env:       []string{"PYDANTIC_AI_GATEWAY_API_KEY"},
			wantAllow: false,
		},
		{
			name:      "aws gate and sigv4 scheme",
			gate:      "aws",
			allow:     []allowlist.Rule{{Host: "s3.us-east-1.amazonaws.com", Methods: []string{"GET"}, Path: "/**"}},
			inject:    []store.Injection{{Host: "s3.us-east-1.amazonaws.com", Scheme: store.SchemeSigV4}},
			env:       []string{"AWS_ACCESS_KEY_ID"},
			wantAllow: false,
		},
		{
			name:      "slack gate",
			gate:      "slack",
			allow:     []allowlist.Rule{{Host: "slack.com", Methods: []string{"POST"}, Path: "/api/**"}},
			inject:    []store.Injection{{Host: "slack.com", Scheme: store.SchemeBearer}},
			env:       []string{"SLACK_BOT_TOKEN"},
			wantAllow: false,
		},
		{
			name:      "mcp gate",
			gate:      "mcp",
			allow:     []allowlist.Rule{{Host: "mcp.example.com", Methods: []string{"POST"}, Path: "/mcp"}},
			inject:    []store.Injection{{Host: "mcp.example.com", Scheme: store.SchemeBearer}},
			env:       []string{"MCP_TOKEN"},
			wantAllow: false,
		},
	}

	hash := strings.Repeat("a", 64)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hosts := make([]string, 0, len(tc.allow))
			for _, r := range tc.allow {
				hosts = append(hosts, r.Host)
			}
			// 1. CheckCustomOffer
			offerPreset := presets.Custom
			if tc.gate == "mcp" {
				offerPreset = "mcp"
			}
			offerErr := CheckCustomOffer(keybox.Offer{
				Preset:            offerPreset,
				Hosts:             hosts,
				Allow:             tc.allow,
				Deny:              []allowlist.Rule{},
				Inject:            tc.inject,
				Env:               tc.env,
				Fields:            tc.fields,
				PlaceholderFormat: store.PlaceholderFormatJWT,
			})
			if tc.wantAllow && tc.customOK && offerErr != nil {
				t.Errorf("CheckCustomOffer rejected compatible JWT case: %v", offerErr)
			}
			if !tc.wantAllow && offerErr == nil {
				t.Errorf("CheckCustomOffer accepted incompatible JWT case")
			}

			// 2. credential.put check
			cf := credentialFields{
				ID:               "cred-1",
				CiphertextSHA256: hash,
				Allow:            tc.allow,
				Deny:             []allowlist.Rule{},
				Inject:           tc.inject,
				Gate:             tc.gate,
				Env:              tc.env,
				Placeholder:      jwtPH,
				Fields:           tc.fields,
			}
			putErr := cf.check()
			if tc.wantAllow && putErr != nil {
				t.Errorf("credentialFields.check rejected compatible JWT case: %v", putErr)
			}
			if !tc.wantAllow && putErr == nil {
				t.Errorf("credentialFields.check accepted incompatible JWT case")
			}

			// 3. credential.set_rules check (retargeting an existing JWT credential)
			st := store.State{
				Credentials: []store.Credential{{
					ID:          "cred-1",
					Allow:       []allowlist.Rule{{Host: "api.example.com", Methods: []string{"GET"}, Path: "/**"}},
					Deny:        []allowlist.Rule{},
					Inject:      []store.Injection{{Host: "api.example.com", Scheme: store.SchemeBearer}},
					Gate:        tc.gate,
					Env:         tc.env,
					Placeholder: jwtPH,
					Fields:      tc.fields,
				}},
			}
			_, rulesErr := setRules(st, &credentialSetRulesAction{
				ID:     "cred-1",
				Allow:  tc.allow,
				Deny:   []allowlist.Rule{},
				Inject: tc.inject,
			})
			if tc.wantAllow && rulesErr != nil {
				t.Errorf("setRules rejected compatible JWT case: %v", rulesErr)
			}
			if !tc.wantAllow && rulesErr == nil {
				t.Errorf("setRules accepted incompatible JWT case")
			}
		})
	}
}

func TestCheckAddRefusesOfferFormatMismatch(t *testing.T) {
	t.Parallel()
	stStore, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	box, err := keybox.New(keybox.Options{
		Unlocked: func() bool { return true },
		Now:      time.Now,
		Rand:     rand.Reader,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := &Handler{o: Options{Store: stStore, Keys: box}}

	offerID := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	sealedSum := [32]byte{1, 2, 3}
	if _, err := box.Send(keybox.Offer{
		ID:                offerID,
		Preset:            "openai",
		For:               []string{"buildbox"},
		Env:               []string{"OPENAI_API_KEY"},
		PlaceholderFormat: store.PlaceholderFormatJWT,
		SealedSHA256:      sealedSum,
	}, func([]byte, [32]byte) string { return "CODE1" }); err != nil {
		t.Fatal(err)
	}
	st := stStore.Snapshot()
	plainAction := &credentialAddAction{
		addFields: addFields{
			ID:           "openai-plain",
			SealedSHA256: hex.EncodeToString(sealedSum[:]),
			Allow:        presets.OpenAI().Allow,
			Deny:         presets.OpenAI().Deny,
			Inject:       presets.OpenAI().Inject,
			Env:          []string{"OPENAI_API_KEY"},
			Placeholder:  "scro-openai-plain",
		},
		Offer: offerID,
	}
	if _, err := h.checkAdd(st, plainAction); err == nil {
		t.Fatal("checkAdd accepted non-JWT placeholder for jwt offer")
	}
	jwtPH, err := store.FormatJWTPlaceholder("scro-openai-jwt")
	if err != nil {
		t.Fatal(err)
	}
	jwtAction := *plainAction
	jwtAction.ID = "openai-jwt"
	jwtAction.Placeholder = jwtPH
	if _, err := h.checkAdd(st, &jwtAction); err != nil {
		t.Fatalf("checkAdd rejected matching JWT placeholder for jwt offer: %v", err)
	}
}

func TestCheckReplaceAddOfferRefusesFormatMismatch(t *testing.T) {
	t.Parallel()
	stStore, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := stStore.Update(func(st *store.State) error {
		st.VaultCheck = []byte{9}
		st.Passkeys = []store.Passkey{{
			CredentialID:    []byte{1},
			Name:            "pk",
			PublicKey:       []byte{1},
			Alg:             -7,
			PRFSalt:         []byte{2},
			WrappedVaultKey: []byte{3},
			MAC:             make([]byte, 32),
		}}
		st.StateSeq = 2
		st.StateMAC = make([]byte, 32)
		st.Credentials = []store.Credential{{
			ID:          "openai-plain",
			Ciphertext:  []byte("ct"),
			Allow:       presets.OpenAI().Allow,
			Deny:        presets.OpenAI().Deny,
			Inject:      presets.OpenAI().Inject,
			Env:         []string{"OPENAI_API_KEY"},
			Placeholder: "scro-openai-plain",
			MAC:         make([]byte, 32),
		}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	box, err := keybox.New(keybox.Options{
		Unlocked: func() bool { return true },
		Now:      time.Now,
		Rand:     rand.Reader,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := &Handler{o: Options{Store: stStore, Keys: box}}

	// Add offer with JWT format must not clash-replace a plain credential.
	jwtOfferID := []byte{11, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	sealedSum := [32]byte{4, 5, 6}
	if _, err := box.Send(keybox.Offer{
		ID:                jwtOfferID,
		Preset:            "openai",
		For:               []string{"buildbox"},
		Env:               []string{"OPENAI_API_KEY"},
		PlaceholderFormat: store.PlaceholderFormatJWT,
		SealedSHA256:      sealedSum,
	}, func([]byte, [32]byte) string { return "CODE2" }); err != nil {
		t.Fatal(err)
	}
	st := stStore.Snapshot()
	if _, _, err := h.checkReplace(st, &credentialReplaceAction{ID: "openai-plain", SealedSHA256: hex.EncodeToString(sealedSum[:]), Offer: jwtOfferID}); err == nil {
		t.Fatal("checkReplace allowed jwt add-offer to replace plain credential")
	}

	// Add offer with default format may clash-replace a plain credential.
	plainOfferID := []byte{12, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	if _, err := box.Send(keybox.Offer{
		ID:                plainOfferID,
		Preset:            "openai",
		For:               []string{"buildbox"},
		Env:               []string{"OPENAI_API_KEY"},
		PlaceholderFormat: store.PlaceholderFormatDefault,
		SealedSHA256:      sealedSum,
	}, func([]byte, [32]byte) string { return "CODE3" }); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.checkReplace(st, &credentialReplaceAction{ID: "openai-plain", SealedSHA256: hex.EncodeToString(sealedSum[:]), Offer: plainOfferID}); err != nil {
		t.Fatalf("checkReplace rejected matching default add-offer: %v", err)
	}

	// Explicit replace offer (o.Replaces != "") preserves the stored placeholder regardless of offer format field.
	repOfferID := []byte{13, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	if _, err := box.Send(keybox.Offer{
		ID:                repOfferID,
		Preset:            "openai",
		Replaces:          "openai-plain",
		PlaceholderFormat: store.PlaceholderFormatJWT,
		SealedSHA256:      sealedSum,
	}, func([]byte, [32]byte) string { return "CODE4" }); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.checkReplace(st, &credentialReplaceAction{ID: "openai-plain", SealedSHA256: hex.EncodeToString(sealedSum[:]), Offer: repOfferID}); err != nil {
		t.Fatalf("checkReplace rejected explicit replace offer: %v", err)
	}
}

func TestCheckAddManyRefusesOfferFormatMismatch(t *testing.T) {
	t.Parallel()
	stStore, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	box, err := keybox.New(keybox.Options{
		Unlocked: func() bool { return true },
		Now:      time.Now,
		Rand:     rand.Reader,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := &Handler{o: Options{Store: stStore, Keys: box}}

	batchID := []byte{21, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	sealedSum := [32]byte{7, 8, 9}
	if _, err := box.Send(keybox.Offer{
		ID:     batchID,
		Preset: keybox.BatchPreset,
		Batch: &keybox.Batch{
			Entries: []keybox.BatchEntry{{
				Offer: keybox.Offer{
					Preset:            "openai",
					For:               []string{"buildbox"},
					Env:               []string{"OPENAI_API_KEY"},
					PlaceholderFormat: store.PlaceholderFormatJWT,
				},
				Value: 0,
				Check: keybox.CheckPassed,
			}},
			Values: []keybox.SealedValue{{SealedSHA256: sealedSum}},
		},
	}, func([]byte, [32]byte) string { return "CODEB" }); err != nil {
		t.Fatal(err)
	}
	st := stStore.Snapshot()
	plainItem := addFields{
		ID:           "openai-plain",
		SealedSHA256: hex.EncodeToString(sealedSum[:]),
		Allow:        presets.OpenAI().Allow,
		Deny:         presets.OpenAI().Deny,
		Inject:       presets.OpenAI().Inject,
		Env:          []string{"OPENAI_API_KEY"},
		Placeholder:  "scro-openai-plain",
	}
	if _, err := h.checkAddMany(st, &credentialAddManyAction{Offer: batchID, Credentials: []addFields{plainItem}}); err == nil {
		t.Fatal("checkAddMany accepted non-JWT placeholder for jwt batch entry")
	}
	jwtPH, err := store.FormatJWTPlaceholder("scro-openai-jwt")
	if err != nil {
		t.Fatal(err)
	}
	jwtItem := plainItem
	jwtItem.ID = "openai-jwt"
	jwtItem.Placeholder = jwtPH
	if _, err := h.checkAddMany(st, &credentialAddManyAction{Offer: batchID, Credentials: []addFields{jwtItem}}); err != nil {
		t.Fatalf("checkAddMany rejected matching JWT placeholder for jwt batch entry: %v", err)
	}
}
