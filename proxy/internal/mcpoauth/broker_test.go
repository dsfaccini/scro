package mcpoauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/keybox"
	"github.com/dsfaccini/scro/proxy/internal/oauthcache"
)

func TestETLDPlusOneAndCrossSite(t *testing.T) {
	cases := []struct {
		res, tok  string
		crossSite bool
	}{
		{"https://mcp.acme.com", "https://auth.acme.com/oauth/token", false},
		{"https://mcp.acme.co.uk", "https://login.acme.co.uk/token", false},
		{"https://mcp.acme.com", "https://auth.evil.example/token", true},
		{"https://mcp.acme.com", "https://acme.com.evil.example/token", true},
		{"https://mcp.acme.com:8443", "https://auth.acme.com/token", false},
	}
	for _, tc := range cases {
		if got := CrossSiteTokenEndpoint(tc.res, tc.tok); got != tc.crossSite {
			t.Errorf("CrossSiteTokenEndpoint(%q, %q) = %v, want %v", tc.res, tc.tok, got, tc.crossSite)
		}
	}
}

func TestValidateHarnessRedirectURI(t *testing.T) {
	allowed := []string{
		"http://127.0.0.1:4321/callback",
		"http://localhost:8080/cb",
		"http://[::1]:9000/callback",
		AntigravityCallbackURL,
	}
	for _, uri := range allowed {
		if err := ValidateHarnessRedirectURI(uri); err != nil {
			t.Errorf("expected allowed %q, got %v", uri, err)
		}
	}
	rejected := []string{
		"https://evil.example/callback",
		"http://127.0.0.1.evil.example/callback",
		"http://user@127.0.0.1:1234/cb",
		"http://127.0.0.1:1234/cb#frag",
		"javascript:alert(1)",
	}
	for _, uri := range rejected {
		if err := ValidateHarnessRedirectURI(uri); !errors.Is(err, ErrInvalidRedirect) {
			t.Errorf("expected ErrInvalidRedirect for %q, got %v", uri, err)
		}
	}
}

func TestDiscoverRejectsNonHTTPSAndIssuerMismatch(t *testing.T) {
	if _, err := CheckEndpointURL("http://127.0.0.1:8082/v1/fetch", false); !errors.Is(err, ErrInvalidURL) {
		t.Fatalf("expected ErrInvalidURL for http endpoint, got %v", err)
	}
	for _, nonPub := range []string{"https://127.0.0.1:8082/v1/fetch", "https://10.0.0.1/token", "https://[::1]/token", "https://169.254.169.254/latest"} {
		_, err := CheckEndpointURL(nonPub, false)
		if !errors.Is(err, ErrInvalidURL) || !errors.Is(err, ErrNonPublicIP) {
			t.Fatalf("CheckEndpointURL(%q, false) = %v, want ErrInvalidURL+ErrNonPublicIP", nonPub, err)
		}
	}
	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(AuthServerMetadata{
			Issuer:                "https://wrong-issuer.example",
			AuthorizationEndpoint: srvURL + "/authorize",
			TokenEndpoint:         srvURL + "/token",
		})
	}))
	defer srv.Close()
	srvURL = srv.URL
	if _, err := DiscoverAS(context.Background(), srv.Client(), srvURL, true); !errors.Is(err, ErrIssuerMismatch) {
		t.Fatalf("expected ErrIssuerMismatch, got %v", err)
	}
}

func TestEnrollIntentsBoundsAndExpiry(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	ei := NewEnrollIntents(func() time.Time { return now })

	for i := range MaxEnrollIntentsPerToken + 2 {
		host := "mcp-" + string(rune('a'+i)) + ".example.com"
		if _, _, err := ei.Add("tok1", host); err != nil {
			t.Fatal(err)
		}
	}
	if ei.Has("tok1", "mcp-a.example.com:443") {
		t.Fatal("oldest intent should have been evicted")
	}
	if !ei.Has("tok1", "mcp-r.example.com:443") {
		t.Fatal("newest intent should be present")
	}
	if ei.Has("tok2", "mcp-r.example.com:443") {
		t.Fatal("enroll-intent must be scoped to its machine token only")
	}
	now = now.Add(EnrollIntentTTL)
	if ei.Has("tok1", "mcp-r.example.com:443") {
		t.Fatal("intent should expire after EnrollIntentTTL")
	}
	ei.Clear()
}

func TestFullTwoLegBrokerFlowAndLocked503(t *testing.T) {
	var asURL string
	asSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-protected-resource/mcp":
			_ = json.NewEncoder(w).Encode(ProtectedResourceMetadata{
				Resource:             asURL + "/mcp",
				AuthorizationServers: []string{asURL},
			})
		case "/.well-known/oauth-authorization-server":
			_ = json.NewEncoder(w).Encode(AuthServerMetadata{
				Issuer:                asURL,
				AuthorizationEndpoint: asURL + "/authorize",
				TokenEndpoint:         asURL + "/token",
				RegistrationEndpoint:  asURL + "/register",
			})
		case "/register":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(DCRClient{ClientID: "up-client", ClientSecret: "up-secret"})
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "real-up-at-1",
				"refresh_token": "real-up-rt-1",
				"token_type":    "Bearer",
				"expires_in":    3600,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer asSrv.Close()
	asURL = asSrv.URL

	unlocked := true
	cache := oauthcache.NewCache("", nil, nil, time.Now)
	var savedOffer keybox.Offer
	b := NewBroker(asSrv.Client(), time.Now, OfferDeps{
		Unlocked:          func() bool { return unlocked },
		SealToKey:         func(_, secret []byte) ([]byte, []byte, error) { return []byte("enc"), bytes.Clone(secret), nil },
		SendOffer:         func(o keybox.Offer) (keybox.Offer, error) { savedOffer = o; return o, nil },
		Cache:             cache,
		VaultOrigin:       "https://vault.test",
		AllowInsecureHTTP: true,
	})

	// 1. Leg 1 DCR /register.
	regRec := httptest.NewRecorder()
	regReq := httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(`{"redirect_uris":["http://127.0.0.1:4567/callback"]}`))
	b.HandleRegister(regRec, regReq)
	if regRec.Code != http.StatusCreated {
		t.Fatalf("register status = %d, body=%s", regRec.Code, regRec.Body.String())
	}
	var regOut struct {
		ClientID string `json:"client_id"`
	}
	_ = json.Unmarshal(regRec.Body.Bytes(), &regOut)

	// 2. Leg 1 /authorize -> Leg 2 upstream redirect.
	verifierH, challengeH, err := GeneratePKCE()
	if err != nil {
		t.Fatal(err)
	}
	sender := keybox.Sender{AgentID: "dev", TokenID: "tok-1"}
	authURL, err := b.StartAuthorize(context.Background(), url.Values{
		"response_type":         {"code"},
		"client_id":             {regOut.ClientID},
		"redirect_uri":          {"http://127.0.0.1:4567/callback"},
		"code_challenge":        {challengeH},
		"code_challenge_method": {"S256"},
		"state":                 {"state-h"},
	}, sender, "https://leg1.test", asURL+"/mcp", "", "https://leg1.test/oauth/callback")
	if err != nil {
		t.Fatalf("StartAuthorize: %v", err)
	}
	au, _ := url.Parse(authURL)
	stateP := au.Query().Get("state")

	// Cross-token and cross-host callbacks are rejected without consuming stateP.
	if _, _, err := b.HandleCallback(context.Background(), url.Values{"code": {"code-up"}, "state": {stateP}, "iss": {asURL}}, "other-tok", "https://leg1.test"); err == nil {
		t.Fatal("expected cross-token callback rejection")
	}
	if _, _, err := b.HandleCallback(context.Background(), url.Values{"code": {"code-up"}, "state": {stateP}, "iss": {asURL}}, "tok-1", "https://other.test"); err == nil {
		t.Fatal("expected cross-host callback rejection")
	}

	// 3. Leg 2 /callback -> exchanges upstream code in RAM, stages offer.
	vaultURL, offer, err := b.HandleCallback(context.Background(), url.Values{
		"code":  {"code-up"},
		"state": {stateP},
		"iss":   {asURL},
	}, "tok-1", "https://leg1.test")
	if err != nil {
		t.Fatalf("HandleCallback: %v", err)
	}
	if !strings.HasPrefix(vaultURL, "https://vault.test/#offer=") || strings.Contains(vaultURL, "&") {
		t.Fatalf("unexpected vaultURL %q", vaultURL)
	}
	if len(savedOffer.For) != 1 || savedOffer.For[0] != "dev" {
		t.Fatalf("expected offer.For=[dev], got %v", savedOffer.For)
	}
	if savedOffer.MCPOAuth == nil || savedOffer.MCPOAuth.ClientID != "up-client" {
		t.Fatalf("missing MCPOAuth offer metadata: %+v", savedOffer.MCPOAuth)
	}

	// 4. Passkey tap stores credential -> mints synthetic CODE_SCRO and retains /oauth/complete redirect.
	cbURL, err := b.OnOfferStored(offer.ID, "mcp-acme", "stamp-1")
	if err != nil {
		t.Fatalf("OnOfferStored: %v", err)
	}
	vu, _ := url.Parse(vaultURL)
	offerIDB64, _ := url.ParseQuery(vu.Fragment)
	oid := offerIDB64.Get("offer")
	// Cross-token and cross-host /oauth/complete are rejected without consuming the entry.
	if _, ok := b.CompletedRedirect(oid, "other-tok", "https://leg1.test"); ok {
		t.Fatal("CompletedRedirect unexpectedly succeeded for wrong token")
	}
	if _, ok := b.CompletedRedirect(oid, "tok-1", "https://other.test"); ok {
		t.Fatal("CompletedRedirect unexpectedly succeeded for wrong host")
	}
	if got, ok := b.CompletedRedirect(oid, "tok-1", "https://leg1.test"); !ok || got != cbURL {
		t.Fatalf("CompletedRedirect = (%q, %v), want (%q, true)", got, ok, cbURL)
	}
	// Single-use: a second read must fail.
	if _, ok := b.CompletedRedirect(oid, "tok-1", "https://leg1.test"); ok {
		t.Fatal("CompletedRedirect unexpectedly succeeded on second read")
	}
	if _, ok := b.CompletedRedirect("unknown-offer", "tok-1", "https://leg1.test"); ok {
		t.Fatal("CompletedRedirect unexpectedly succeeded for unknown offer")
	}
	cbu, _ := url.Parse(cbURL)
	codeScro := cbu.Query().Get("code")
	if codeScro == "" || cbu.Query().Get("state") != "state-h" {
		t.Fatalf("bad callback URL: %q", cbURL)
	}

	// 5. Locked vault (and nil Unlocked predicate) /token returns HTTP 503 (never 401).
	unlocked = false
	tokRec := httptest.NewRecorder()
	tokReq := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {codeScro},
		"client_id":     {regOut.ClientID},
		"redirect_uri":  {"http://127.0.0.1:4567/callback"},
		"code_verifier": {verifierH},
	}.Encode()))
	b.HandleToken(tokRec, tokReq, "tok-1", "https://leg1.test", nil)
	if tokRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("locked /token status = %d, want 503", tokRec.Code)
	}
	origUnlocked := b.Deps.Unlocked
	b.Deps.Unlocked = nil
	tokNilRec := httptest.NewRecorder()
	tokNilReq := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {codeScro},
		"client_id":     {regOut.ClientID},
		"redirect_uri":  {"http://127.0.0.1:4567/callback"},
		"code_verifier": {verifierH},
	}.Encode()))
	b.HandleToken(tokNilRec, tokNilReq, "tok-1", "https://leg1.test", nil)
	if tokNilRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil Unlocked /token status = %d, want 503", tokNilRec.Code)
	}
	b.Deps.Unlocked = origUnlocked

	// 6. Unlocked /token rejects cross-token and cross-host without consuming codeScro.
	unlocked = true
	badTokRec := httptest.NewRecorder()
	badTokReq := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {codeScro},
		"client_id":     {regOut.ClientID},
		"redirect_uri":  {"http://127.0.0.1:4567/callback"},
		"code_verifier": {verifierH},
	}.Encode()))
	b.HandleToken(badTokRec, badTokReq, "other-tok", "https://leg1.test", nil)
	if badTokRec.Code != http.StatusBadRequest {
		t.Fatalf("cross-token /token status = %d, want 400", badTokRec.Code)
	}
	badHostRec := httptest.NewRecorder()
	badHostReq := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {codeScro},
		"client_id":     {regOut.ClientID},
		"redirect_uri":  {"http://127.0.0.1:4567/callback"},
		"code_verifier": {verifierH},
	}.Encode()))
	b.HandleToken(badHostRec, badHostReq, "tok-1", "https://other.test", nil)
	if badHostRec.Code != http.StatusBadRequest {
		t.Fatalf("cross-host /token status = %d, want 400", badHostRec.Code)
	}

	// 7. Unlocked /token verifies PKCE and returns scro-mcp-<cred_id> placeholder.
	tokRec2 := httptest.NewRecorder()
	tokReq2 := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {codeScro},
		"client_id":     {regOut.ClientID},
		"redirect_uri":  {"http://127.0.0.1:4567/callback"},
		"code_verifier": {verifierH},
	}.Encode()))
	b.HandleToken(tokRec2, tokReq2, "tok-1", "https://leg1.test", nil)
	if tokRec2.Code != http.StatusOK {
		t.Fatalf("/token status = %d, body=%s", tokRec2.Code, tokRec2.Body.String())
	}
	if strings.Contains(tokRec2.Body.String(), "real-up-at-1") || !strings.Contains(tokRec2.Body.String(), "scro-mcp-mcp-acme") {
		t.Fatalf("unexpected /token response: %s", tokRec2.Body.String())
	}
}

func TestHandleCallbackRFC9207IssEnforcement(t *testing.T) {
	for _, tc := range []struct {
		name     string
		issSupp  bool
		issParam string
		wantErr  error
	}{
		{"omitted when supported", true, "", ErrIssuerMismatch},
		{"omitted when unsupported", false, "", nil},
		{"mismatched when supported", true, "https://wrong.example", ErrIssuerMismatch},
		{"mismatched when unsupported", false, "https://wrong.example", ErrIssuerMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var asURL string
			asSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/.well-known/oauth-protected-resource/mcp":
					_ = json.NewEncoder(w).Encode(ProtectedResourceMetadata{
						Resource:             asURL + "/mcp",
						AuthorizationServers: []string{asURL},
					})
				case "/.well-known/oauth-authorization-server":
					_ = json.NewEncoder(w).Encode(AuthServerMetadata{
						Issuer:                            asURL,
						AuthorizationEndpoint:             asURL + "/authorize",
						TokenEndpoint:                     asURL + "/token",
						RegistrationEndpoint:              asURL + "/register",
						AuthorizationResponseIssParamSupp: tc.issSupp,
					})
				case "/register":
					w.WriteHeader(http.StatusCreated)
					_ = json.NewEncoder(w).Encode(DCRClient{ClientID: "up-client"})
				case "/token":
					_ = json.NewEncoder(w).Encode(map[string]any{
						"access_token":  "at-1",
						"refresh_token": "rt-1",
						"token_type":    "Bearer",
						"expires_in":    3600,
					})
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer asSrv.Close()
			asURL = asSrv.URL

			b := NewBroker(asSrv.Client(), time.Now, OfferDeps{
				Unlocked:          func() bool { return true },
				SealToKey:         func(_, secret []byte) ([]byte, []byte, error) { return []byte("enc"), bytes.Clone(secret), nil },
				SendOffer:         func(o keybox.Offer) (keybox.Offer, error) { return o, nil },
				Cache:             oauthcache.NewCache("", nil, nil, time.Now),
				VaultOrigin:       "https://vault.test",
				AllowInsecureHTTP: true,
			})
			regRec := httptest.NewRecorder()
			b.HandleRegister(regRec, httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(`{"redirect_uris":["http://127.0.0.1:4567/cb"]}`)))
			var regOut struct {
				ClientID string `json:"client_id"`
			}
			_ = json.Unmarshal(regRec.Body.Bytes(), &regOut)
			_, challenge, err := GeneratePKCE()
			if err != nil {
				t.Fatal(err)
			}
			authURL, err := b.StartAuthorize(context.Background(), url.Values{
				"response_type":         {"code"},
				"client_id":             {regOut.ClientID},
				"redirect_uri":          {"http://127.0.0.1:4567/cb"},
				"code_challenge":        {challenge},
				"code_challenge_method": {"S256"},
			}, keybox.Sender{AgentID: "dev", TokenID: "tok-1"}, "https://leg1.test", asURL+"/mcp", "", "https://leg1.test/oauth/callback")
			if err != nil {
				t.Fatalf("StartAuthorize: %v", err)
			}
			au, _ := url.Parse(authURL)
			q := url.Values{"code": {"c"}, "state": {au.Query().Get("state")}}
			if tc.issParam != "" {
				q.Set("iss", tc.issParam)
			}
			_, _, err = b.HandleCallback(context.Background(), q, "tok-1", "https://leg1.test")
			if tc.wantErr == nil && err != nil {
				t.Fatalf("HandleCallback unexpected error: %v", err)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("HandleCallback err = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestDiscoverPRMFallsBackToRootOn404(t *testing.T) {
	var hits []string
	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits = append(hits, r.URL.Path)
		switch r.URL.Path {
		case "/.well-known/oauth-protected-resource/mcp":
			w.WriteHeader(http.StatusNotFound)
		case "/.well-known/oauth-protected-resource":
			_ = json.NewEncoder(w).Encode(ProtectedResourceMetadata{
				Resource:             srvURL + "/mcp",
				AuthorizationServers: []string{srvURL},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	prm, err := DiscoverPRM(context.Background(), srv.Client(), srvURL+"/mcp", "", true)
	if err != nil {
		t.Fatalf("DiscoverPRM: %v", err)
	}
	if len(prm.AuthorizationServers) != 1 || prm.AuthorizationServers[0] != srvURL {
		t.Fatalf("unexpected PRM: %+v", prm)
	}
	if len(hits) != 2 || hits[0] != "/.well-known/oauth-protected-resource/mcp" || hits[1] != "/.well-known/oauth-protected-resource" {
		t.Fatalf("unexpected PRM probe sequence: %v", hits)
	}
}
