package admin_test

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/requests"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/testing/softpasskey"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// readListPaths are the reads that need a read cookie (C302).
var readListPaths = []string{"/v1/credentials", "/v1/tokens", "/v1/audit", "/v1/credential-offers", "/v1/credential-requests"}

func (e *env) wantNoRead(what string) {
	e.t.Helper()
	for _, p := range readListPaths {
		status, resp := e.do("GET", p, nil)
		wantError(e.t, what+": GET "+p, status, resp, http.StatusUnauthorized, "read_tap_needed")
	}
}

func (e *env) wantRead(what string) {
	e.t.Helper()
	for _, p := range readListPaths {
		if status, resp := e.do("GET", p, nil); status != http.StatusOK {
			e.t.Fatalf("%s: GET %s = %d %v", what, p, status, resp)
		}
	}
}

// TestReadCookie: a browser lists credentials, tokens, the audit log and
// the credential offers and requests only with a read cookie, which any tap
// sets; vault.read sets it and changes nothing, even while locked. The reads
// the page needs before a tap stay public. The cookie outlives a restart,
// ends after 30 days, and a changed one reads nothing.
func TestReadCookie(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	if e.readCookie == "" {
		t.Fatal("vault.setup set no read cookie")
	}
	e.readCookie = "" // another browser
	e.wantNoRead("no cookie")
	for _, p := range []string{"/v1/status", "/v1/wrapped-vault-keys", "/v1/presets", "/v1/ca.pem"} {
		if status, resp := e.do("GET", p, nil); status == http.StatusUnauthorized {
			t.Fatalf("GET %s needs a read cookie: %v", p, resp)
		}
	}
	for _, p := range []string{"/v1/requests/" + recordID, "/v1/intakes/AAAAAAAAAAAAAAAAAAAAAA",
		"/v1/credential-offers/AAAAAAAAAAAAAAAAAAAAAA", "/v1/credential-requests/AAAAAAAAAAAAAAAAAAAAAA",
		"/v1/passkey-offers", "/v1/blocks"} {
		code, body := e.do("GET", p, nil)
		wantError(t, p, code, body, http.StatusUnauthorized, "read_tap_needed")
	}
	code, body := e.do("POST", "/v1/verify-assertion", map[string]any{})
	wantError(t, "verify assertion", code, body, http.StatusUnauthorized, "read_tap_needed")

	// The read tap, while locked: the cookie's attributes, and no record, no write.
	seq, records := e.store.Snapshot().StateSeq, e.audit.Records()
	read := map[string]any{"kind": admin.KindVaultRead}
	raw, err := json.Marshal(e.request(read, e.challenge(read), first.cred, nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/actions", bytes.NewReader(raw)))
	if rec.Code != http.StatusOK {
		t.Fatalf("vault.read while locked = %d %s", rec.Code, rec.Body)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("vault.read set %d cookies", len(cookies))
	}
	c := cookies[0]
	if c.Name != "__Host-scro-read" || c.Path != "/" || c.MaxAge != 30*24*3600 || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Domain != "" {
		t.Fatalf("read cookie = %+v", c)
	}
	if got := e.counts.Snapshot().ReadTaps; got != 1 {
		t.Fatalf("read taps = %d, want 1", got)
	}
	if e.vault.State() != vault.Locked || e.store.Snapshot().StateSeq != seq || e.audit.Records() != records {
		t.Fatalf("vault.read changed something: %s, state_seq %d to %d, audit records %d to %d", e.vault.State(), seq, e.store.Snapshot().StateSeq, records, e.audit.Records())
	}
	e.readCookie = c.Value
	e.wantRead("after the read tap")

	// A restart keeps the key, so the cookie still reads.
	e.open()
	e.wantRead("after a restart")
	if fi, err := os.Stat(filepath.Join(e.dir, admin.ReadCookieKeyFile)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("read cookie key file: %v %v", fi, err)
	}

	// A changed cookie reads nothing.
	good := e.readCookie
	parts := strings.Split(good, ".")
	for what, v := range map[string]string{
		"a later end":       parts[0] + "." + parts[1] + "9." + parts[2],
		"another passkey":   "AAAA." + parts[1] + "." + parts[2],
		"a changed MAC":     parts[0] + "." + parts[1] + "." + strings.Repeat("A", len(parts[2])),
		"no MAC":            parts[0] + "." + parts[1],
		"another vault key": "",
	} {
		if what == "another vault key" {
			other := newEnv(t)
			other.setUp()
			v = other.readCookie
		}
		e.readCookie = v
		e.wantNoRead(what)
	}
	e.readCookie = good

	// 30 days after the tap it ends; any tap sets a new one.
	e.clock.Advance(admin.ReadCookieLifetime - 1)
	e.wantRead("a second before the end")
	e.clock.Advance(1)
	e.wantNoRead("at the end")
	e.unlock(first, 600)
	e.wantRead("after an unlock")
}

// TestReadCookieAnyPasskey: a passkey that approves only reads too, and a
// passkey's cookies end when it leaves the list.
func TestReadCookieAnyPasskey(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	e.unlock(first, 600)
	approver := e.newApprovesOnly()
	e.mustAct(approver.fields(admin.KindPasskeyAdd, "laptop"), first.cred, approver.cred, map[string]any{"registration": approver.reg})
	e.readCookie = ""
	e.mustAct(map[string]any{"kind": admin.KindVaultRead}, approver.cred, nil, nil)
	e.wantRead("a passkey that approves only")
	approverCookie := e.readCookie

	// A passkey that unlocks removes one that approves only at once (C289).
	e.mustAct(removeAction(approver), first.cred, nil, nil)
	e.wantRead("the remover's own cookie")
	e.readCookie = approverCookie
	e.wantNoRead("its passkey removed")
}

func TestReadCookieBindsPasskeyPublicKey(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.setUp()
	replacement := e.newApprovesOnly()
	if err := e.store.Update(func(st *store.State) error {
		st.Passkeys[0].PublicKey = replacement.reg.PublicKey
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e.wantNoRead("the stored key changed")
}

// TestReadCookieRelayFinish: a finish the gate process answers 200 sets the
// read cookie of the passkey its assertion names; a begin, a refused finish
// and a passkey off the list set none.
func TestReadCookieRelayFinish(t *testing.T) {
	t.Parallel()
	answer := http.StatusOK
	beforeReply := make(chan func(), 1)
	g := newFakeGate(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case change := <-beforeReply:
			change()
		default:
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(answer)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	e := newRelayEnv(t, g, 0, "signin.begin", "signin.finish")
	first, _ := e.setUp()
	post := func(name string, body map[string]any) (int, map[string]any) {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest("POST", "/v1/relay/"+name, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
		for _, c := range rec.Result().Cookies() {
			e.readCookie = c.Value
		}
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	finish := func(cred *softpasskey.Credential) map[string]any {
		a, err := cred.Assert(make([]byte, 32))
		if err != nil {
			t.Fatal(err)
		}
		return map[string]any{
			"ceremony_id": "c",
			"assertion": map[string]any{
				"id": a.CredentialID, "rawId": a.CredentialID, "type": "public-key",
				"response":               map[string]webauthn.Base64URL{"clientDataJSON": a.ClientDataJSON, "authenticatorData": a.AuthenticatorData, "signature": a.Signature},
				"clientExtensionResults": map[string]string{},
			},
		}
	}
	for _, c := range []struct {
		what, name string
		status     int
		body       map[string]any
	}{
		{"a begin", "signin.begin", http.StatusOK, map[string]any{"nonce": "nonce"}},
		{"a refused finish", "signin.finish", http.StatusForbidden, finish(first.cred)},
		{"a passkey off the list", "signin.finish", http.StatusOK, finish(e.newApprovesOnly().cred)},
	} {
		e.readCookie = ""
		answer = c.status
		if status, resp := post(c.name, c.body); status != c.status {
			t.Fatalf("%s: %d %v", c.what, status, resp)
		}
		if e.readCookie != "" {
			t.Fatalf("%s set a read cookie", c.what)
		}
	}
	answer = http.StatusOK
	request := finish(first.cred)
	if status, resp := post("signin.finish", request); status != http.StatusOK {
		t.Fatalf("finish: %d %v", status, resp)
	}
	e.wantRead("after a finish")
	e.readCookie = ""
	replacement := e.newApprovesOnly()
	changed := make(chan error, 1)
	beforeReply <- func() {
		changed <- e.store.Update(func(st *store.State) error {
			st.Passkeys[0].PublicKey = replacement.reg.PublicKey
			return nil
		})
	}
	if status, resp := post("signin.finish", request); status != http.StatusOK || e.readCookie != "" {
		t.Fatalf("finish with a replaced key: %d %v, cookie set %t", status, resp, e.readCookie != "")
	}
	if err := <-changed; err != nil {
		t.Fatal(err)
	}
}

func TestApprovalReadBoundary(t *testing.T) {
	t.Parallel()
	g := newFakeGate(t, jsonAnswer(http.StatusOK, `{"model":"synthetic"}`))
	e := newRelayEnv(t, g, 0, admin.RelayNames...)
	table := requests.New(e.clock.Now, 0)
	table.Held(sampleRecord(recordID))
	e.requests = table
	e.privateApprovalPeers = netip.MustParsePrefix("100.64.0.0/24")
	e.open()
	first, _ := e.setUp()
	signedIn := e.readCookie

	send := func(method, path, peer, cookie string, isTLS bool) int {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader("{}"))
		req.RemoteAddr = peer
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Forwarded-For", "100.64.0.9")
		req.AddCookie(&http.Cookie{Name: "__Host-scro-session", Value: "test"})
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: admin.ReadCookieName, Value: cookie})
		}
		if isTLS {
			req.TLS = &tls.ConnectionState{}
		}
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
		return rec.Code
	}
	if got := send("POST", "/v1/relay/approval.begin", "192.0.2.8:443", signedIn, true); got != http.StatusServiceUnavailable || len(g.received()) != 0 {
		t.Fatalf("approval with an unverified passkey list = %d, want 503 before forwarding", got)
	}
	e.unlock(first, 3600)
	signedIn = e.readCookie
	for _, tc := range []struct {
		name, peer, cookie string
		tls                bool
		want               int
	}{
		{"public", "192.0.2.8:443", "", true, http.StatusUnauthorized},
		{"partial cookie", "192.0.2.8:443", strings.Split(signedIn, ".")[0], true, http.StatusUnauthorized},
		{"other private peer", "100.64.1.9:443", "", true, http.StatusUnauthorized},
		{"plain HTTP", "100.64.0.9:443", "", false, http.StatusUnauthorized},
		{"configured TLS peer", "100.64.0.9:443", "", true, http.StatusOK},
		{"vault session", "192.0.2.8:443", signedIn, true, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := len(g.received())
			for _, name := range []string{"approval.begin", "approval.finish", "approvals.begin", "approvals.finish"} {
				if got := send("POST", "/v1/relay/"+name, tc.peer, tc.cookie, tc.tls); got != tc.want {
					t.Errorf("%s = %d, want %d", name, got, tc.want)
				}
			}
			if got := send("GET", "/v1/requests/"+recordID, tc.peer, tc.cookie, tc.tls); got != tc.want {
				t.Errorf("request record = %d, want %d", got, tc.want)
			}
			if tc.want == http.StatusUnauthorized && len(g.received()) != before {
				t.Error("refused approval calls reached the gate")
			}
			for _, name := range []string{"policy.begin", "unfreeze.begin", "settings.skip_approval_done"} {
				want := http.StatusUnauthorized
				if tc.cookie == signedIn {
					want = http.StatusOK
				}
				if got := send("POST", "/v1/relay/"+name, tc.peer, tc.cookie, tc.tls); got != want {
					t.Errorf("%s = %d, want %d", name, got, want)
				}
			}
		})
	}
	e.clock.Advance(admin.ReadCookieLifetime)
	table.Held(sampleRecord(recordID))
	for method, path := range map[string]string{"POST": "/v1/relay/approval.begin", "GET": "/v1/requests/" + recordID} {
		if got := send(method, path, "192.0.2.8:443", signedIn, true); got != http.StatusUnauthorized {
			t.Errorf("expired cookie: %s = %d, want 401", path, got)
		}
	}
}

func TestApprovalReadBoundaryOnTLSListener(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, rangeCIDR string
		cold, ready     int
		forwarded       int
	}{
		{"authorized TCP peer", "127.0.0.1/32", http.StatusServiceUnavailable, http.StatusOK, 1},
		{"forwarded address outside the peer range", "127.0.0.2/32", http.StatusUnauthorized, http.StatusUnauthorized, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newFakeGate(t, jsonAnswer(http.StatusOK, `{"model":"synthetic"}`))
			e := newRelayEnv(t, g, 0, admin.RelayNames...)
			table := requests.New(e.clock.Now, 0)
			table.Held(sampleRecord(recordID))
			e.requests = table
			e.privateApprovalPeers = netip.MustParsePrefix(tc.rangeCIDR)
			e.open()
			first, _ := e.setUp()
			e.open() // Cold start with a stored passkey and no verified list.
			listener := httptest.NewTLSServer(e.h)
			t.Cleanup(listener.Close)
			send := func(method, path string, want int) {
				t.Helper()
				req, err := http.NewRequestWithContext(t.Context(), method, listener.URL+path, strings.NewReader(`{}`))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("X-Forwarded-For", "127.0.0.2")
				res, err := listener.Client().Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer res.Body.Close()
				body, err := io.ReadAll(res.Body)
				if err != nil {
					t.Fatal(err)
				}
				if res.StatusCode != want || (want != http.StatusOK && (bytes.Contains(body, []byte(`"model"`)) || bytes.Contains(body, []byte(recordID)))) {
					t.Fatalf("%s %s = %d %s, want %d", method, path, res.StatusCode, body, want)
				}
			}
			for _, name := range []string{"approval.begin", "approval.finish", "approvals.begin", "approvals.finish"} {
				send("POST", "/v1/relay/"+name, tc.cold)
			}
			send("GET", "/v1/requests/"+recordID, tc.cold)
			if len(g.received()) != 0 {
				t.Fatal("a cold approval reached the gate")
			}
			e.unlock(first, 3600)
			send("POST", "/v1/relay/approval.begin", tc.ready)
			send("GET", "/v1/requests/"+recordID, tc.ready)
			if got := len(g.received()); got != tc.forwarded {
				t.Fatalf("gate calls = %d, want %d", got, tc.forwarded)
			}
		})
	}
}

func TestBootstrapAndChallengePreflight(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.passkeyOffers = true
	e.version = "v0.14.0-test"
	e.open()
	first, _ := e.setUp()
	e.unlock(first, 3600)
	id := "typesafe-test"
	enc, ct, err := vault.SealToKey(e.sealKey(), vault.AddInfo(id), []byte("test-secret"))
	if err != nil {
		t.Fatal(err)
	}
	add := addAction(id, presets.TypeSafe(), enc, ct, []string{"TYPESAFE_API_KEY"})
	extra := map[string]any{"sealed": map[string]any{"enc": webauthn.Base64URL(enc), "ciphertext": webauthn.Base64URL(ct)}}
	e.mustAct(add, first.cred, nil, extra)
	signedIn := e.readCookie
	e.readCookie = ""

	code, status := e.do("GET", "/v1/status", nil)
	want := []string{"max_window_s", "passkey_offer_status_v1", "passkeys", "passkeys_verified", "setup_needed", "ui_origin", "vault"}
	if got := slices.Sorted(maps.Keys(status)); code != http.StatusOK || !slices.Equal(got, want) {
		t.Fatalf("anonymous status = %d, fields %v, want %v", code, got, want)
	}
	if status["passkey_offer_status_v1"] != true {
		t.Fatal("bootstrap did not report scoped native offer support")
	}
	wantPasskeys := []any{map[string]any{"credential_id": base64.RawURLEncoding.EncodeToString(first.cred.ID)}}
	if !reflect.DeepEqual(status["passkeys"], wantPasskeys) {
		t.Fatalf("bootstrap passkeys = %v", status["passkeys"])
	}
	issued := e.challenge(add)
	otherAction := e.challenge(map[string]any{"kind": admin.KindVaultRead})
	unsigned := e.request(add, issued, first.cred, nil, extra)
	wrong, err := first.cred.Assert(otherAction.challenge)
	if err != nil {
		t.Fatal(err)
	}
	unsigned["assertion"] = wrong
	code, resp := e.do("POST", "/v1/actions", unsigned)
	wantError(t, "assertion for another action", code, resp, http.StatusUnauthorized, "assertion_failed")
	code, resp = e.do("POST", "/v1/actions", e.request(add, issued, first.cred, nil, extra))
	wantError(t, "signed action", code, resp, http.StatusConflict, "credential_exists")

	e.readCookie = signedIn
	code, authStatus := e.do("GET", "/v1/status", nil)
	if code != http.StatusOK || authStatus["version"] != "v0.14.0-test" {
		t.Fatalf("authenticated status version = %d %v, want v0.14.0-test", code, authStatus["version"])
	}
	code, resp = e.do("POST", "/v1/challenges", map[string]any{"action": add})
	wantError(t, "signed-in preflight", code, resp, http.StatusConflict, "credential_exists")

	e.open()
	e.readCookie = ""
	code, status = e.do("GET", "/v1/status", nil)
	if code != http.StatusOK || status["unlock_warning"] != true || status["locked_by"] != nil {
		t.Fatalf("restart bootstrap = %d %v", code, status)
	}
}

// TestReadCookieKeyFile: the key file is created once with mode 0600; a
// loose or short one stops startup.
func TestReadCookieKeyFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	key, err := admin.LoadOrCreateReadCookieKey(dir)
	if err != nil || len(key) != admin.ReadCookieKeySize {
		t.Fatalf("create: %d bytes, %v", len(key), err)
	}
	again, err := admin.LoadOrCreateReadCookieKey(dir)
	if err != nil || !bytes.Equal(again, key) {
		t.Fatalf("load: %v", err)
	}
	path := filepath.Join(dir, admin.ReadCookieKeyFile)
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.LoadOrCreateReadCookieKey(dir); err == nil || !strings.Contains(err.Error(), "mode") {
		t.Fatalf("loose key file: %v", err)
	}
	if err := os.WriteFile(path, key[:16], 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.LoadOrCreateReadCookieKey(dir); err == nil || !strings.Contains(err.Error(), "bytes") {
		t.Fatalf("short key file: %v", err)
	}
}

// TestRelaySkipApprovalDonePrincipal checks that settings.skip_approval_done
// forwards the authenticated passkey's EffectivePrincipalID (default "owner" or
// explicit principal_id) in X-Scro-Vault-Principal and ignores any spoofed
// header sent by the browser.
func TestRelaySkipApprovalDonePrincipal(t *testing.T) {
	t.Parallel()
	g := newFakeGate(t, jsonAnswer(200, `{"ok":true,"skip_approval_done":true}`))
	e := newRelayEnv(t, g, 0, "settings.skip_approval_done")
	first, vk := e.setUp()
	e.unlock(first, 3600)

	// Legacy passkey without principal_id forwards "owner" and overwrites any spoofed header.
	rec := e.post("/v1/relay/settings.skip_approval_done", "application/json", []byte(`{"skip_approval_done":true}`), map[string]string{
		"Cookie":                 admin.ReadCookieName + "=" + e.readCookie,
		"X-Scro-Vault-Principal": "spoofed@example.com",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("owner relay = %d %s", rec.Code, rec.Body.String())
	}
	calls := g.received()
	if len(calls) != 1 || calls[0].header.Get("X-Scro-Vault-Principal") != store.DefaultPrincipalID {
		t.Fatalf("owner X-Scro-Vault-Principal = %q, want %q", calls[0].header.Get("X-Scro-Vault-Principal"), store.DefaultPrincipalID)
	}

	// Non-default passkey principal_id forwards that principal.
	alice := e.newPasskey(vk)
	macKey, err := vault.NewMACKey(vk)
	if err != nil {
		t.Fatal(err)
	}
	defer macKey.Clear()
	if err := e.store.Update(func(st *store.State) error {
		p := store.Passkey{
			CredentialID:    alice.cred.ID,
			Name:            "alice-phone",
			PublicKey:       alice.reg.PublicKey,
			Alg:             alice.reg.Alg,
			PRFSalt:         alice.salt,
			PrincipalID:     "alice@example.com",
			WrappedVaultKey: alice.wrapped,
		}
		msg, err := p.MACMessage()
		if err != nil {
			return err
		}
		p.MAC, err = macKey.RecordMAC(msg)
		if err != nil {
			return err
		}
		st.Passkeys = append(st.Passkeys, p)
		return st.Seal(macKey)
	}); err != nil {
		t.Fatal(err)
	}
	e.open()
	e.unlock(alice, 3600)
	rec = e.post("/v1/relay/settings.skip_approval_done", "application/json", []byte(`{"skip_approval_done":true}`), map[string]string{
		"Cookie":                 admin.ReadCookieName + "=" + e.readCookie,
		"X-Scro-Vault-Principal": "bob@example.com",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("alice relay = %d %s", rec.Code, rec.Body.String())
	}
	calls = g.received()
	if len(calls) != 2 || calls[1].header.Get("X-Scro-Vault-Principal") != "alice@example.com" {
		t.Fatalf("alice X-Scro-Vault-Principal = %q, want %q", calls[1].header.Get("X-Scro-Vault-Principal"), "alice@example.com")
	}
}
