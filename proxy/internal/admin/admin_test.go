package admin_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/audit"
	"github.com/dsfaccini/scro/proxy/internal/blocks"
	"github.com/dsfaccini/scro/proxy/internal/ca"
	"github.com/dsfaccini/scro/proxy/internal/claim"
	"github.com/dsfaccini/scro/proxy/internal/counters"
	"github.com/dsfaccini/scro/proxy/internal/intake"
	"github.com/dsfaccini/scro/proxy/internal/keybox"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/server"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/testing/softpasskey"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

const (
	rpID   = "vault.example.com"
	origin = "https://vault.example.com"
)

type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
}

type fakeTimer struct {
	at      time.Time
	f       func()
	stopped bool
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) AfterFunc(d time.Duration, f func()) func() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeTimer{at: c.now.Add(d), f: f}
	c.timers = append(c.timers, t)
	return func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		was := !t.stopped
		t.stopped = true
		return was
	}
}

// Advance moves time forward and runs every timer that became due.
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	var due []func()
	for _, t := range c.timers {
		if !t.stopped && !c.now.Before(t.at) {
			t.stopped = true
			due = append(due, t.f)
		}
	}
	c.mu.Unlock()
	for _, f := range due {
		f()
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// flakyAudit is an audit log whose next append can be made to fail, and whose
// appends a test can hold.
type flakyAudit struct {
	*audit.Log
	failNext    bool
	onAppend    func(audit.Entry)
	afterAppend func(audit.Entry)
}

func (f *flakyAudit) Append(e audit.Entry) error {
	if f.onAppend != nil {
		f.onAppend(e)
	}
	if f.failNext {
		f.failNext = false
		return errors.New("disk full")
	}
	if err := f.Log.Append(e); err != nil {
		return err
	}
	if f.afterAppend != nil {
		f.afterAppend(e)
	}
	return nil
}

type env struct {
	counts    *counters.Set
	blocks    *blocks.List
	t         *testing.T
	clock     *fakeClock
	dir       string
	store     *store.Store
	vault     *vault.Vault
	audit     *flakyAudit
	h         *admin.Handler
	logs      *syncBuffer
	auth      *softpasskey.Authenticator
	responses []string // every response body, for leak scans

	hostedClaim *claim.Link
	rp          admin.RelyingParty
	wrapStore   func(admin.Store) admin.Store

	// readCookie is the read cookie the last tap set, sent with every
	// request as the vault page's browser sends it; "" for none.
	readCookie           string
	privateApprovalPeers netip.Prefix
	// gates are the gate ids status lists, as with a gate process configured.
	gates []string
	// setCredentialsOff is SCRO_PROXY_TOKEN_SET_CREDENTIALS=off.
	setCredentialsOff bool
	// passkeyOffers is SCRO_PROXY_PASSKEY_OFFERS=on.
	passkeyOffers bool
	// sshOff is SCRO_PROXY_SSH_BROKER=off.
	sshOff                 bool
	onSSHTargetChanged     func(string)
	onSSHCredentialChanged func(string)
	onCredentialEvict      func(string)
	// uiOrigin is SCRO_PROXY_UI_ORIGIN.
	uiOrigin string
	// proxyPort is the port of SCRO_PROXY_PROXY_ADDR.
	proxyPort int
	// caHash is the proxy CA's subject hash.
	caHash string
	// noProxy are the setup lines' NO_PROXY entries.
	noProxy []string
	// egressIPs returns the vault egress IPs; nil for none.
	egressIPs func() []string
	// relay and relayNames are the relay's gate process and name list.
	relay      admin.Relay
	relayNames []string
	// requests and trustedProxy are the request records and
	// SCRO_PROXY_VAULT_TRUSTED_PROXY.
	requests         admin.RequestRecords
	trustedProxy     netip.Addr
	upstreamCA       *admin.UpstreamCAInfo
	upstreamProxyURL *url.URL
	jwksAllowCIDRs   []netip.Prefix
	// intakes is the intake box the handler and the agent host share; nil
	// with noIntakes, as without an agent host.
	intakes   *intake.Box
	noIntakes bool
	// keys is the key box the handler and the agent host share; nil with
	// noIntakes, as without an agent host.
	keys *keybox.Box
	// hintClient sends the key hint's provider reads; nil sends none.
	hintClient *http.Client
	keyChecker admin.KeyChecker
	// jwtTrustChecker serves POST /v1/jwt-trusts/check; nil serves 503.
	jwtTrustChecker admin.JWTTrustChecker
	// onJWTTrustChanged is Options.OnJWTTrustChanged; nil sets none.
	onJWTTrustChanged func(trustID string)
	// ca is the live proxy CA; staticCA leaves Options.CA nil so static
	// CAPEM and CAHash overrides can be tested.
	ca       *ca.CA
	staticCA bool
	version  string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	return newEnvWith(t, []string{"github", "second"})
}

// newEnvWith is newEnv with the given gates in status.
func newEnvWith(t *testing.T, gates []string) *env {
	t.Helper()
	e := fixtureEnv(t, gates)
	e.open()
	return e
}

func fixtureEnv(t *testing.T, gates []string) *env {
	t.Helper()
	return &env{
		t:     t,
		clock: &fakeClock{now: time.Date(2026, 10, 23, 12, 0, 0, 0, time.UTC)},
		dir:   t.TempDir(),
		logs:  &syncBuffer{},
		auth:  softpasskey.New(rpID, origin),
		gates: gates,
	}
}

// open opens the data directory as a fresh process would: the store and audit
// log from disk, a locked vault, a new handler.
func (e *env) open() {
	t := e.t
	t.Helper()
	var err error
	if e.store, err = store.Open(e.dir); err != nil {
		t.Fatal(err)
	}
	log, err := audit.Open(filepath.Join(e.dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { log.Close() })
	e.audit = &flakyAudit{Log: log}
	logger := slog.New(slog.NewTextHandler(e.logs, nil))
	e.vault = vault.New(e.store.Snapshot().VaultCheck, e.clock, admin.RecordExpiry(e.audit, logger))
	brokerCA, err := loadAdminTestCA(t, e.dir, e.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	e.ca = brokerCA
	var optCA admin.CA
	if !e.staticCA {
		optCA = brokerCA
	}
	readCookieKey, err := admin.LoadOrCreateReadCookieKey(e.dir)
	if err != nil {
		t.Fatal(err)
	}
	var intakes admin.Intakes
	var keys admin.KeyBox
	e.intakes, e.keys = nil, nil
	if !e.noIntakes {
		v := e.vault
		if e.intakes, err = intake.NewBox(intake.Options{Now: e.clock.Now, Unlocked: func() bool { return v.State() == vault.Unlocked }}); err != nil {
			t.Fatal(err)
		}
		intakes = e.intakes
		if e.keys, err = keybox.New(keybox.Options{Now: e.clock.Now, Unlocked: func() bool { return v.State() == vault.Unlocked }}); err != nil {
			t.Fatal(err)
		}
		keys = e.keys
	}
	if e.blocks, err = blocks.Open(e.dir, e.clock.Now); err != nil {
		t.Fatal(err)
	}
	rp := e.rp
	if rp == nil {
		rp = webauthn.RelyingParty{ID: rpID, Origin: origin}
	}
	var adminStore admin.Store = e.store
	if e.wrapStore != nil {
		adminStore = e.wrapStore(adminStore)
	}
	if e.counts == nil {
		e.counts = counters.New(nil)
	}
	e.h, err = admin.New(admin.Options{
		Counters:               e.counts,
		HostedClaim:            e.hostedClaim,
		PrivateApprovalPeers:   e.privateApprovalPeers,
		Blocks:                 e.blocks,
		Store:                  adminStore,
		Vault:                  e.vault,
		Audit:                  e.audit,
		RelyingParty:           rp,
		Gates:                  e.gates,
		UIOrigin:               e.uiOrigin,
		Version:                e.version,
		ProxyPort:              e.proxyPort,
		CAHash:                 e.caHash,
		NoProxy:                e.noProxy,
		EgressIPs:              e.egressIPs,
		Relay:                  e.relay,
		RelayNames:             e.relayNames,
		Requests:               e.requests,
		TrustedProxy:           e.trustedProxy,
		UpstreamCA:             e.upstreamCA,
		UpstreamProxyURL:       e.upstreamProxyURL,
		JWKSAllowCIDRs:         e.jwksAllowCIDRs,
		TokenSetCredentialsOff: e.setCredentialsOff,
		PasskeyOffers:          e.passkeyOffers,
		DisableSSHOffers:       e.sshOff,
		OnSSHTargetChanged:     e.onSSHTargetChanged,
		OnSSHCredentialChanged: e.onSSHCredentialChanged,
		OnCredentialEvict:      e.onCredentialEvict,
		Intakes:                intakes,
		Keys:                   keys,
		KeyChecker:             e.keyChecker,
		JWTTrustChecker:        e.jwtTrustChecker,
		OnJWTTrustChanged:      e.onJWTTrustChanged,
		CA:                     optCA,
		CAPEM:                  brokerCA.PEM(),
		ReadCookieKey:          readCookieKey,
		HintClient:             e.hintClient,
		Now:                    e.clock.Now,
		Logger:                 logger,
	})
	if err != nil {
		t.Fatal(err)
	}
}

func (e *env) do(method, path string, body any) (int, map[string]any) {
	e.t.Helper()
	var reader *bytes.Reader
	switch b := body.(type) {
	case nil:
		reader = bytes.NewReader(nil)
	case []byte:
		reader = bytes.NewReader(b)
	default:
		raw, err := json.Marshal(b)
		if err != nil {
			e.t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if e.readCookie != "" {
		req.AddCookie(&http.Cookie{Name: admin.ReadCookieName, Value: e.readCookie})
	}
	e.h.ServeHTTP(rec, req)
	for _, c := range rec.Result().Cookies() {
		if c.Name == admin.ReadCookieName {
			e.readCookie = c.Value
		}
	}
	e.responses = append(e.responses, rec.Body.String())
	var out map[string]any
	if strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			e.t.Fatalf("%s %s: response is not JSON: %s", method, path, rec.Body.String())
		}
	}
	return rec.Code, out
}

var setupCodePattern = regexp.MustCompile(`setup_code=([A-Z2-7]{26})`)

func (e *env) setupCodes() []string {
	var codes []string
	for _, m := range setupCodePattern.FindAllStringSubmatch(e.logs.String(), -1) {
		codes = append(codes, m[1])
	}
	return codes
}

func (e *env) setupCode() string {
	codes := e.setupCodes()
	if len(codes) == 0 {
		e.t.Fatal("no setup code in the log")
	}
	return codes[len(codes)-1]
}

type issued struct {
	nonce, challenge []byte
}

func (e *env) challenge(action map[string]any) issued {
	e.t.Helper()
	status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": action})
	if status != http.StatusOK {
		e.t.Fatalf("challenge for %v: %d %v", action["kind"], status, resp)
	}
	dec := func(k string) []byte {
		b, err := base64.RawURLEncoding.DecodeString(resp[k].(string))
		if err != nil {
			e.t.Fatal(err)
		}
		return b
	}
	return issued{dec("nonce"), dec("challenge")}
}

// request builds a POST /v1/actions body for action over iss: an assertion by
// signer, a possession assertion by possessor, and extra members.
func (e *env) request(action map[string]any, iss issued, signer, possessor *softpasskey.Credential, extra map[string]any) map[string]any {
	e.t.Helper()
	req := map[string]any{"action": action, "nonce": webauthn.Base64URL(iss.nonce)}
	if signer != nil {
		as, err := signer.Assert(iss.challenge)
		if err != nil {
			e.t.Fatal(err)
		}
		req["assertion"] = as
	}
	if possessor != nil {
		as, err := possessor.Assert(iss.challenge)
		if err != nil {
			e.t.Fatal(err)
		}
		req["possession"] = as
	}
	for k, v := range extra {
		req[k] = v
	}
	return req
}

func (e *env) act(action map[string]any, signer, possessor *softpasskey.Credential, extra map[string]any) (int, map[string]any) {
	e.t.Helper()
	return e.do("POST", "/v1/actions", e.request(action, e.challenge(action), signer, possessor, extra))
}

func (e *env) mustAct(action map[string]any, signer, possessor *softpasskey.Credential, extra map[string]any) map[string]any {
	e.t.Helper()
	status, resp := e.act(action, signer, possessor, extra)
	if status != http.StatusOK {
		e.t.Fatalf("%v: %d %v", action["kind"], status, resp)
	}
	return resp
}

func wantError(t *testing.T, what string, status int, resp map[string]any, wantStatus int, wantCode string) {
	t.Helper()
	if status != wantStatus || resp["error"] != wantCode {
		t.Fatalf("%s: %d %v, want %d %s", what, status, resp, wantStatus, wantCode)
	}
}

// passkey is a software passkey plus what the vault page derives for it.
type passkey struct {
	cred    *softpasskey.Credential
	reg     webauthn.Registration
	salt    []byte
	wrapped []byte
	prf     []byte
}

func (e *env) newPasskey(vaultKey []byte) passkey {
	e.t.Helper()
	// The page chooses the create() challenge; the action does not exist yet.
	cred, reg, err := e.auth.Register(softpasskey.NewPRFSalt())
	if err != nil {
		e.t.Fatal(err)
	}
	p := passkey{cred: cred, reg: reg, salt: softpasskey.NewPRFSalt()}
	p.prf = cred.PRF(p.salt)
	if p.wrapped, err = softpasskey.WrapWithPRF(p.prf, vaultKey); err != nil {
		e.t.Fatal(err)
	}
	return p
}

// fields are the action members that name p; a passkey that approves only
// has no prf_salt and no wrapped_vault_key.
func (p passkey) fields(kind, name string) map[string]any {
	f := map[string]any{
		"kind":          kind,
		"credential_id": webauthn.Base64URL(p.cred.ID),
		"name":          name,
		"public_key":    webauthn.Base64URL(p.reg.PublicKey),
		"alg":           p.reg.Alg,
	}
	if p.salt != nil {
		f["prf_salt"] = webauthn.Base64URL(p.salt)
		f["wrapped_vault_key"] = webauthn.Base64URL(p.wrapped)
	}
	return f
}

// mac is the passkey's record MAC as the vault page computes it at setup
// (D76), with the BE flag of its registration.
func (p passkey) mac(t *testing.T, name string, vaultKey []byte) webauthn.Base64URL {
	t.Helper()
	be := webauthn.BackupEligible(p.reg.AuthenticatorData)
	msg, err := store.Passkey{
		CredentialID: p.cred.ID, Name: name, PublicKey: p.reg.PublicKey, Alg: p.reg.Alg,
		PRFSalt: p.salt, WrappedVaultKey: p.wrapped, BackupEligible: &be,
	}.MACMessage()
	if err != nil {
		t.Fatal(err)
	}
	key, err := vault.NewMACKey(vaultKey)
	if err != nil {
		t.Fatal(err)
	}
	mac, _ := key.RecordMAC(msg)
	return mac
}

func setupAction(p passkey, check []byte) map[string]any {
	a := p.fields(admin.KindVaultSetup, "phone")
	a["vault_check"] = webauthn.Base64URL(check)
	return a
}

// setUp runs vault.setup and returns the first passkey and the vault key.
func (e *env) setUp() (passkey, []byte) {
	e.t.Helper()
	vaultKey := softpasskey.NewVaultKey()
	first := e.newPasskey(vaultKey)
	check, _ := vault.SealVaultCheck(vaultKey)
	e.mustAct(setupAction(first, check), nil, first.cred, map[string]any{
		"registration": first.reg, "setup_code": e.setupCode(), "passkey_mac": first.mac(e.t, "phone", vaultKey),
	})
	return first, vaultKey
}

func unlockAction(seconds int) map[string]any {
	return map[string]any{"kind": admin.KindVaultUnlock, "duration_s": seconds}
}

// unlock unwraps the vault key with p's PRF output, as the page does, and unlocks.
func (e *env) unlock(p passkey, seconds int) {
	e.t.Helper()
	key, err := softpasskey.UnwrapWithPRF(p.prf, p.wrapped)
	if err != nil {
		e.t.Fatal(err)
	}
	e.mustAct(unlockAction(seconds), p.cred, nil, map[string]any{"vault_key": webauthn.Base64URL(key)})
}

func credentialPut(id string, ciphertext []byte) map[string]any {
	gh := presets.GitHub()
	sum := sha256.Sum256(ciphertext)
	return map[string]any{
		"kind":              admin.KindCredentialPut,
		"id":                id,
		"ciphertext_sha256": hex.EncodeToString(sum[:]),
		"allow":             gh.Allow,
		"deny":              gh.Deny,
		"inject":            gh.Inject,
		"gate":              "github",
		"group":             "",
		"env":               []string{"GH_TOKEN"},
	}
}

func tokenMint() map[string]any {
	return map[string]any{
		"kind":         admin.KindTokenMint,
		"agent_id":     "laptop-claude",
		"credentials":  []string{"github-main"},
		"ttl_s":        3600,
		"source_cidrs": []string{"203.0.113.0/24"},
	}
}

type happyPath struct {
	first, second passkey
	vaultKey      []byte
	secret        []byte
	ciphertext    []byte
	token         string
}

// runHappyPath: setup → unlock → credential put → token mint → passkey add →
// lock → unlock with the second passkey.
func (e *env) runHappyPath() happyPath {
	e.t.Helper()
	var hp happyPath
	hp.first, hp.vaultKey = e.setUp()
	if e.vault.State() != vault.Locked {
		e.t.Fatalf("after setup: %s", e.vault.State())
	}
	e.unlock(hp.first, 3600)

	hp.secret = []byte("ghp_generated_" + hex.EncodeToString(softpasskey.NewPRFSalt()))
	hp.ciphertext, _ = vault.SealCredential(hp.vaultKey, "github-main", hp.secret)
	e.mustAct(credentialPut("github-main", hp.ciphertext), hp.first.cred, nil,
		map[string]any{"ciphertext": webauthn.Base64URL(hp.ciphertext)})

	resp := e.mustAct(tokenMint(), hp.first.cred, nil, nil)
	hp.token = resp["token"].(string)

	hp.second = e.newPasskey(hp.vaultKey)
	e.mustAct(hp.second.fields(admin.KindPasskeyAdd, "laptop"), hp.first.cred, hp.second.cred,
		map[string]any{"registration": hp.second.reg})

	e.mustAct(map[string]any{"kind": admin.KindVaultLock}, hp.first.cred, nil, nil)
	if e.vault.State() != vault.Locked {
		e.t.Fatalf("after lock: %s", e.vault.State())
	}
	e.unlock(hp.second, 600)
	return hp
}

func TestHappyPath(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	status, resp := e.do("GET", "/v1/status", nil)
	if status != 200 || resp["setup_needed"] != true || resp["vault"] != "uninitialized" {
		t.Fatalf("status before setup = %d %v", status, resp)
	}
	hp := e.runHappyPath()

	_, resp = e.do("GET", "/v1/status", nil)
	if resp["vault"] != "unlocked" || resp["setup_needed"] != false || resp["window_ends_at"] == nil {
		t.Fatalf("status = %v", resp)
	}
	if n := len(resp["passkeys"].([]any)); n != 2 {
		t.Fatalf("status passkeys = %d", n)
	}

	// The token authenticates and its record MAC verifies.
	id, secret, err := store.ParseToken(hp.token)
	if err != nil {
		t.Fatal(err)
	}
	tok, ok := e.store.Token(id)
	if !ok || !tok.Accepts(secret, e.clock.Now(), netip.MustParseAddr("203.0.113.9")) {
		t.Fatalf("minted token does not authenticate: %+v", tok)
	}
	if err := store.CheckTokenMAC(e.vault, tok); err != nil {
		t.Fatalf("token MAC: %v", err)
	}

	// The credential survives a reload and opens only through its record MAC.
	reloaded, err := store.Open(e.dir)
	if err != nil {
		t.Fatal(err)
	}
	cred, _ := reloaded.Credential("github-main")
	got, err := store.OpenCredential(e.vault, cred)
	if err != nil || !bytes.Equal(got, hp.secret) {
		t.Fatalf("open credential = %q, %v", got, err)
	}

	// Window expiry appends vault.expire.
	e.clock.Advance(601 * time.Second)
	if e.vault.State() != vault.Locked {
		t.Fatal("window did not expire")
	}

	// The audit chain and every assertion re-verify, and every stored passkey is
	// one the log added.
	n, err := server.VerifyAudit(e.dir)
	if err != nil {
		t.Fatal(err)
	}
	// setup, unlock, put, mint, add, lock, unlock, expire
	if n != 8 {
		t.Fatalf("audit records = %d, want 8", n)
	}
	_, resp = e.do("GET", "/v1/audit", nil)
	records := resp["records"].([]any)
	if last := records[len(records)-1].(map[string]any); last["kind"] != audit.KindExpire {
		t.Fatalf("last audit record = %v", last)
	}

	// D118: a fetch.get record verifies without a passkey, and the audit read
	// serves its action unchanged.
	get, err := audit.FetchGet(e.clock.Now(), "github", "github-main", "api.github.com:443", "/repos/o/r/compare/a...b", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.audit.Append(get); err != nil {
		t.Fatal(err)
	}
	if n, err := server.VerifyAudit(e.dir); err != nil || n != 9 {
		t.Fatalf("VerifyAudit after fetch.get = %d, %v", n, err)
	}
	_, resp = e.do("GET", "/v1/audit?limit=1", nil)
	last := resp["records"].([]any)[0].(map[string]any)
	action, _ := json.Marshal(last["action"])
	if last["kind"] != audit.KindFetchGet || last["passkey_id"] != nil || string(action) != string(get.Action) {
		t.Fatalf("fetch.get audit record = %v", last)
	}
}

// The audit read's fetch parameter keeps vault transitions and access changes
// in view past any number of fetch.get and fetch.call records, and serves
// those on their own, oldest first like the unfiltered read.
func TestAuditFetchFilter(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	p, _ := e.setUp()
	e.unlock(p, 600)
	for i := range 150 {
		get, err := audit.FetchGet(e.clock.Now(), "github", "github-main", "api.github.com:443", "/p/"+strconv.Itoa(i), "")
		if err != nil {
			t.Fatal(err)
		}
		if err := e.audit.Append(get); err != nil {
			t.Fatal(err)
		}
	}
	for _, op := range []string{"iam:GetRole", "sts:GetCallerIdentity"} {
		call, err := audit.FetchCall(e.clock.Now(), "aws", "aws-main", "iam.amazonaws.com:443", op)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.audit.Append(call); err != nil {
			t.Fatal(err)
		}
	}
	read := func(query string) []string {
		t.Helper()
		status, resp := e.do("GET", "/v1/audit"+query, nil)
		if status != 200 {
			t.Fatalf("GET /v1/audit%s = %d %v", query, status, resp)
		}
		var body struct {
			Records []struct {
				Kind   string
				Action json.RawMessage
			}
		}
		if err := json.Unmarshal([]byte(e.responses[len(e.responses)-1]), &body); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, rec := range body.Records {
			label := rec.Kind
			switch rec.Kind {
			case audit.KindFetchGet:
				var a audit.FetchGetAction
				if err := json.Unmarshal(rec.Action, &a); err != nil {
					t.Fatal(err)
				}
				label += " " + a.Path
			case audit.KindFetchCall:
				var a audit.FetchCallAction
				if err := json.Unmarshal(rec.Action, &a); err != nil {
					t.Fatal(err)
				}
				label += " " + a.Operation
			}
			got = append(got, label)
		}
		return got
	}
	if got := read(""); len(got) != 100 || slices.ContainsFunc(got, func(k string) bool { return !strings.HasPrefix(k, "fetch.") }) {
		t.Fatalf("unfiltered read = %v, want 100 fetch records", got)
	}
	want := []string{admin.KindVaultSetup, admin.KindVaultUnlock}
	if got := read("?fetch=exclude"); !slices.Equal(got, want) {
		t.Fatalf("fetch=exclude = %v, want %v", got, want)
	}
	if got := read("?fetch=exclude&limit=1"); !slices.Equal(got, want[1:]) {
		t.Fatalf("fetch=exclude&limit=1 = %v, want %v", got, want[1:])
	}
	want = []string{"fetch.get /p/149", "fetch.call iam:GetRole", "fetch.call sts:GetCallerIdentity"}
	if got := read("?fetch=only&limit=3"); !slices.Equal(got, want) {
		t.Fatalf("fetch=only&limit=3 = %v, want %v", got, want)
	}
	for _, q := range []string{"?fetch=all", "?fetch=fetch.get", "?fetch=EXCLUDE"} {
		status, resp := e.do("GET", "/v1/audit"+q, nil)
		wantError(t, q, status, resp, 400, "bad_request")
	}
}

func TestAuditPagination(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	p, _ := e.setUp()
	// Emit enough non-fetch and fetch records to span multiple pages.
	e.unlock(p, 600)
	e.mustAct(map[string]any{"kind": admin.KindVaultLock}, p.cred, nil, nil)
	e.unlock(p, 600)
	e.mustAct(map[string]any{"kind": admin.KindVaultLock}, p.cred, nil, nil)
	e.unlock(p, 600)
	for i := range 5 {
		get, err := audit.FetchGet(e.clock.Now(), "github", "github-main", "api.github.com:443", "/p/"+strconv.Itoa(i), "")
		if err != nil {
			t.Fatal(err)
		}
		if err := e.audit.Append(get); err != nil {
			t.Fatal(err)
		}
	}

	type pageBody struct {
		Records    []json.RawMessage `json:"records"`
		NextBefore *int              `json:"next_before"`
	}
	getPage := func(query string) pageBody {
		t.Helper()
		status, resp := e.do("GET", "/v1/audit"+query, nil)
		if status != 200 {
			t.Fatalf("GET /v1/audit%s = %d %v", query, status, resp)
		}
		var b pageBody
		if err := json.Unmarshal([]byte(e.responses[len(e.responses)-1]), &b); err != nil {
			t.Fatal(err)
		}
		return b
	}
	keyOf := func(raw json.RawMessage) string {
		t.Helper()
		var r struct {
			Prev string `json:"prev"`
			Kind string `json:"kind"`
			Time string `json:"time"`
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatal(err)
		}
		return r.Prev + "\x00" + r.Kind + "\x00" + r.Time
	}

	// Walk all three filter modes with limit=2, appending new records after page 1.
	for _, tc := range []struct {
		name   string
		fetch  string
		wantN  int
		append func()
	}{
		{
			name:  "unfiltered",
			fetch: "",
			wantN: 11, // setup, 3x unlock, 2x lock, 5x fetch.get
			append: func() {
				g, err := audit.FetchGet(e.clock.Now(), "github", "github-main", "api.github.com:443", "/during-walk-all", "")
				if err != nil {
					t.Fatal(err)
				}
				if err := e.audit.Append(g); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name:  "exclude",
			fetch: "exclude",
			wantN: 6, // setup, 3x unlock, 2x lock
			append: func() {
				e.mustAct(map[string]any{"kind": admin.KindVaultLock}, p.cred, nil, nil)
				e.unlock(p, 600)
			},
		},
		{
			name:  "only",
			fetch: "only",
			wantN: 6, // 5 initial + /during-walk-all
			append: func() {
				c, err := audit.FetchCall(e.clock.Now(), "aws", "aws-main", "iam.amazonaws.com:443", "iam:GetRole")
				if err != nil {
					t.Fatal(err)
				}
				if err := e.audit.Append(c); err != nil {
					t.Fatal(err)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seen := map[string]bool{}
			var collected []json.RawMessage
			var before *int
			pages := 0
			for {
				q := "?limit=2"
				if tc.fetch != "" {
					q += "&fetch=" + tc.fetch
				}
				if before != nil {
					q += "&before=" + strconv.Itoa(*before)
				}
				page := getPage(q)
				pages++
				for _, raw := range page.Records {
					k := keyOf(raw)
					if seen[k] {
						t.Fatalf("duplicate record across pages: %s", k)
					}
					seen[k] = true
				}
				// Verify oldest-first within page; prepend onto collected.
				collected = append(append([]json.RawMessage{}, page.Records...), collected...)
				if pages == 1 {
					tc.append()
				}
				if page.NextBefore == nil {
					break
				}
				if *page.NextBefore <= 0 {
					t.Fatalf("next_before = %d, want > 0", *page.NextBefore)
				}
				if before != nil && *page.NextBefore >= *before {
					t.Fatalf("next_before did not advance: %d >= %d", *page.NextBefore, *before)
				}
				before = page.NextBefore
				if pages > 20 {
					t.Fatal("pagination did not terminate")
				}
			}
			if len(collected) != tc.wantN {
				t.Fatalf("collected %d records, want %d", len(collected), tc.wantN)
			}
			// Older pages must keep vault.setup secrets redacted.
			if tc.fetch != "only" {
				var setup struct {
					Kind   string                     `json:"kind"`
					Action map[string]json.RawMessage `json:"action"`
				}
				if err := json.Unmarshal(collected[0], &setup); err != nil {
					t.Fatal(err)
				}
				if setup.Kind != admin.KindVaultSetup {
					t.Fatalf("oldest record kind = %s, want %s", setup.Kind, admin.KindVaultSetup)
				}
				for _, m := range []string{"wrapped_vault_key", "vault_check"} {
					if _, leaked := setup.Action[m]; leaked {
						t.Fatalf("older page leaked raw %s", m)
					}
					if _, hashed := setup.Action[m+"_sha256"]; !hashed {
						t.Fatalf("older page missing %s_sha256", m)
					}
				}
			}
		})
	}

	// Verify next_before is null when only non-matching records exist below the page.
	e2 := newEnv(t)
	p2, _ := e2.setUp()
	g, err := audit.FetchGet(e2.clock.Now(), "github", "github-main", "api.github.com:443", "/old-fetch", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := e2.audit.Append(g); err != nil {
		t.Fatal(err)
	}
	e2.unlock(p2, 600)
	// lines: [setup, fetch, unlock] -> fetch=only&limit=1 returns [fetch], next_before must be null.
	_, resp := e2.do("GET", "/v1/audit?fetch=only&limit=1", nil)
	if resp["next_before"] != nil {
		t.Fatalf("fetch=only&limit=1 next_before = %v, want nil", resp["next_before"])
	}

	// Boundary cases on e.
	zero := getPage("?before=0")
	if len(zero.Records) != 0 || zero.NextBefore != nil {
		t.Fatalf("before=0 = %d records, next_before %v; want 0, nil", len(zero.Records), zero.NextBefore)
	}
	all := getPage("?limit=1000")
	huge := getPage("?limit=1000&before=999999")
	if len(huge.Records) != len(all.Records) || huge.NextBefore != nil {
		t.Fatalf("before=999999 = %d records, next_before %v; want %d, nil", len(huge.Records), huge.NextBefore, len(all.Records))
	}

	for _, q := range []string{"?before=", "?before=-1", "?before=+1", "?before=abc", "?before=1.5", "?before=999999999999999999999999999999"} {
		status, resp := e.do("GET", "/v1/audit"+q, nil)
		wantError(t, q, status, resp, 400, "bad_request")
	}

	// Read-cookie guard applies when before is supplied.
	savedCookie := e.readCookie
	e.readCookie = ""
	status, resp := e.do("GET", "/v1/audit?before=1", nil)
	wantError(t, "before without cookie", status, resp, http.StatusUnauthorized, "read_tap_needed")
	e.readCookie = savedCookie
}

// D101: audit verify takes passkeys only from the log, so a passkey written
// into state.json outside the admin API fails it, with or without records
// signed by that passkey.
func TestAuditVerifyRejectsPasskeyTheLogNeverAdded(t *testing.T) {
	t.Parallel()
	for _, withRecord := range []bool{false, true} {
		e := newEnv(t)
		_, vaultKey := e.setUp()
		if _, err := server.VerifyAudit(e.dir); err != nil {
			t.Fatalf("after setup: %v", err)
		}
		forged := e.newPasskey(vaultKey)
		disk, err := store.Open(e.dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := disk.Update(func(st *store.State) error {
			st.Passkeys = append(st.Passkeys, store.Passkey{
				CredentialID: forged.cred.ID, Name: "forged", PublicKey: forged.reg.PublicKey, Alg: forged.reg.Alg,
				PRFSalt: forged.salt, WrappedVaultKey: forged.wrapped, MAC: make([]byte, 32),
			})
			st.StateSeq++
			st.StateMAC = make([]byte, 32)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if withRecord {
			action, err := webauthn.CanonicalAction([]byte(`{"kind":"token.revoke","id":"AAAAAAAAAAA"}`))
			if err != nil {
				t.Fatal(err)
			}
			nonce := bytes.Repeat([]byte{7}, 32)
			challenge, _ := webauthn.ChallengeFor(action, nonce)
			assertion, err := forged.cred.Assert(challenge)
			if err != nil {
				t.Fatal(err)
			}
			if err := e.audit.Append(audit.Entry{Time: e.clock.Now(), PasskeyID: forged.cred.ID, Kind: "token.revoke", Action: action, Nonce: nonce, Assertion: &assertion}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := server.VerifyAudit(e.dir); err == nil {
			t.Errorf("record signed by the forged passkey %v: audit verify passed", withRecord)
		}
	}
}

func TestSetupCode(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vaultKey := softpasskey.NewVaultKey()
	first := e.newPasskey(vaultKey)
	check, _ := vault.SealVaultCheck(vaultKey)
	setup := func(code string) (int, map[string]any) {
		return e.act(setupAction(first, check), nil, first.cred, map[string]any{
			"registration": first.reg, "setup_code": code, "passkey_mac": first.mac(t, "phone", vaultKey),
		})
	}
	initial := e.setupCode()
	// A code lasts 15 minutes, and the log says until when.
	if want := "setup_code=" + initial + " valid_until=" + e.clock.Now().Add(15*time.Minute).Format(time.RFC3339); !strings.Contains(e.logs.String(), want) {
		t.Fatalf("the log lacks %q", want)
	}

	// Wrong codes are rejected and never replace the logged code (D78).
	for range 20 {
		status, resp := setup("AAAAAAAAAAAAAAAAAAAAAAAAAA")
		wantError(t, "wrong code", status, resp, 403, "setup_code")
	}
	if codes := e.setupCodes(); len(codes) != 1 || codes[0] != initial {
		t.Fatalf("wrong attempts rotated the code: %v", codes)
	}

	// An expired code is replaced at the next attempt.
	e.clock.Advance(15 * time.Minute)
	status, resp := setup(initial)
	wantError(t, "expired code", status, resp, 403, "setup_code")
	fresh := e.setupCode()
	if fresh == initial {
		t.Fatal("expired code was not replaced")
	}

	if status, resp := setup(fresh); status != 200 {
		t.Fatalf("setup with the fresh code: %d %v", status, resp)
	}

	// Setup twice: rejected, and no code is valid any more.
	second := e.newPasskey(vaultKey)
	status, resp = e.act(setupAction(second, check), nil, second.cred, map[string]any{
		"registration": second.reg, "setup_code": fresh, "passkey_mac": second.mac(t, "phone", vaultKey),
	})
	wantError(t, "setup twice", status, resp, 409, "already_set_up")
	if n := len(e.store.Snapshot().Passkeys); n != 1 {
		t.Fatalf("passkeys after second setup = %d", n)
	}

	// Each code was logged exactly once and never returned.
	seen := map[string]int{}
	for _, c := range e.setupCodes() {
		seen[c]++
	}
	for c, n := range seen {
		if n != 1 {
			t.Errorf("setup code logged %d times", n)
		}
		for _, body := range e.responses {
			if strings.Contains(body, c) {
				t.Errorf("a response contains a setup code: %s", body)
			}
		}
	}
	e.do("GET", "/v1/status", nil)
	if len(e.setupCodes()) != len(seen) {
		t.Fatal("a code was logged after setup")
	}
}

func TestSetupProofs(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vaultKey := softpasskey.NewVaultKey()
	first := e.newPasskey(vaultKey)
	other := e.newPasskey(vaultKey)
	check, _ := vault.SealVaultCheck(vaultKey)

	// Possession by a different passkey than the one registered.
	mac := first.mac(t, "phone", vaultKey)
	status, resp := e.act(setupAction(first, check), nil, other.cred, map[string]any{"registration": first.reg, "setup_code": e.setupCode(), "passkey_mac": mac})
	wantError(t, "possession by another passkey", status, resp, 401, "possession_failed")

	// A registration for a different passkey than the action names.
	status, resp = e.act(setupAction(first, check), nil, first.cred, map[string]any{"registration": other.reg, "setup_code": e.setupCode(), "passkey_mac": mac})
	wantError(t, "registration for another passkey", status, resp, 400, "bad_request")

	// An assertion member is not part of setup.
	status, resp = e.act(setupAction(first, check), first.cred, first.cred, map[string]any{"registration": first.reg, "setup_code": e.setupCode(), "passkey_mac": mac})
	wantError(t, "assertion on setup", status, resp, 400, "bad_request")

	// The first passkey's MAC is required.
	status, resp = e.act(setupAction(first, check), nil, first.cred, map[string]any{"registration": first.reg, "setup_code": e.setupCode()})
	wantError(t, "no passkey_mac", status, resp, 400, "bad_request")

	// A malformed vault check.
	status, resp = e.do("POST", "/v1/challenges", map[string]any{"action": setupAction(first, []byte("short"))})
	wantError(t, "malformed vault check", status, resp, 400, "bad_request")

	if e.vault.State() != vault.Uninitialized {
		t.Fatal("a rejected setup changed the vault")
	}
}

func TestActionSwappedAndReplay(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	key := webauthn.Base64URL(vaultKey)

	// The person approves 60 s; the request asks for 3600 s with that approval.
	approved := e.challenge(unlockAction(60))
	req := e.request(unlockAction(60), approved, first.cred, nil, map[string]any{"vault_key": key})
	req["action"] = unlockAction(3600)
	status, resp := e.do("POST", "/v1/actions", req)
	wantError(t, "swapped action", status, resp, 401, "assertion_failed")
	if e.vault.State() != vault.Locked {
		t.Fatal("swapped action unlocked the vault")
	}
	// A failed assertion does not use the nonce up (D77); a verified one does.
	req["action"] = unlockAction(60)
	if status, resp := e.do("POST", "/v1/actions", req); status != 200 {
		t.Fatalf("nonce after failed attempt: %d %v", status, resp)
	}
	status, resp = e.do("POST", "/v1/actions", req)
	wantError(t, "nonce after success", status, resp, 401, "bad_nonce")
	e.mustAct(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)

	// A challenge for one kind used for another.
	iss := e.challenge(map[string]any{"kind": admin.KindVaultLock})
	req = e.request(map[string]any{"kind": admin.KindVaultLock}, iss, first.cred, nil, nil)
	req["action"] = map[string]any{"kind": admin.KindTokenRevoke, "id": "AAAAAAAAAAA"}
	status, resp = e.do("POST", "/v1/actions", req)
	// The nonce is bound to its kind (D77).
	wantError(t, "other kind", status, resp, 401, "bad_nonce")

	// Replay: the same request twice.
	iss = e.challenge(unlockAction(60))
	req = e.request(unlockAction(60), iss, first.cred, nil, map[string]any{"vault_key": key})
	if status, resp := e.do("POST", "/v1/actions", req); status != 200 {
		t.Fatalf("unlock: %d %v", status, resp)
	}
	e.mustAct(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)
	status, resp = e.do("POST", "/v1/actions", req)
	wantError(t, "replayed nonce", status, resp, 401, "bad_nonce")
	if e.vault.State() != vault.Locked {
		t.Fatal("replay unlocked the vault")
	}

	// An expired challenge.
	iss = e.challenge(unlockAction(60))
	e.clock.Advance(5 * time.Minute)
	status, resp = e.do("POST", "/v1/actions", e.request(unlockAction(60), iss, first.cred, nil, map[string]any{"vault_key": key}))
	wantError(t, "expired nonce", status, resp, 401, "bad_nonce")
}

func TestUnknownPasskey(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, vaultKey := e.setUp()
	stranger := e.newPasskey(vaultKey)
	key, _ := softpasskey.UnwrapWithPRF(stranger.prf, stranger.wrapped)
	status, resp := e.act(unlockAction(60), stranger.cred, nil, map[string]any{"vault_key": webauthn.Base64URL(key)})
	wantError(t, "unknown passkey", status, resp, 401, "unknown_passkey")
	if e.vault.State() != vault.Locked {
		t.Fatal("unknown passkey unlocked the vault")
	}
}

func TestUnlockWrongVaultKey(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	records := countAudit(t, e)
	status, resp := e.act(unlockAction(60), first.cred, nil, map[string]any{"vault_key": webauthn.Base64URL(softpasskey.NewVaultKey())})
	wantError(t, "wrong vault key", status, resp, 403, "wrong_vault_key")
	if e.vault.State() != vault.Locked {
		t.Fatal("wrong vault key unlocked")
	}
	if countAudit(t, e) != records {
		t.Fatal("a rejected unlock was audited")
	}
	status, resp = e.act(unlockAction(60), first.cred, nil, map[string]any{"vault_key": webauthn.Base64URL([]byte("short"))})
	wantError(t, "short vault key", status, resp, 400, "bad_request")
}

func countAudit(t *testing.T, e *env) int {
	t.Helper()
	n, err := audit.VerifyChain(filepath.Join(e.dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestCredentialPutRejects(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	secret := []byte("ghp_generated")
	ct, _ := vault.SealCredential(vaultKey, "github-main", secret)
	put := func(action map[string]any, ciphertext []byte) (int, map[string]any) {
		return e.act(action, first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ciphertext)})
	}

	status, resp := put(credentialPut("github-main", ct), ct)
	wantError(t, "put while locked", status, resp, 409, "vault_locked")

	e.unlock(first, 600)
	otherKey, _ := vault.SealCredential(softpasskey.NewVaultKey(), "github-main", secret)
	status, resp = put(credentialPut("github-main", otherKey), otherKey)
	wantError(t, "ciphertext under another key", status, resp, 400, "bad_request")

	otherID, _ := vault.SealCredential(vaultKey, "github-other", secret)
	status, resp = put(credentialPut("github-main", otherID), otherID)
	wantError(t, "ciphertext for another id", status, resp, 400, "bad_request")

	empty, _ := vault.SealCredential(vaultKey, "github-main", nil)
	status, resp = put(credentialPut("github-main", empty), empty)
	wantError(t, "empty secret", status, resp, 400, "bad_request")

	other, _ := vault.SealCredential(vaultKey, "github-main", []byte("ghp_other"))
	status, resp = put(credentialPut("github-main", ct), other)
	wantError(t, "hash mismatch", status, resp, 400, "bad_request")

	for name, edit := range map[string]func(a map[string]any){
		"no inject for a host": func(a map[string]any) { a["inject"] = presets.GitHub().Inject[:1] },
		"bad rule": func(a map[string]any) {
			a["allow"] = []map[string]any{{"host": "API.github.com", "methods": []string{"GET"}, "path": "/"}}
		},
		"null deny": func(a map[string]any) { a["deny"] = nil },
		"query scheme": func(a map[string]any) {
			a["inject"] = []map[string]any{{"host": "api.github.com", "scheme": "query", "name": "key"}}
			a["allow"] = []map[string]any{{"host": "api.github.com", "methods": []string{"GET"}, "path": "/"}}
		},
		"missing member": func(a map[string]any) { delete(a, "gate") },
		"unknown gate":   func(a map[string]any) { a["gate"] = "nobody" },
		"missing group":  func(a map[string]any) { delete(a, "group") },
		"extra member":   func(a map[string]any) { a["note"] = "x" },
		"folded case":    func(a map[string]any) { a["ID"] = a["id"]; delete(a, "id") },
	} {
		a := credentialPut("github-main", ct)
		edit(a)
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": a})
		wantError(t, name, status, resp, 400, "bad_request")
	}
	if len(e.store.Snapshot().Credentials) != 0 {
		t.Fatal("a rejected put was stored")
	}
}

func TestPasskeyRules(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	remove := func(p passkey) map[string]any {
		return map[string]any{"kind": admin.KindPasskeyRemove, "credential_id": webauthn.Base64URL(p.cred.ID)}
	}
	status, resp := e.act(remove(first), first.cred, nil, nil)
	wantError(t, "remove while locked", status, resp, 409, "vault_locked")

	second := e.newPasskey(vaultKey)
	add := second.fields(admin.KindPasskeyAdd, "laptop")
	status, resp = e.act(add, first.cred, second.cred, map[string]any{"registration": second.reg})
	wantError(t, "add while locked", status, resp, 409, "vault_locked")

	e.unlock(first, 600)
	status, resp = e.act(remove(first), first.cred, nil, nil)
	wantError(t, "remove last passkey", status, resp, 409, "last_passkey")
	status, resp = e.act(add, first.cred, first.cred, map[string]any{"registration": second.reg})
	wantError(t, "add without possession", status, resp, 401, "possession_failed")
	e.mustAct(add, first.cred, second.cred, map[string]any{"registration": second.reg})
	status, resp = e.act(add, first.cred, second.cred, map[string]any{"registration": second.reg})
	wantError(t, "add twice", status, resp, 409, "passkey_exists")

	// The second passkey removes the first once the security delay has
	// passed (C289); then it is the last one.
	id := e.mustAct(remove(first), second.cred, nil, nil)["pending"].(map[string]any)["id"]
	e.clock.Advance(store.SecurityDelay)
	e.unlock(second, 600)
	e.mustAct(map[string]any{"kind": admin.KindSecurityFinish, "id": id}, second.cred, nil, nil)
	status, resp = e.act(remove(second), second.cred, nil, nil)
	wantError(t, "remove the new last passkey", status, resp, 409, "last_passkey")
	status, resp = e.act(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)
	wantError(t, "removed passkey", status, resp, 401, "unknown_passkey")
}

func TestTokenRules(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	status, resp := e.act(tokenMint(), first.cred, nil, nil)
	wantError(t, "mint while locked", status, resp, 409, "vault_locked")

	e.unlock(first, 600)
	status, resp = e.act(tokenMint(), first.cred, nil, nil)
	wantError(t, "mint for a missing credential", status, resp, 400, "bad_request")

	ct, _ := vault.SealCredential(vaultKey, "github-main", []byte("ghp_x"))
	e.mustAct(credentialPut("github-main", ct), first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
	for name, edit := range map[string]func(map[string]any){
		"no source cidrs":       func(a map[string]any) { a["source_cidrs"] = []string{} },
		"ttl over max":          func(a map[string]any) { a["ttl_s"] = int64(admin.DefaultMaxTokenTTL/time.Second) + 1 },
		"uncanonical cidr":      func(a map[string]any) { a["source_cidrs"] = []string{"203.0.113.7/24"} },
		"fractional ttl":        func(a map[string]any) { a["ttl_s"] = 1.5 },
		"machine name with ':'": func(a map[string]any) { a["agent_id"] = "a:b" },
	} {
		a := tokenMint()
		edit(a)
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": a})
		wantError(t, name, status, resp, 400, "bad_request")
	}
	resp = e.mustAct(tokenMint(), first.cred, nil, nil)
	id := resp["id"].(string)
	e.mustAct(map[string]any{"kind": admin.KindTokenRevoke, "id": id}, first.cred, nil, nil)
	if _, ok := e.store.Token(id); ok {
		t.Fatal("revoked token still stored")
	}
	status, resp = e.act(map[string]any{"kind": admin.KindTokenRevoke, "id": id}, first.cred, nil, nil)
	wantError(t, "revoke twice", status, resp, 404, "not_found")
}

func tokenRenew(id string, ttl int64) map[string]any {
	return map[string]any{"kind": admin.KindTokenRenew, "id": id, "ttl_s": ttl}
}

func TestTokenRenew(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	status, resp := e.act(tokenRenew("AAAAAAAAAAA", 3600), first.cred, nil, nil)
	wantError(t, "renew while locked", status, resp, 409, "vault_locked")

	e.unlock(first, 3600)
	ct, _ := vault.SealCredential(vaultKey, "github-main", []byte("ghp_x"))
	e.mustAct(credentialPut("github-main", ct), first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
	resp = e.mustAct(tokenMint(), first.cred, nil, nil)
	id, secret, err := store.ParseToken(resp["token"].(string))
	if err != nil {
		t.Fatal(err)
	}
	minted, _ := e.store.Token(id)
	agentAddr := netip.MustParseAddr("203.0.113.9")

	maxTTL := int64(admin.DefaultMaxTokenTTL / time.Second)
	for name, a := range map[string]map[string]any{
		"ttl over max":   tokenRenew(id, maxTTL+1),
		"zero ttl":       tokenRenew(id, 0),
		"fractional ttl": {"kind": admin.KindTokenRenew, "id": id, "ttl_s": 1.5},
		"bad id":         tokenRenew("short", 3600),
		"token_id":       {"kind": admin.KindTokenRenew, "token_id": id, "ttl_s": 3600},
	} {
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": a})
		wantError(t, name, status, resp, 400, "bad_request")
	}
	status, resp = e.act(tokenRenew("AAAAAAAAAAA", 3600), first.cred, nil, nil)
	wantError(t, "renew an unknown token", status, resp, 404, "not_found")

	// An expired token renews: only its expiry and record MAC change, the
	// agent machine's secret works again, and the state counts the change.
	e.clock.Advance(2 * time.Hour)
	if minted.Accepts(secret, e.clock.Now(), agentAddr) {
		t.Fatal("token still accepted after its ttl")
	}
	e.unlock(first, 3600)
	seq := e.store.Snapshot().StateSeq
	resp = e.mustAct(tokenRenew(id, maxTTL), first.cred, nil, nil)
	wantExpiry := e.clock.Now().Add(admin.DefaultMaxTokenTTL)
	if resp["id"] != id || resp["agent_id"] != "laptop-claude" || resp["expires_at"] != wantExpiry.Format(time.RFC3339Nano) {
		t.Fatalf("renew response = %v, want expiry %s", resp, wantExpiry)
	}
	renewed, _ := e.store.Token(id)
	if !renewed.ExpiresAt.Equal(wantExpiry) {
		t.Fatalf("renewed expiry = %s, want %s", renewed.ExpiresAt, wantExpiry)
	}
	same := renewed
	same.ExpiresAt, same.MAC = minted.ExpiresAt, minted.MAC
	if !reflect.DeepEqual(same, minted) {
		t.Fatalf("renew changed more than the expiry:\n%+v\n%+v", renewed, minted)
	}
	if bytes.Equal(renewed.MAC, minted.MAC) {
		t.Fatal("renew kept the old record MAC")
	}
	if err := store.CheckTokenMAC(e.vault, renewed); err != nil {
		t.Fatalf("renewed token MAC: %v", err)
	}
	if err := e.store.Snapshot().CheckRecords(e.vault); err != nil {
		t.Fatalf("state after renew: %v", err)
	}
	if got := e.store.Snapshot().StateSeq; got != seq+1 {
		t.Fatalf("state_seq after renew = %d, want %d", got, seq+1)
	}
	if !renewed.Accepts(secret, e.clock.Now(), agentAddr) {
		t.Fatal("renewed token does not authenticate")
	}
	_, resp = e.do("GET", "/v1/audit?limit=1", nil)
	if last := resp["records"].([]any)[0].(map[string]any); last["kind"] != admin.KindTokenRenew {
		t.Fatalf("last audit record = %v", last)
	}
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatal(err)
	}

	e.mustAct(map[string]any{"kind": admin.KindTokenRevoke, "id": id}, first.cred, nil, nil)
	status, resp = e.act(tokenRenew(id, 3600), first.cred, nil, nil)
	wantError(t, "renew a revoked token", status, resp, 404, "not_found")
}

// tokenReplace is tokenMint as a token.replace that revokes id.
func tokenReplace(id string) map[string]any {
	a := tokenMint()
	a["kind"] = admin.KindTokenReplace
	a["revokes"] = id
	return a
}

// TestTokenReplace: one assertion mints a token and revokes a stored one, in
// one commit and one audit record, or does neither (C176).
func TestTokenReplace(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	status, resp := e.act(tokenReplace("AAAAAAAAAAA"), first.cred, nil, nil)
	wantError(t, "replace while locked", status, resp, 409, "vault_locked")

	e.unlock(first, 3600)
	ct, _ := vault.SealCredential(vaultKey, "github-main", []byte("ghp_x"))
	e.mustAct(credentialPut("github-main", ct), first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
	old := e.mustAct(tokenMint(), first.cred, nil, nil)["id"].(string)

	noRevokes := tokenReplace(old)
	delete(noRevokes, "revokes")
	for name, a := range map[string]map[string]any{
		"no revokes":  noRevokes,
		"bad revokes": tokenReplace("short"),
		"ttl over max": func() map[string]any {
			a := tokenReplace(old)
			a["ttl_s"] = int64(admin.DefaultMaxTokenTTL/time.Second) + 1
			return a
		}(),
		"revoke as id": func() map[string]any { a := tokenReplace(old); delete(a, "revokes"); a["id"] = old; return a }(),
	} {
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": a})
		wantError(t, name, status, resp, 400, "bad_request")
	}
	seq := e.store.Snapshot().StateSeq
	status, resp = e.act(tokenReplace("AAAAAAAAAAA"), first.cred, nil, nil)
	wantError(t, "replace an unknown token", status, resp, 404, "not_found")
	if got := e.store.Snapshot(); got.StateSeq != seq || len(got.Tokens) != 1 {
		t.Fatalf("a refused replace changed the state: seq %d, %d tokens", got.StateSeq, len(got.Tokens))
	}

	resp = e.mustAct(tokenReplace(old), first.cred, nil, nil)
	id, secret, err := store.ParseToken(resp["token"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if resp["id"] != id || id == old || resp["revoked"] != old || resp["agent_id"] != "laptop-claude" {
		t.Fatalf("replace response = %v", resp)
	}
	if _, ok := e.store.Token(old); ok {
		t.Fatal("the replaced token is still stored")
	}
	minted, ok := e.store.Token(id)
	if !ok || !minted.Accepts(secret, e.clock.Now(), netip.MustParseAddr("203.0.113.9")) {
		t.Fatalf("the new token is missing or does not authenticate: %+v", minted)
	}
	if got := e.store.Snapshot().StateSeq; got != seq+1 {
		t.Fatalf("state_seq after replace = %d, want %d: one commit", got, seq+1)
	}
	if err := e.store.Snapshot().CheckRecords(e.vault); err != nil {
		t.Fatalf("state after replace: %v", err)
	}
	_, resp = e.do("GET", "/v1/audit?limit=1", nil)
	if last := resp["records"].([]any)[0].(map[string]any); last["kind"] != admin.KindTokenReplace {
		t.Fatalf("last audit record = %v", last)
	}
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatal(err)
	}
	// A plain mint's response names nothing revoked.
	if resp := e.mustAct(tokenMint(), first.cred, nil, nil); resp["revoked"] != nil {
		t.Fatalf("mint response = %v", resp)
	}
}

func TestUnlockDurationCap(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for _, d := range []any{0, int64(admin.DefaultMaxWindow/time.Second) + 1, int64(1) << 52, 60.5, "60"} {
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": map[string]any{"kind": admin.KindVaultUnlock, "duration_s": d}})
		wantError(t, "duration", status, resp, 400, "bad_request")
	}
}

func TestStrictRequests(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	lock := map[string]any{"kind": admin.KindVaultLock}

	req := e.request(lock, e.challenge(lock), first.cred, nil, map[string]any{"debug": true})
	status, resp := e.do("POST", "/v1/actions", req)
	wantError(t, "unknown member", status, resp, 400, "bad_request")

	req = e.request(lock, e.challenge(lock), first.cred, nil, map[string]any{"vault_key": webauthn.Base64URL(softpasskey.NewVaultKey())})
	status, resp = e.do("POST", "/v1/actions", req)
	wantError(t, "member of another kind", status, resp, 400, "bad_request")

	status, resp = e.do("POST", "/v1/actions", []byte(`{"action":{"kind":"vault.lock"}} {}`))
	wantError(t, "trailing data", status, resp, 400, "bad_request")

	status, resp = e.do("POST", "/v1/challenges", []byte(`{"action":{"kind":"vault.lock","kind":"vault.lock"}}`))
	wantError(t, "duplicate key", status, resp, 400, "bad_request")

	status, resp = e.do("POST", "/v1/challenges", bytes.Repeat([]byte(" "), admin.MaxPutManyBodyBytes+1))
	wantError(t, "oversized body", status, resp, 413, "too_large")
	// Only credential.put_many may use the larger cap.
	padded := append(bytes.Repeat([]byte(" "), admin.MaxBodyBytes), `{"action":{"kind":"vault.lock"}}`...)
	for _, path := range []string{"/v1/challenges", "/v1/actions"} {
		status, resp = e.do("POST", path, padded)
		wantError(t, "oversized "+path, status, resp, 413, "too_large")
	}

	// The PRF output carried in clientExtensionResults is refused, not stored.
	iss := e.challenge(lock)
	as, _ := first.cred.Assert(iss.challenge)
	raw, _ := json.Marshal(as)
	withPRF := append(raw[:len(raw)-1:len(raw)-1], []byte(`,"clientExtensionResults":{"prf":{"results":{"first":"AAAA"}}}}`)...)
	body := []byte(`{"action":{"kind":"vault.lock"},"nonce":"` + base64.RawURLEncoding.EncodeToString(iss.nonce) + `","assertion":` + string(withPRF) + `}`)
	status, resp = e.do("POST", "/v1/actions", body)
	wantError(t, "assertion with extension results", status, resp, 400, "bad_request")
}

// TestChallengeFloodDoesNotStopLock: issuing a challenge costs the proxy process no
// memory, so no flood of challenges blocks the person's lock (D77).
func TestChallengeFloodDoesNotStopLock(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	e.unlock(first, 600)
	for range 10000 {
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": map[string]any{"kind": admin.KindVaultLock}})
		if status != 200 {
			t.Fatalf("challenge under flood: %d %v", status, resp)
		}
	}
	e.responses = nil
	e.mustAct(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)
	if e.vault.State() != vault.Locked {
		t.Fatal("lock did not apply under a challenge flood")
	}
}

func TestAuditFailureRejectsAndLocks(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 600)
	ct, _ := vault.SealCredential(vaultKey, "github-main", []byte("ghp_x"))
	e.audit.failNext = true
	status, resp := e.act(credentialPut("github-main", ct), first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
	wantError(t, "audit failure", status, resp, 500, "audit_failed")
	if len(e.store.Snapshot().Credentials) != 0 {
		t.Fatal("change applied without an audit record")
	}
	if s := e.vault.Status(); s.State != vault.Locked || s.LockedBy() != "error" {
		t.Fatalf("after an audit failure: %s, locked by %q", s.State, s.LockedBy())
	}
}

// A passkey's vault.lock locks by passkey; when its audit append fails, the
// lock that applies is the proxy process's own, by error.
func TestPasskeyLockReason(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	e.unlock(first, 600)
	e.mustAct(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)
	if s := e.vault.Status(); s.State != vault.Locked || s.LockedBy() != "passkey" {
		t.Fatalf("after vault.lock: %s, locked by %q", s.State, s.LockedBy())
	}
	e.unlock(first, 600)
	e.audit.failNext = true
	status, resp := e.act(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)
	wantError(t, "vault.lock with a failing audit log", status, resp, 500, "audit_failed")
	if s := e.vault.Status(); s.State != vault.Locked || s.LockedBy() != "error" {
		t.Fatalf("after vault.lock with a failing audit log: %s, locked by %q", s.State, s.LockedBy())
	}
}

func TestReadsReturnNoSecrets(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	hp := e.runHappyPath()
	mutationResponses := e.responses
	id, tokenSecret, _ := store.ParseToken(hp.token)
	tok, _ := e.store.Token(id)
	check := e.store.Snapshot().VaultCheck

	type value struct {
		name  string
		bytes []byte
	}
	forbidden := []value{
		{"secret", hp.secret},
		{"vault key", hp.vaultKey},
		{"credential ciphertext", hp.ciphertext},
		{"token", []byte(hp.token)},
		{"token secret", tokenSecret},
		{"token hash", tok.SecretHash},
		{"token MAC", tok.MAC},
		{"PRF output 1", hp.first.prf},
		{"PRF output 2", hp.second.prf},
		{"vault check", check},
	}
	wrapped := []value{{"wrapped vault key 1", hp.first.wrapped}, {"wrapped vault key 2", hp.second.wrapped}}

	encodings := func(b []byte) []string {
		return []string{
			string(b),
			base64.StdEncoding.EncodeToString(b),
			base64.RawStdEncoding.EncodeToString(b),
			base64.URLEncoding.EncodeToString(b),
			base64.RawURLEncoding.EncodeToString(b),
			hex.EncodeToString(b),
		}
	}
	scan := func(route, body string, values []value) {
		for _, v := range values {
			for _, enc := range encodings(v.bytes) {
				if strings.Contains(body, enc) {
					t.Errorf("%s returns the %s", route, v.name)
				}
			}
		}
	}
	readRoutes := []string{"/v1/status", "/v1/credentials", "/v1/tokens", "/v1/audit?limit=1000", "/v1/ca.pem"}
	for _, route := range readRoutes {
		e.responses = nil
		status, _ := e.do("GET", route, nil)
		if status != 200 {
			t.Fatalf("GET %s = %d", route, status)
		}
		scan(route, e.responses[0], append(forbidden, wrapped...))
	}

	// The wrapped vault keys route serves salts and wrapped keys, nothing else.
	e.responses = nil
	_, resp := e.do("GET", "/v1/wrapped-vault-keys", nil)
	scan("/v1/wrapped-vault-keys", e.responses[0], forbidden)
	keys := resp["wrapped_vault_keys"].([]any)
	if len(keys) != 2 {
		t.Fatalf("wrapped vault keys = %v", keys)
	}
	for _, k := range keys {
		if len(k.(map[string]any)) != 3 {
			t.Fatalf("wrapped vault key entry has extra members: %v", k)
		}
	}

	// Mutation responses carry no secret either; only token.mint's carries the token, once.
	withToken := 0
	for _, body := range mutationResponses {
		if strings.Contains(body, hp.token) {
			withToken++
			body = strings.ReplaceAll(body, hp.token, "")
		}
		scan("a mutation response", body, append(forbidden, wrapped...))
	}
	if withToken != 1 {
		t.Fatalf("%d responses carry the token, want 1", withToken)
	}
}

func TestCAPEM(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/ca.pem", nil))
	if rec.Code != 200 || !strings.HasPrefix(rec.Body.String(), "-----BEGIN CERTIFICATE-----") {
		t.Fatalf("ca.pem = %d %q", rec.Code, rec.Body.String())
	}
}

// TestCredentialPutRefusedEnv (C204): credential.put and each
// credential.put_many item refuse, at the challenge already, a placeholder
// name no placeholder may take, in any case and by prefix.
func TestCredentialPutRefusedEnv(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 600)
	ct, _ := vault.SealCredential(vaultKey, "github-main", []byte("ghp_generated"))
	for _, env := range [][]string{{"GH_TOKEN", "PATH"}, {"GH_TOKEN", "git_ssl_no_verify"}, {"DYLD_INSERT_LIBRARIES", "GH_TOKEN"}, {"BASH_ENV"}} {
		a := credentialPut("github-main", ct)
		a["env"] = env
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": a})
		wantError(t, "put env "+strings.Join(env, " "), status, resp, 400, "bad_request")
		if msg, _ := resp["message"].(string); !strings.Contains(msg, "no placeholder takes") {
			t.Fatalf("put env %v: message %q", env, msg)
		}
		many := map[string]any{"kind": admin.KindCredentialPutMany, "credentials": []map[string]any{{
			"id": "openai-x", "ciphertext_sha256": a["ciphertext_sha256"], "allow": presets.OpenAI().Allow, "deny": presets.OpenAI().Deny,
			"inject": presets.OpenAI().Inject, "gate": "", "group": "", "env": env, "replaces": false,
		}}}
		status, resp = e.do("POST", "/v1/challenges", map[string]any{"action": many})
		wantError(t, "put_many env "+strings.Join(env, " "), status, resp, 400, "bad_request")
	}
	// LD_ is not a prefix: a LaunchDarkly key may start with it.
	a := credentialPut("github-main", ct)
	a["env"] = []string{"GH_TOKEN", "LD_SDK_KEY"}
	e.mustAct(a, first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
}

// TestLowercaseAgentIDs: minting refuses uppercase
// agent ids so two ids differing only in case cannot be minted, while a token
// stored before lowercasing with capitals keeps verifying its record and state
// MACs and is returned lowercased on reads and renewals.
func TestLowercaseAgentIDs(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	e.unlock(first, 600)

	// Minting with uppercase is refused at the challenge.
	mintBad := map[string]any{
		"kind": admin.KindTokenMint, "agent_id": "Mac", "credentials": []string{},
		"ttl_s": 3600, "source_cidrs": []string{"203.0.113.7/32"},
	}
	status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": mintBad})
	wantError(t, "mint uppercase agent_id", status, resp, 400, "bad_request")

	// Seed a legacy stored token with uppercase AgentID, sealed under its real MAC.
	id, secret, err := store.NewTokenSecret()
	if err != nil {
		t.Fatal(err)
	}
	legacy := store.Token{
		ID:          id,
		AgentID:     "Mac",
		SecretHash:  store.HashSecret(secret),
		Credentials: []string{},
		CreatedAt:   e.clock.Now(),
		ExpiresAt:   e.clock.Now().Add(time.Hour),
	}
	msg, err := legacy.MACMessage()
	if err != nil {
		t.Fatal(err)
	}
	legacy.MAC, err = e.vault.RecordMAC(msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.Update(func(st *store.State) error {
		st.Tokens = append(st.Tokens, legacy)
		return st.Seal(e.vault)
	}); err != nil {
		t.Fatal(err)
	}

	// Stored capitalized token still passes record MAC check.
	gotTok, ok := e.store.Token(id)
	if !ok || gotTok.AgentID != "Mac" {
		t.Fatalf("stored token = %+v, ok=%v", gotTok, ok)
	}
	if err := store.CheckTokenMAC(e.vault, gotTok); err != nil {
		t.Fatalf("CheckTokenMAC on legacy capitalized token: %v", err)
	}

	// GET /v1/tokens reports it lowercased.
	status, resp = e.do("GET", "/v1/tokens", nil)
	if status != 200 {
		t.Fatalf("GET /v1/tokens = %d %v", status, resp)
	}
	tokens := resp["tokens"].([]any)
	if len(tokens) != 1 || tokens[0].(map[string]any)["agent_id"] != "mac" {
		t.Fatalf("tokens = %v, want agent_id mac", tokens)
	}

	// Renewing the legacy token keeps working and returns lowercased agent_id.
	renewed := e.mustAct(map[string]any{"kind": admin.KindTokenRenew, "id": id, "ttl_s": 7200}, first.cred, nil, nil)
	if renewed["agent_id"] != "mac" {
		t.Fatalf("renew agent_id = %v, want mac", renewed["agent_id"])
	}
}
