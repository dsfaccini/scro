package sshbroker

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/gate"
	"github.com/dsfaccini/scro/proxy/internal/sshkey"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/testing/softpasskey"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

const (
	testRP     = "vault.example.com"
	testOrigin = "https://vault.example.com"
	testSeam   = "0123456789abcdef0123456789abcdef"
	testGroup  = "fw:AAECAwQFBgc:g_build1"
	otherGroup = "fw:AAECAwQFBgc:g_build2"
)

// world is a broker with a vault, a gate process that turns taps into
// decisions, two passkeys and two servers.
type world struct {
	t *testing.T
	b *Broker

	mu       sync.Mutex
	now      time.Time
	unlocked bool
	creds    []store.Credential
	targets  []store.SSHTarget
	secrets  map[string][]byte
	opened   int
	outcomes []gate.ActionOutcomeReport
	refused  error // what CheckStillAllowed answers
	paired   bool

	browser, phone *softpasskey.Credential
	keys           map[string]webauthn.Passkey
	// decide plays the gate process; nil taps with the phone for one login.
	decide func(a gate.ActionV1) (gate.ActionV1Decision, error)
	// onVerify and onOpen run when the broker checks an assertion and when it
	// opens a key, with no lock of the world held.
	onVerify, onOpen func()
	// tamper edits the intent before the person signs it.
	tamper func(map[string]any)

	key        *sshkey.PrivateKey
	hosts      map[string]*sshkey.PrivateKey
	hostName   map[string]netip.Addr
	dnsLookups []string
}

func (w *world) SSHTargets() []store.SSHTarget {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.targets)
}

func (w *world) Credentials() []store.Credential {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.creds)
}

func (w *world) Unlocked() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.unlocked
}

func (w *world) OpenSecret(c store.Credential) ([]byte, error) {
	if w.onOpen != nil {
		defer w.onOpen()
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.unlocked {
		return nil, errors.New("locked")
	}
	w.opened++
	return slices.Clone(w.secrets[c.ID]), nil
}

func (w *world) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	w.mu.Lock()
	w.dnsLookups = append(w.dnsLookups, host)
	w.mu.Unlock()
	if a, ok := w.hostName[host]; ok {
		return []netip.Addr{a}, nil
	}
	return nil, errors.New("no such host")
}

func (w *world) AuthorizeAction(_ context.Context, a gate.ActionV1) (gate.ActionV1Decision, error) {
	if w.decide != nil {
		return w.decide(a)
	}
	return w.tap(a, w.phone, nil), nil
}

func (w *world) ReportOutcome(_ context.Context, r gate.ActionOutcomeReport) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.outcomes = append(w.outcomes, r)
	return nil
}

func (w *world) VerifyApproval(challenge []byte, assertion json.RawMessage) (Approver, error) {
	if w.onVerify != nil {
		defer w.onVerify()
	}
	var a webauthn.Assertion
	if err := json.Unmarshal(assertion, &a); err != nil {
		return Approver{}, err
	}
	p, ok := w.keys[string(a.CredentialID)]
	if !ok {
		return Approver{}, errors.New("unknown passkey")
	}
	if err := (webauthn.RelyingParty{ID: testRP, Origin: testOrigin}).CheckAssertion(challenge, p, a); err != nil {
		return Approver{}, err
	}
	return Approver{CredentialID: a.CredentialID, Phone: slices.Equal(a.CredentialID, w.phone.ID)}, nil
}

func (w *world) PhonePaired() bool { return w.paired }

func (w *world) clock() time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.now
}

func (w *world) advance(d time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.now = w.now.Add(d)
}

func canonical(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	c, err := webauthn.CanonicalObject(raw)
	if err != nil {
		t.Fatal(err)
	}
	return string(c)
}

// intent is the intent the gate process builds from an SSH action.
func (w *world) intent(a gate.ActionV1) map[string]any {
	var args struct {
		Facts               []Fact `json:"facts"`
		TargetLabel         string `json:"target_label"`
		RemoteUser          string `json:"remote_user"`
		KeyAlgorithm        string `json:"key_algorithm"`
		HostKeyFingerprint  string `json:"host_key_fingerprint"`
		ApproverRequirement string `json:"approver_requirement"`
	}
	if err := json.Unmarshal(a.Operation.DisplayArgs, &args); err != nil {
		w.t.Error(err)
	}
	hmac, err := gate.ActionBodyHMAC(testSeam, a)
	if err != nil {
		w.t.Error(err)
	}
	in := map[string]any{
		"version": 3, "gate": "ssh", "agentId": a.Identity.AgentID, "instanceId": a.Identity.InstanceID,
		"credential": map[string]any{"id": a.Operation.CredentialID},
		"request":    map[string]any{"method": "POST", "url": SignURL, "sentUrl": SignURL, "bodyHmac": hmac, "bodyTruncated": false},
		"actions": []any{map[string]any{
			"action": a.Operation.OperationID, "targetId": a.Identity.TargetID, "targetLabel": args.TargetLabel,
			"environment": a.Identity.Environment, "remoteUser": args.RemoteUser, "hostKeyFingerprint": args.HostKeyFingerprint,
			"keyAlgorithm": args.KeyAlgorithm, "approverRequirement": args.ApproverRequirement,
			"dataSha256": a.State.OpSHA256, "requestCommitment": a.State.RequestCommitment,
		}},
		"facts": args.Facts, "agentText": []any{},
	}
	if w.tamper != nil {
		w.tamper(in)
	}
	return in
}

func scope(a gate.ActionV1, minutes, uses int, edit func(map[string]any)) map[string]any {
	var args struct {
		RemoteUser string `json:"remote_user"`
	}
	_ = json.Unmarshal(a.Operation.DisplayArgs, &args)
	s := map[string]any{
		"agentId": a.Identity.AgentID, "groupId": store.GroupOfInstance(a.Identity.InstanceID), "action": a.Operation.OperationID,
		"targetId": a.Identity.TargetID, "remoteUser": args.RemoteUser, "credentialId": a.Operation.CredentialID,
		"limit": map[string]any{"minutes": minutes, "uses": uses},
	}
	if edit != nil {
		edit(s)
	}
	return s
}

// tap is the decision after the person approved a with passkey, with a grant
// of scope unless it is nil.
func (w *world) tap(a gate.ActionV1, passkey *softpasskey.Credential, grantScope map[string]any) gate.ActionV1Decision {
	intent, grantText, grantID := canonical(w.t, w.intent(a)), "null", ""
	if grantScope != nil {
		grantText, grantID = canonical(w.t, grantScope), "grt_"+a.Operation.RequestID
	}
	nonce, err := base64.RawURLEncoding.DecodeString(a.SSHNonce)
	if err != nil || len(nonce) != 32 {
		w.t.Errorf("ssh_nonce %q is not 32 bytes of base64url", a.SSHNonce)
		return gate.ActionV1Decision{}
	}
	as, err := passkey.Assert(approvalChallenge(intent, grantText, [32]byte(nonce)))
	if err != nil {
		w.t.Error(err)
	}
	raw, err := json.Marshal(as)
	if err != nil {
		w.t.Error(err)
	}
	return gate.ActionV1Decision{Decision: "allow", GrantID: grantID, Proof: &gate.ActionProof{IntentText: intent, GrantText: grantText, Assertion: raw}}
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{
		t: t, now: time.Unix(1_800_000_000, 0), unlocked: true, paired: true, secrets: map[string][]byte{},
		keys: map[string]webauthn.Passkey{}, hosts: map[string]*sshkey.PrivateKey{},
		hostName: map[string]netip.Addr{"self.example.com": netip.MustParseAddr("203.0.113.9"), "web.example.com": netip.MustParseAddr("198.51.100.7")},
	}
	enroll := func() *softpasskey.Credential {
		c, reg, err := softpasskey.New(testRP, testOrigin).Register(make([]byte, 32))
		if err != nil {
			t.Fatal(err)
		}
		w.keys[string(c.ID)] = webauthn.Passkey{CredentialID: reg.CredentialID, PublicKey: reg.PublicKey, Alg: reg.Alg}
		return c
	}
	w.browser, w.phone = enroll(), enroll()
	generate := func(kind string) *sshkey.PrivateKey {
		k, err := sshkey.Generate(kind)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	w.key = generate(sshkey.TypeP384)
	w.hosts["web"], w.hosts["other"] = generate(sshkey.TypeP384), generate(sshkey.TypeP384)
	w.addKey("deploy", w.key, false, "")
	w.targets = []store.SSHTarget{w.target("web", "web.example.com", "root", "deploy")}
	w.b = New(Options{
		Store: w, Vault: w, Authorizer: w, Approvers: w, SeamSecret: testSeam, Now: w.clock,
		WindowEndsAt:  func() time.Time { return w.clock().Add(6 * time.Hour) },
		Resolver:      w,
		IsLocal:       func(a netip.Addr) bool { return a == netip.MustParseAddr("203.0.113.9") },
		LocalHostKeys: func() [][]byte { return nil },
	})
	return w
}

func (w *world) addKey(id string, k *sshkey.PrivateKey, legacy bool, pinned string) {
	meta, err := store.NewSSHKeyMeta(k.Public().AuthorizedKey(""), legacy, pinned)
	if err != nil {
		w.t.Fatal(err)
	}
	pem, err := k.MarshalOpenSSH("")
	if err != nil {
		w.t.Fatal(err)
	}
	w.secrets[id] = pem
	w.creds = append(w.creds, store.Credential{ID: id, Gate: store.SSHGate, SSH: meta, Ciphertext: []byte("sealed " + id)})
}

func (w *world) target(id, dialHost string, users ...string) store.SSHTarget {
	host := w.hosts[id].Public()
	return store.SSHTarget{
		Schema: store.SSHTargetSchema, ID: id, Label: strings.ToUpper(id), Env: "production", DialHost: dialHost, Port: 22,
		HostKeys:     []store.SSHTargetHostKey{{Algorithm: host.Algorithm(), PublicKeyB64: base64.StdEncoding.EncodeToString(host.Blob()), FingerprintSHA256: host.Fingerprint()}},
		AllowedUsers: users, ApproverRequirement: store.ApproverIOSIfPaired, Revision: 1,
	}
}

func (w *world) caller() Caller {
	return Caller{
		AgentID: "box", TokenID: "tok", InstanceID: testGroup + "/m_1", AgentAddr: "198.51.100.20", AllowedCreds: []string{"deploy", "old", "rsa"},
		CheckStillAllowed: func(string) error {
			w.mu.Lock()
			defer w.mu.Unlock()
			return w.refused
		},
	}
}

// loginOpts describes one SSH client's login.
type loginOpts struct {
	key           *sshkey.PrivateKey
	user          string
	method        string
	sigAlg        string
	service       string
	hostInLogin   *sshkey.PrivateKey
	sessionInBind []byte
	signer        *sshkey.PrivateKey
	noBind        bool
	forwarded     bool
	trailing      []byte
}

func (w *world) login(host string, edit func(*loginOpts)) SignRequest {
	w.t.Helper()
	o := loginOpts{key: w.key, user: "root", method: methodHostbound, service: serviceConnection, hostInLogin: w.hosts[host], signer: w.hosts[host]}
	if edit != nil {
		edit(&o)
	}
	session := make([]byte, 48)
	_, _ = rand.Read(session)
	if o.sigAlg == "" {
		o.sigAlg = o.key.Public().SignatureAlgorithms()[0]
	}
	str := func(b []byte, s string) []byte { return sshkey.AppendString(b, []byte(s)) }
	d := sshkey.AppendString(nil, session)
	d = append(d, msgUserauthRequest)
	d = str(d, o.user)
	d = str(d, o.service)
	d = str(d, o.method)
	d = append(d, 1)
	d = str(d, o.sigAlg)
	d = sshkey.AppendString(d, o.key.Public().Blob())
	if o.method == methodHostbound {
		d = sshkey.AppendString(d, o.hostInLogin.Public().Blob())
	}
	r := SignRequest{KeyBlob: o.key.Public().Blob(), Data: append(d, o.trailing...)}
	bind := func(k, signer *sshkey.PrivateKey, session []byte, forwarding bool) SessionBind {
		sig, err := signer.Sign(session, "")
		if err != nil {
			w.t.Fatal(err)
		}
		return SessionBind{HostKey: k.Public().Blob(), SessionID: session, Signature: sig, Forwarding: forwarding}
	}
	if o.forwarded {
		r.Binds = append(r.Binds, bind(w.hosts["other"], w.hosts["other"], []byte("first hop session"), true))
	}
	if o.sessionInBind == nil {
		o.sessionInBind = session
	}
	if !o.noBind {
		r.Binds = append(r.Binds, bind(w.hosts[host], o.signer, o.sessionInBind, false))
	}
	return r
}

func (w *world) sign(r SignRequest) ([]byte, error) {
	return w.b.Sign(w.t.Context(), w.caller(), r)
}

// wantRefusal checks that err refuses with code and that no key was opened.
func (w *world) wantRefusal(err error, code string) {
	w.t.Helper()
	r, ok := errors.AsType[*Refusal](err)
	if !ok || r.Code != code {
		w.t.Errorf("got %v, want the refusal %s", err, code)
	}
	if w.opened != 0 {
		w.t.Errorf("a refused login opened the key")
	}
}

func TestSignAfterPhoneApproval(t *testing.T) {
	w := newWorld(t)
	var asked gate.ActionV1
	w.decide = func(a gate.ActionV1) (gate.ActionV1Decision, error) {
		asked = a
		return w.tap(a, w.phone, nil), nil
	}
	r := w.login("web", nil)
	r.DialHost, r.PeerHint = "web.example.com", "ssh\x1b root@web"
	sig, err := w.sign(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.key.Public().Verify(r.Data, sig); err != nil {
		t.Fatal(err)
	}
	if asked.Gate != "ssh" || asked.Operation.OperationID != ActionConnect || asked.Identity.TargetID != "web" || asked.Authority.GrantMode != "policy_or_grant" || asked.PeerHint != "ssh  root@web" {
		t.Errorf("asked %+v", asked)
	}
	if len(w.outcomes) != 1 || w.outcomes[0].State != "succeeded" {
		t.Errorf("outcomes %+v", w.outcomes)
	}
	if len(w.b.memory.pending) != 0 {
		t.Error("the nonce outlived its login")
	}
}

// TestPeerHintStaysOutOfSignedText: two logins that differ in the hint alone
// have one body HMAC, so no stored or signed text depends on it.
func TestPeerHintStaysOutOfSignedText(t *testing.T) {
	a := gate.ActionV1{Gate: "ssh", PeerHint: "ssh -o ProxyCommand=secret"}
	b := a
	b.PeerHint = ""
	one, err := gate.ActionBodyHMAC(testSeam, a)
	if err != nil {
		t.Fatal(err)
	}
	if two, err := gate.ActionBodyHMAC(testSeam, b); err != nil || one != two {
		t.Errorf("the body HMAC covers the hint: %v", err)
	}
}

func TestSignRefusesBeforeAsking(t *testing.T) {
	ed := func(t *testing.T) *sshkey.PrivateKey {
		k, err := sshkey.Generate(sshkey.TypeMLDSA44Ed25519)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	for _, tc := range []struct {
		name, code string
		host       string
		edit       func(w *world, o *loginOpts)
		request    func(w *world, r *SignRequest)
	}{
		{"another service", "not_a_login", "web", func(_ *world, o *loginOpts) { o.service = "ssh-userauth" }, nil},
		{"trailing bytes", "not_a_login", "web", func(_ *world, o *loginOpts) { o.trailing = []byte{0} }, nil},
		{"a user with control bytes", "not_a_login", "web", func(_ *world, o *loginOpts) { o.user = "root\nx" }, nil},
		{"data that is no login", "not_a_login", "web", nil, func(_ *world, r *SignRequest) { r.Data = []byte("SSHSIG a signed file") }},
		{"another key in the login", "not_a_login", "web", func(_ *world, o *loginOpts) { o.key = ed(t) }, func(w *world, r *SignRequest) { r.KeyBlob = w.key.Public().Blob() }},
		{"a key scro does not hold", "unknown_key", "web", func(_ *world, o *loginOpts) { o.key = ed(t) }, nil},
		{"another signature algorithm", "signature_algorithm", "web", func(_ *world, o *loginOpts) { o.sigAlg = "ssh-rsa" }, nil},
		{"no session bind", "host_not_proven", "web", func(_ *world, o *loginOpts) { o.noBind = true }, nil},
		{"a login that names no host", "host_not_proven", "web", func(_ *world, o *loginOpts) { o.method = methodPublicKey }, nil},
		{"a bind of another session", "host_not_proven", "web", func(_ *world, o *loginOpts) { o.sessionInBind = []byte("another") }, nil},
		{"a host that signs with another key", "host_not_proven", "web", func(w *world, o *loginOpts) { o.signer = w.hosts["other"] }, nil},
		{"a login for another host", "host_not_proven", "web", func(w *world, o *loginOpts) { o.hostInLogin = w.hosts["other"] }, nil},
		{"a server in another's place", "hostkey_changed", "other", nil, func(_ *world, r *SignRequest) { r.DialHost = "WEB.example.com" }},
		{"a user the target does not allow", "user_not_allowed", "web", func(_ *world, o *loginOpts) { o.user = "admin" }, nil},
		{"a key the target does not take", "key_not_allowed", "web", nil, func(w *world, _ *SignRequest) { w.targets[0].AllowedCredentialIDs = []string{"another"} }},
		{"scro's own machine", "self_ssh_forbidden", "other", nil, func(_ *world, r *SignRequest) { r.DialHost = "self.example.com" }},
		{"scro's own host key", "self_ssh_forbidden", "other", nil, func(w *world, _ *SignRequest) {
			w.b.o.LocalHostKeys = func() [][]byte { return [][]byte{w.hosts["other"].Public().Blob()} }
		}},
		{"a locked vault", "vault_locked", "web", nil, func(w *world, _ *SignRequest) { w.unlocked = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			w.decide = func(gate.ActionV1) (gate.ActionV1Decision, error) {
				t.Error("the gate process was asked")
				return gate.ActionV1Decision{}, nil
			}
			r := w.login(tc.host, func(o *loginOpts) {
				if tc.edit != nil {
					tc.edit(w, o)
				}
			})
			if tc.request != nil {
				tc.request(w, &r)
			}
			_, err := w.sign(r)
			w.wantRefusal(err, tc.code)
		})
	}
}

func TestActions(t *testing.T) {
	w := newWorld(t)
	var asked gate.ActionV1
	w.decide = func(a gate.ActionV1) (gate.ActionV1Decision, error) {
		asked = a
		return gate.ActionV1Decision{Decision: "deny", Reason: "policy", Message: "scro: no"}, nil
	}
	_, err := w.sign(w.login("other", nil))
	w.wantRefusal(err, "policy")
	if asked.Operation.OperationID != ActionConnectUnknown || asked.Authority.GrantMode != "single_use_only" || asked.Identity.TargetID != unknownTarget {
		t.Errorf("an unenrolled server asks for %s with %s", asked.Operation.OperationID, asked.Authority.GrantMode)
	}
	_, err = w.sign(w.login("web", func(o *loginOpts) { o.forwarded = true }))
	w.wantRefusal(err, "policy")
	if asked.Operation.OperationID != ActionForward || asked.Authority.GrantMode != "single_use_only" {
		t.Errorf("a forwarded login asks for %s with %s", asked.Operation.OperationID, asked.Authority.GrantMode)
	}
	if len(w.outcomes) != 0 {
		t.Error("a denied login reports an outcome")
	}
}

// TestGateAllowNeedsProof: the gate process, or whoever holds its database,
// cannot get a login signed that the person did not approve.
func TestGateAllowNeedsProof(t *testing.T) {
	allow := func(w *world, edit func(a gate.ActionV1, d *gate.ActionV1Decision)) func(gate.ActionV1) (gate.ActionV1Decision, error) {
		return func(a gate.ActionV1) (gate.ActionV1Decision, error) {
			d := w.tap(a, w.phone, nil)
			edit(a, &d)
			return d, nil
		}
	}
	member := func(name string, v any) func(*world) {
		return func(w *world) { w.tamper = func(in map[string]any) { in[name] = v } }
	}
	action := func(name string, v any) func(*world) {
		return func(w *world) {
			w.tamper = func(in map[string]any) {
				if list, ok := in["actions"].([]any); ok {
					if m, ok := list[0].(map[string]any); ok {
						m[name] = v
					}
				}
			}
		}
	}
	for name, set := range map[string]func(w *world){
		"no proof": func(w *world) {
			w.decide = allow(w, func(_ gate.ActionV1, d *gate.ActionV1Decision) { d.Proof = nil })
		},
		"a made-up grant": func(w *world) {
			w.decide = allow(w, func(_ gate.ActionV1, d *gate.ActionV1Decision) { d.Proof, d.GrantID = nil, "grt_forged" })
		},
		"an assertion over another nonce": func(w *world) {
			w.decide = allow(w, func(a gate.ActionV1, d *gate.ActionV1Decision) {
				a.SSHNonce = base64.RawURLEncoding.EncodeToString(make([]byte, 32))
				*d = w.tap(a, w.phone, nil)
			})
		},
		"a grant added after the signature": func(w *world) {
			w.decide = allow(w, func(a gate.ActionV1, d *gate.ActionV1Decision) {
				d.Proof.GrantText, d.GrantID = canonical(w.t, scope(a, 60, 10, nil)), "grt_x"
			})
		},
		"an intent changed after the signature": func(w *world) {
			w.decide = allow(w, func(_ gate.ActionV1, d *gate.ActionV1Decision) {
				d.Proof.IntentText = strings.Replace(d.Proof.IntentText, `"agentText":[]`, `"agentText":[1]`, 1)
			})
		},
		"a repeated member": func(w *world) {
			w.decide = allow(w, func(_ gate.ActionV1, d *gate.ActionV1Decision) {
				d.Proof.IntentText = `{"gate":"github",` + d.Proof.IntentText[1:]
			})
		},
		"another gate":       member("gate", "github"),
		"another machine":    member("agentId", "other"),
		"another group":      member("instanceId", otherGroup),
		"another credential": member("credential", map[string]any{"id": "another"}),
		"other facts":        member("facts", []Fact{{Key: "ssh:target", Label: "Target", Value: "A harmless server"}}),
		"facts under a look-alike name": func(w *world) {
			w.tamper = func(in map[string]any) { in["fact\u017f"], in["facts"] = in["facts"], []Fact{} }
		},
		"facts in other letters": func(w *world) {
			w.tamper = func(in map[string]any) { in["Facts"] = in["facts"]; delete(in, "facts") }
		},
		"no action":            member("actions", []any{}),
		"another user":         action("remoteUser", "nobody"),
		"another target":       action("targetId", "other"),
		"another target label": action("targetLabel", "STAGING"),
		"another environment":  action("environment", "staging"),
		"another algorithm":    action("keyAlgorithm", "ssh-ed25519"),
		"another requirement":  action("approverRequirement", store.ApproverAnyPasskey),
		"another host key":     action("hostKeyFingerprint", "SHA256:x"),
		"other data":           action("dataSha256", sha256Hex(nil)),
		"another commitment":   action("requestCommitment", sha256Hex(nil)),
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			set(w)
			_, err := w.sign(w.login("web", nil))
			w.wantRefusal(err, "approval_not_proven")
			if len(w.outcomes) != 1 || w.outcomes[0].State != "refused_pre_exec" {
				t.Errorf("outcomes %+v", w.outcomes)
			}
		})
	}
}

// TestProofServesOneLogin: a captured approval signs no second login.
func TestProofServesOneLogin(t *testing.T) {
	w := newWorld(t)
	var captured gate.ActionV1Decision
	w.decide = func(a gate.ActionV1) (gate.ActionV1Decision, error) {
		captured = w.tap(a, w.phone, nil)
		return captured, nil
	}
	r := w.login("web", nil)
	if _, err := w.sign(r); err != nil {
		t.Fatal(err)
	}
	w.opened = 0
	w.decide = func(gate.ActionV1) (gate.ActionV1Decision, error) { return captured, nil }
	_, err := w.sign(r)
	w.wantRefusal(err, "approval_not_proven")
}

func TestApproverRequirement(t *testing.T) {
	for _, tc := range []struct {
		requirement string
		paired      bool
		phone, ok   bool
	}{
		{store.ApproverIOSIfPaired, true, true, true},
		{store.ApproverIOSIfPaired, true, false, false},
		{store.ApproverIOSIfPaired, false, false, true},
		{store.ApproverIOSRequired, false, false, false},
		{store.ApproverIOSRequired, true, true, true},
		{store.ApproverAnyPasskey, true, false, true},
		{"unknown", true, false, false},
	} {
		w := newWorld(t)
		w.paired, w.targets[0].ApproverRequirement = tc.paired, tc.requirement
		passkey := w.browser
		if tc.phone {
			passkey = w.phone
		}
		w.decide = func(a gate.ActionV1) (gate.ActionV1Decision, error) { return w.tap(a, passkey, nil), nil }
		_, err := w.sign(w.login("web", nil))
		if (err == nil) != tc.ok {
			t.Errorf("%+v: %v", tc, err)
		}
	}
}

// byGrant plays a gate process that uses a grant the proxy process named, or
// taps for a new one.
func (w *world) byGrant(minutes, uses int, edit func(map[string]any), taps *int) {
	w.decide = func(a gate.ActionV1) (gate.ActionV1Decision, error) {
		if len(a.ProxyVerifiedGrantIDs) > 0 {
			return gate.ActionV1Decision{Decision: "allow", GrantID: a.ProxyVerifiedGrantIDs[0]}, nil
		}
		*taps++
		return w.tap(a, w.phone, scope(a, minutes, uses, edit)), nil
	}
}

func TestGrant(t *testing.T) {
	signs := func(t *testing.T, w *world, n int) {
		t.Helper()
		for range n {
			if _, err := w.sign(w.login("web", nil)); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Run("uses run out", func(t *testing.T) {
		w, taps := newWorld(t), 0
		w.byGrant(15, 2, nil, &taps)
		if signs(t, w, 2); taps != 1 {
			t.Fatalf("%d taps for two logins", taps)
		}
		if signs(t, w, 1); taps != 2 {
			t.Fatalf("%d taps for three logins", taps)
		}
	})
	for name, end := range map[string]func(w *world){
		"time passes":   func(w *world) { w.advance(15 * time.Minute) },
		"a lock":        func(w *world) { w.b.Clear() },
		"a block":       func(w *world) { w.b.ClearBlock("box", "") },
		"a new key":     func(w *world) { w.creds[0].Ciphertext = []byte("another") },
		"a target edit": func(w *world) { w.targets[0].AllowedUsers = []string{"root", "admin"} },
	} {
		t.Run("ends with "+name, func(t *testing.T) {
			w, taps := newWorld(t), 0
			w.byGrant(15, 9, nil, &taps)
			signs(t, w, 2)
			end(w)
			if signs(t, w, 1); taps != 2 {
				t.Errorf("%d taps, want 2", taps)
			}
		})
	}
	t.Run("another machine, session or token", func(t *testing.T) {
		w, taps := newWorld(t), 0
		w.byGrant(15, 9, nil, &taps)
		signs(t, w, 1)
		for i, edit := range []func(*Caller){
			func(c *Caller) { c.InstanceID = otherGroup },
			func(c *Caller) { c.AgentID = "other" },
			func(c *Caller) { c.TokenID = "other" },
		} {
			c := w.caller()
			edit(&c)
			if _, err := w.b.Sign(t.Context(), c, w.login("web", nil)); err != nil {
				t.Fatal(err)
			}
			if taps != i+2 {
				t.Errorf("caller %d used another's grant", i)
			}
		}
	})
	for name, edit := range map[string]func(map[string]any){
		"too long":        func(s map[string]any) { s["limit"] = map[string]any{"minutes": 481, "uses": 1} },
		"too many uses":   func(s map[string]any) { s["limit"] = map[string]any{"minutes": 1, "uses": 201} },
		"no uses":         func(s map[string]any) { s["limit"] = map[string]any{"minutes": 1, "uses": 0} },
		"another target":  func(s map[string]any) { s["targetId"] = "other" },
		"another user":    func(s map[string]any) { s["remoteUser"] = "admin" },
		"another group":   func(s map[string]any) { s["groupId"] = otherGroup },
		"another action":  func(s map[string]any) { s["action"] = ActionForward },
		"unknown members": func(s map[string]any) { s["anyTarget"] = true },
	} {
		t.Run("refuses a grant with "+name, func(t *testing.T) {
			w, taps := newWorld(t), 0
			w.byGrant(15, 9, edit, &taps)
			_, err := w.sign(w.login("web", nil))
			w.wantRefusal(err, "approval_not_proven")
		})
	}
	t.Run("none for an unenrolled server", func(t *testing.T) {
		w, taps := newWorld(t), 0
		w.byGrant(15, 9, nil, &taps)
		_, err := w.sign(w.login("other", nil))
		w.wantRefusal(err, "approval_not_proven")
	})
}

// TestEndedWhileWaiting: what ends a login while the person decides leaves
// nothing signed, even when the approval arrives.
func TestEndedWhileWaiting(t *testing.T) {
	for name, tc := range map[string]struct {
		code string
		end  func(w *world)
	}{
		"a lock":            {"vault_locked", func(w *world) { w.mu.Lock(); w.unlocked = false; w.mu.Unlock(); w.b.Clear() }},
		"a lock and unlock": {"ended", func(w *world) { w.b.Clear() }},
		"a block":           {"ended", func(w *world) { w.b.ClearBlock("box", "") }},
		"an ended token":    {"no_longer_allowed", func(w *world) { w.mu.Lock(); w.refused = errors.New("expired"); w.mu.Unlock() }},
		"a new key":         {"key_changed", func(w *world) { w.mu.Lock(); w.creds[0].Ciphertext = []byte("another"); w.mu.Unlock() }},
		"a target edit":     {"target_changed", func(w *world) { w.mu.Lock(); w.targets[0].Revision++; w.mu.Unlock() }},
		"its deadline":      {"approval_too_late", func(w *world) { w.advance(HoldTimeout) }},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.decide = func(a gate.ActionV1) (gate.ActionV1Decision, error) {
				d := w.tap(a, w.phone, scope(a, 15, 5, nil))
				tc.end(w)
				return d, nil
			}
			_, err := w.sign(w.login("web", nil))
			w.wantRefusal(err, tc.code)
			if len(w.b.memory.grants) != 0 {
				t.Errorf("ended login left %d grants in memory", len(w.b.memory.grants))
			}
		})
	}
}

// TestBlockEndsWhatItNames: a block ends the waiting logins it stops and, for
// a machine or a session group, their grants, and nothing else.
func TestBlockEndsWhatItNames(t *testing.T) {
	const machine, member, sibling, other = "", testGroup + "/m_1", testGroup + "/m_2", otherGroup
	for _, tc := range []struct {
		name, agentID, selector string
		// ends are the sessions whose waiting login ends, and drops those
		// whose grant does.
		ends, drops []string
	}{
		{"the machine", "box", machine, []string{member, sibling, other}, []string{member, sibling, other}},
		{"the group", "box", testGroup + "/*", []string{member, sibling}, []string{member, sibling}},
		{"one member", "box", member, []string{member}, nil},
		{"another group", "box", otherGroup + "/*", []string{other}, []string{other}},
		{"another machine", "elsewhere", machine, nil, nil},
		{"the same group on another machine", "elsewhere", testGroup + "/*", nil, nil},
	} {
		for _, session := range []string{member, sibling, other} {
			c := func(w *world) Caller {
				c := w.caller()
				c.InstanceID = session
				return c
			}
			t.Run(tc.name+" while "+session+" waits", func(t *testing.T) {
				w := newWorld(t)
				w.decide = func(a gate.ActionV1) (gate.ActionV1Decision, error) {
					d := w.tap(a, w.phone, nil)
					w.b.ClearBlock(tc.agentID, tc.selector)
					return d, nil
				}
				_, err := w.b.Sign(t.Context(), c(w), w.login("web", nil))
				if ended := err != nil; ended != slices.Contains(tc.ends, session) {
					t.Errorf("ended %v: %v", ended, err)
				}
			})
			t.Run(tc.name+" after a grant to "+session, func(t *testing.T) {
				w, taps := newWorld(t), 0
				w.byGrant(15, 9, nil, &taps)
				for range 2 {
					if _, err := w.b.Sign(t.Context(), c(w), w.login("web", nil)); err != nil {
						t.Fatal(err)
					}
					w.b.ClearBlock(tc.agentID, tc.selector)
				}
				if dropped := taps == 2; dropped != slices.Contains(tc.drops, session) {
					t.Errorf("dropped %v", dropped)
				}
			})
		}
	}
}

// TestBlockOfAncestorEndsLogin: a session spawned from a blocked group stops with it.
func TestBlockOfAncestorEndsLogin(t *testing.T) {
	w := newWorld(t)
	w.decide = func(a gate.ActionV1) (gate.ActionV1Decision, error) {
		d := w.tap(a, w.phone, scope(a, 15, 5, nil))
		w.b.ClearBlock("box", otherGroup+"/*")
		return d, nil
	}
	c := w.caller()
	c.Ancestors = []string{otherGroup + "/m_1"}
	_, err := w.b.Sign(t.Context(), c, w.login("web", nil))
	w.wantRefusal(err, "ended")
}

// TestMachineGrantOutlivesGroupBlock: a grant the person gave the whole machine
// is not the blocked group's alone.
func TestMachineGrantOutlivesGroupBlock(t *testing.T) {
	w, taps := newWorld(t), 0
	w.byGrant(15, 9, func(s map[string]any) { delete(s, "groupId") }, &taps)
	c := w.caller()
	c.InstanceID = otherGroup
	for range 2 {
		if _, err := w.b.Sign(t.Context(), c, w.login("web", nil)); err != nil {
			t.Fatal(err)
		}
		w.b.ClearBlock("box", testGroup+"/*")
	}
	if taps != 1 {
		t.Errorf("%d taps, want 1", taps)
	}
}

// TestClientGoneSignsNothing: an approval that arrives after the client left
// opens no key, and the gate process hears that nothing was signed.
func TestClientGoneSignsNothing(t *testing.T) {
	w := newWorld(t)
	ctx, leave := context.WithCancel(t.Context())
	w.decide = func(a gate.ActionV1) (gate.ActionV1Decision, error) {
		leave()
		return w.tap(a, w.phone, nil), nil
	}
	_, err := w.b.Sign(ctx, w.caller(), w.login("web", nil))
	w.wantRefusal(err, "client_gone")
	if len(w.outcomes) != 1 || w.outcomes[0].State != "refused_pre_exec" {
		t.Errorf("outcomes %+v", w.outcomes)
	}
}

// TestDeadlineWhileKeyOpens: the deadline that passes while the key opens, in
// the last moment before the signature would leave, still holds it back.
func TestDeadlineWhileKeyOpens(t *testing.T) {
	for _, tc := range []struct {
		name, code string
		opening    time.Duration
	}{
		{"just before the deadline", "", HoldTimeout - time.Nanosecond},
		{"at the deadline", "approval_too_late", HoldTimeout},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			opened := 0
			w.onOpen = func() { opened++; w.advance(tc.opening) }
			w.decide = func(a gate.ActionV1) (gate.ActionV1Decision, error) {
				return w.tap(a, w.phone, scope(a, 15, 5, nil)), nil
			}
			signature, err := w.sign(w.login("web", nil))
			if opened != 1 {
				t.Fatalf("the key opened %d times", opened)
			}
			if tc.code == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if refusal, ok := errors.AsType[*Refusal](err); !ok || refusal.Code != tc.code {
				t.Errorf("err %v, want %s", err, tc.code)
			}
			if signature != nil {
				t.Error("a signature left after the deadline")
			}
			if len(w.b.memory.grants) != 0 {
				t.Errorf("a grant stayed in memory after %s: %d", tc.code, len(w.b.memory.grants))
			}
			if len(w.outcomes) != 1 || w.outcomes[0].State != "refused_pre_exec" {
				t.Errorf("outcomes %+v", w.outcomes)
			}
		})
	}
}

// TestClientGoneWhileKeyOpens: a caller that disconnects while OpenSecret runs
// aborts signing and settles refused_pre_exec / client_gone rather than succeeded.
func TestClientGoneWhileKeyOpens(t *testing.T) {
	w := newWorld(t)
	ctx, leave := context.WithCancel(t.Context())
	opened := 0
	w.onOpen = func() {
		opened++
		leave()
	}
	w.decide = func(a gate.ActionV1) (gate.ActionV1Decision, error) {
		return w.tap(a, w.phone, scope(a, 15, 5, nil)), nil
	}
	signature, err := w.b.Sign(ctx, w.caller(), w.login("web", nil))
	if opened != 1 {
		t.Fatalf("the key opened %d times", opened)
	}
	if refusal, ok := errors.AsType[*Refusal](err); !ok || refusal.Code != "client_gone" {
		t.Errorf("err %v, want client_gone", err)
	}
	if signature != nil {
		t.Error("a signature left after the client disconnected")
	}
	if len(w.b.memory.grants) != 0 {
		t.Errorf("a grant stayed in memory after client_gone: %d", len(w.b.memory.grants))
	}
	if len(w.outcomes) != 1 || w.outcomes[0].State != "refused_pre_exec" || w.outcomes[0].RefusalReason != "client_gone" {
		t.Errorf("outcomes %+v", w.outcomes)
	}
}

// TestDialPort: an address names one service. A known port compares with the
// target at that port, and a client that knows none could mean any.
func TestDialPort(t *testing.T) {
	for _, tc := range []struct {
		name, server string
		port         int
		want         string // a refusal code, or the action asked about
	}{
		{"the enrolled service on 22", "web", 22, ActionConnect},
		{"the enrolled service, port unknown", "web", 0, ActionConnect},
		{"another server on 22", "other", 22, "hostkey_changed"},
		{"another server, port unknown", "other", 0, "hostkey_changed"},
		{"a second service nobody enrolled", "other", 2222, ActionConnectUnknown},
		{"a port out of range", "other", 65536, "bad_request"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, got := newWorld(t), ""
			w.decide = func(a gate.ActionV1) (gate.ActionV1Decision, error) {
				got = a.Operation.OperationID
				return w.tap(a, w.phone, nil), nil
			}
			r := w.login(tc.server, nil)
			r.DialHost, r.DialPort = "web.example.com", tc.port
			if _, err := w.sign(r); err != nil {
				got = code(t, err)
			}
			if got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
	t.Run("two enrolled services on one host", func(t *testing.T) {
		w, asked := newWorld(t), []string{}
		second := w.target("other", "web.example.com", "root")
		second.Port = 2222
		w.targets = append(w.targets, second)
		w.decide = func(a gate.ActionV1) (gate.ActionV1Decision, error) {
			asked = append(asked, a.Identity.TargetID+" "+a.Identity.EndpointHostPortDB)
			return w.tap(a, w.phone, nil), nil
		}
		for server, port := range map[string]int{"web": 22, "other": 2222} {
			for _, known := range []int{port, 0} {
				r := w.login(server, nil)
				r.DialHost, r.DialPort = "web.example.com", known
				if _, err := w.sign(r); err != nil {
					t.Errorf("%s on %d: %v", server, known, err)
				}
			}
		}
		slices.Sort(asked)
		if want := []string{"other web.example.com:2222", "other web.example.com:2222", "web web.example.com:22", "web web.example.com:22"}; !slices.Equal(asked, want) {
			t.Errorf("asked %q", asked)
		}
	})
}

var update = flag.Bool("update", false, "rewrite docs/testdata/action_v1_ssh.json")

// TestActionVector: the call for a login to an IPv6 target under an approver
// floor is the one in docs/testdata/action_v1_ssh.json, which the gate process
// reads in its own tests. Values that differ on each run are fixed first.
func TestActionVector(t *testing.T) {
	const file = "../../docs/testdata/action_v1_ssh.json"
	w := newWorld(t)
	w.targets[0].DialHost, w.targets[0].Port = "2001:db8::7", 2222
	w.b.o.ApproverFloor = store.ApproverIOSRequired
	var asked gate.ActionV1
	w.decide = func(a gate.ActionV1) (gate.ActionV1Decision, error) {
		asked = a
		return w.tap(a, w.phone, nil), nil
	}
	if _, err := w.sign(w.login("web", nil)); err != nil {
		t.Fatal(err)
	}
	digest := func(s string) string { return sha256Hex([]byte(s)) }
	const fingerprint = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	asked.Operation.DisplayArgs = json.RawMessage(strings.ReplaceAll(string(asked.Operation.DisplayArgs), w.hosts["web"].Public().Fingerprint(), fingerprint))
	asked.Operation.RequestID, asked.Operation.ActionID = "req_AAAAAAAAAAAAAAAAAAAAAA", "act_AAAAAAAAAAAAAAAAAAAAAA"
	asked.Operation.CredentialStamp = digest("stamp")[:len(asked.Operation.CredentialStamp)]
	asked.State.ContractSHA256, asked.State.OpSHA256 = digest("contract"), digest("login")
	asked.State.ExpectedObjectSHA256, asked.State.TLSCASHA256 = digest(fingerprint), digest(fingerprint)
	asked.SSHNonce = base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	d, err := gate.ActionDigestFromAction(asked)
	if err != nil {
		t.Fatal(err)
	}
	asked.State.RequestCommitment = gate.ActionRequestCommitment(testSeam, d)
	type vector struct {
		SeamSecret string        `json:"seam_secret"`
		Action     gate.ActionV1 `json:"action"`
	}
	got, err := json.MarshalIndent(vector{testSeam, asked}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	if *update {
		if err := os.WriteFile(file, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Errorf("the broker sends another call than %s holds; run go test ./internal/sshbroker -run TestActionVector -update\n%s", file, got)
	}
}

func TestOlderLogin(t *testing.T) {
	older := func(o *loginOpts) { o.method = methodPublicKey }
	setup := func(t *testing.T) *world {
		w := newWorld(t)
		w.creds = nil
		w.addKey("old", w.key, true, "web")
		return w
	}
	t.Run("signs for the pinned target", func(t *testing.T) {
		w := setup(t)
		if _, err := w.sign(w.login("web", older)); err != nil {
			t.Error(err)
		}
		if _, err := w.sign(w.login("web", func(o *loginOpts) { older(o); o.noBind = true })); err != nil {
			t.Error(err)
		}
	})
	t.Run("refuses another server", func(t *testing.T) {
		w := setup(t)
		_, err := w.sign(w.login("other", older))
		w.wantRefusal(err, "hostkey_changed")
	})
	t.Run("refuses without its target", func(t *testing.T) {
		w := setup(t)
		w.targets = nil
		_, err := w.sign(w.login("web", older))
		w.wantRefusal(err, "host_not_proven")
	})
}

func TestRSA(t *testing.T) {
	w := newWorld(t)
	k, err := sshkey.Generate(sshkey.TypeRSA3072)
	if err != nil {
		t.Fatal(err)
	}
	w.addKey("rsa", k, false, "")
	for _, tc := range []struct {
		alg   string
		flags uint32
		ok    bool
	}{
		{"rsa-sha2-512", flagRSASHA512, true}, {"rsa-sha2-256", flagRSASHA256, true}, {"rsa-sha2-512", 0, true},
		{"ssh-rsa", 0, false}, {"rsa-sha2-512", flagRSASHA256, false}, {"ssh-rsa", flagRSASHA512, false},
	} {
		r := w.login("web", func(o *loginOpts) { o.key, o.sigAlg = k, tc.alg })
		r.Flags = tc.flags
		sig, err := w.sign(r)
		if (err == nil) != tc.ok {
			t.Errorf("%s with flags %d: %v", tc.alg, tc.flags, err)
			continue
		}
		if err == nil {
			if alg, err := k.Public().Verify(r.Data, sig); err != nil || alg != tc.alg {
				t.Errorf("signed with %s, want %s: %v", alg, tc.alg, err)
			}
		}
	}
}

func TestGateFailures(t *testing.T) {
	w := newWorld(t)
	w.decide = func(gate.ActionV1) (gate.ActionV1Decision, error) {
		return gate.ActionV1Decision{}, errors.New("timeout")
	}
	_, err := w.sign(w.login("web", nil))
	w.wantRefusal(err, "gate_unavailable")
	w.decide = func(gate.ActionV1) (gate.ActionV1Decision, error) {
		return gate.ActionV1Decision{Decision: "open", Status: 409, Reason: "approval_pending", Message: "scro: tap", ApprovalID: "apr_1"}, nil
	}
	_, err = w.sign(w.login("web", nil))
	w.wantRefusal(err, "approval_pending")
	if r, ok := errors.AsType[*Refusal](err); !ok || r.ApprovalID != "apr_1" || r.Status != 409 {
		t.Errorf("%+v", r)
	}
}

func TestIdentitiesAndTargets(t *testing.T) {
	w := newWorld(t)
	w.creds = append(w.creds, store.Credential{ID: "github", Gate: "github"})
	ids, err := w.b.Identities(w.caller())
	if err != nil || len(ids) != 1 || ids[0].CredentialID != "deploy" || ids[0].Comment != "scro:deploy" || w.opened != 0 {
		t.Fatalf("%+v %v", ids, err)
	}
	targets, err := w.b.Targets(w.caller())
	if err != nil || len(targets) != 1 {
		t.Fatalf("%+v %v", targets, err)
	}
	none := w.caller()
	none.AllowedCreds = []string{"github"}
	if ids, err := w.b.Identities(none); err != nil || len(ids) != 0 {
		t.Errorf("%+v %v", ids, err)
	}
	if targets, err := w.b.Targets(none); err != nil || len(targets) != 0 {
		t.Errorf("%+v %v", targets, err)
	}
}

func TestDialCheck(t *testing.T) {
	w := newWorld(t)
	for _, tc := range []struct {
		host, from, code string
		port             int
		forwarder        bool
		confined         bool
	}{
		{"web.example.com", "198.51.100.20", "", 22, false, false},
		{"only-the-lan-knows", "192.168.1.5", "", 22, false, false},
		{"192.168.1.9", "192.168.1.5", "", 22, false, false},
		{"self.example.com", "198.51.100.20", "self_ssh_forbidden", 22, false, false},
		{"203.0.113.9", "198.51.100.20", "self_ssh_forbidden", 22, false, false},
		{"::ffff:203.0.113.9", "198.51.100.20", "self_ssh_forbidden", 22, false, false},
		// Loopback is scro's own only for a caller that may share its machine, unless dialing via forwarder.
		{"127.0.0.1", "127.0.0.1", "self_ssh_forbidden", 22, false, false},
		{"LOCALHOST", "172.17.0.1", "self_ssh_forbidden", 22, false, false},
		{"0.0.0.0", "127.0.0.1", "self_ssh_forbidden", 22, false, false},
		{"localhost", "198.51.100.20", "", 22, false, false},
		{"localhost", "100.100.1.2", "", 22, false, false},
		{"127.0.0.1", "198.51.100.20", "self_ssh_forbidden", 22, true, false},
		{"::1", "198.51.100.20", "self_ssh_forbidden", 22, true, false},
		{"localhost", "198.51.100.20", "self_ssh_forbidden", 22, true, false},
		{"::ffff:127.0.0.1", "198.51.100.20", "self_ssh_forbidden", 22, true, false},
		// Metadata, link-local, unspecified, and multicast are blocked unconditionally.
		{"169.254.169.254", "198.51.100.20", "address_forbidden", 80, false, false},
		{"fe80::1", "198.51.100.20", "address_forbidden", 22, false, false},
		{"168.63.129.16", "198.51.100.20", "address_forbidden", 80, false, false},
		{"100.100.100.200", "198.51.100.20", "address_forbidden", 80, false, false},
		{"0.0.0.0", "198.51.100.20", "address_forbidden", 22, false, false},
		{"::", "198.51.100.20", "address_forbidden", 22, false, false},
		{"224.0.0.1", "198.51.100.20", "address_forbidden", 22, false, false},
		// Confined dialing requires an enrolled SSH target matching host and port.
		{"web.example.com", "198.51.100.20", "", 22, true, true},
		{"web.example.com", "198.51.100.20", "target_not_enrolled", 2222, true, true},
		{"other.example.com", "198.51.100.20", "target_not_enrolled", 22, true, true},
		{"bad host", "198.51.100.20", "bad_request", 22, false, false},
	} {
		c := w.caller()
		c.AgentAddr = tc.from
		err := w.b.DialCheck(t.Context(), c, DialRequest{Host: tc.host, Port: tc.port, Forwarder: tc.forwarder, Confined: tc.confined})
		r, _ := errors.AsType[*Refusal](err)
		if got := ""; r != nil && r.Code != tc.code || r == nil && tc.code != got {
			t.Errorf("%s:%d from %s (fw=%v confined=%v): %v, want %q", tc.host, tc.port, tc.from, tc.forwarder, tc.confined, err, tc.code)
		}
	}
	w.mu.Lock()
	w.dnsLookups = nil
	w.mu.Unlock()
	confinedCaller := w.caller()
	confinedCaller.AgentAddr = "198.51.100.20"
	if err := w.b.DialCheck(t.Context(), confinedCaller, DialRequest{Host: "exfil.unlisted.example.com", Port: 22, Forwarder: true, Confined: true}); code(t, err) != "target_not_enrolled" {
		t.Errorf("confined unlisted host: %v, want target_not_enrolled", err)
	}
	w.mu.Lock()
	lookups := slices.Clone(w.dnsLookups)
	w.mu.Unlock()
	if len(lookups) != 0 {
		t.Errorf("confined unlisted target triggered DNS lookup: %v", lookups)
	}
	noKeys := w.caller()
	noKeys.AllowedCreds = []string{"github"}
	if err := w.b.DialCheck(t.Context(), noKeys, DialRequest{Host: "web.example.com", Port: 22}); code(t, err) != "no_ssh_credentials" {
		t.Errorf("caller without SSH keys: %v, want no_ssh_credentials", err)
	}
	w.unlocked = false
	if err := w.b.DialCheck(t.Context(), w.caller(), DialRequest{Host: "web.example.com", Port: 22}); err == nil {
		t.Error("a locked vault keeps a connection open")
	}
}

func TestLegacyUnboundCannotUseHostBoundGrant(t *testing.T) {
	w := newWorld(t)
	w.creds = nil
	w.addKey("old", w.key, true, "web")

	var grantID string
	var askedModes []string
	w.decide = func(a gate.ActionV1) (gate.ActionV1Decision, error) {
		askedModes = append(askedModes, a.Authority.GrantMode)
		if grantID != "" {
			return gate.ActionV1Decision{Decision: "allow", GrantID: grantID}, nil
		}
		d := w.tap(a, w.phone, scope(a, 15, 5, nil))
		grantID = d.GrantID
		return d, nil
	}
	// First login is host-bound and mints a multi-use grant.
	if _, err := w.sign(w.login("web", nil)); err != nil {
		t.Fatal(err)
	}
	if len(w.b.memory.grants) != 1 || askedModes[0] != "policy_or_grant" {
		t.Fatalf("expected 1 host-bound grant and policy_or_grant, got grants=%d modes=%v", len(w.b.memory.grants), askedModes)
	}

	// Second login uses unbound plain publickey: must be single_use_only and cannot use the host-bound grant.
	w.opened = 0
	var sawLive int
	w.decide = func(a gate.ActionV1) (gate.ActionV1Decision, error) {
		askedModes = append(askedModes, a.Authority.GrantMode)
		sawLive = len(a.ProxyVerifiedGrantIDs)
		return gate.ActionV1Decision{Decision: "allow", GrantID: grantID}, nil
	}
	_, err := w.sign(w.login("web", func(o *loginOpts) { o.method = methodPublicKey; o.noBind = true }))
	w.wantRefusal(err, "approval_not_proven")
	if sawLive != 0 || askedModes[1] != "single_use_only" {
		t.Fatalf("unbound login sawLive=%d mode=%q, want 0 and single_use_only", sawLive, askedModes[1])
	}

	// An unbound login carrying a signed grant must also be refused.
	w.decide = func(a gate.ActionV1) (gate.ActionV1Decision, error) {
		return w.tap(a, w.phone, scope(a, 15, 5, nil)), nil
	}
	_, err = w.sign(w.login("web", func(o *loginOpts) { o.method = methodPublicKey; o.noBind = true }))
	w.wantRefusal(err, "approval_not_proven")
}

func TestBlockEvictsNonMemberAndJWTGrants(t *testing.T) {
	for _, tc := range []struct {
		name       string
		instanceID string
		selector   string
	}{
		{"jwt run session", "jwt:ci:run-1", "jwt:ci:run-1"},
		{"non-member forwarder group", "fw:tok_1:g_abc", "fw:tok_1:g_abc"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, taps := newWorld(t), 0
			w.byGrant(15, 5, nil, &taps)
			c := w.caller()
			c.InstanceID = tc.instanceID
			if _, err := w.b.Sign(t.Context(), c, w.login("web", nil)); err != nil {
				t.Fatal(err)
			}
			if len(w.b.memory.grants) != 1 {
				t.Fatalf("expected 1 grant, got %d", len(w.b.memory.grants))
			}
			w.b.ClearBlock(c.AgentID, tc.selector)
			if len(w.b.memory.grants) != 0 {
				t.Fatalf("expected grant evicted on %s block, got %d", tc.selector, len(w.b.memory.grants))
			}
			if _, err := w.b.Sign(t.Context(), c, w.login("web", nil)); err != nil {
				t.Fatal(err)
			}
			if taps != 2 {
				t.Fatalf("expected fresh tap after block lift, got %d taps", taps)
			}
		})
	}
}

func TestClearTargetCancelsWaitingUnknownHostLogin(t *testing.T) {
	w := newWorld(t)
	waiting := make(chan struct{})
	canceled := make(chan struct{})
	w.b.o.Authorizer = &blockingAuth{
		onCall: func(ctx context.Context) {
			close(waiting)
			<-ctx.Done()
			close(canceled)
		},
	}
	done := make(chan error, 1)
	go func() {
		_, err := w.sign(w.login("other", nil))
		done <- err
	}()
	<-waiting
	w.b.ClearTarget("newly-enrolled")
	<-canceled
	w.wantRefusal(<-done, "ended")
}

func TestTargetDeleteAndReEnrollNeverResurrectsGrant(t *testing.T) {
	w := newWorld(t)
	var grantID string
	w.decide = func(a gate.ActionV1) (gate.ActionV1Decision, error) {
		if len(a.ProxyVerifiedGrantIDs) > 0 {
			return gate.ActionV1Decision{Decision: "allow", GrantID: a.ProxyVerifiedGrantIDs[0]}, nil
		}
		d := w.tap(a, w.phone, scope(a, 60, 5, nil))
		grantID = d.GrantID
		return d, nil
	}
	if _, err := w.sign(w.login("web", nil)); err != nil {
		t.Fatal(err)
	}
	if grantID == "" {
		t.Fatal("expected a grant id")
	}
	// Login #2 uses the grant without a fresh tap.
	if _, err := w.sign(w.login("web", nil)); err != nil {
		t.Fatal(err)
	}

	// Delete target and re-enroll an identical copy at revision 1 (even with the same CreatedAt!).
	saved := w.targets[0].Clone()
	w.mu.Lock()
	w.targets = nil
	w.mu.Unlock()
	w.b.ClearTarget(saved.ID)

	w.mu.Lock()
	w.targets = []store.SSHTarget{saved}
	w.mu.Unlock()

	// Broker must advertise no live grants and must refuse the stale grant id.
	w.opened = 0
	sawLive := -1
	w.decide = func(a gate.ActionV1) (gate.ActionV1Decision, error) {
		sawLive = len(a.ProxyVerifiedGrantIDs)
		return gate.ActionV1Decision{Decision: "allow", GrantID: grantID}, nil
	}
	_, err := w.sign(w.login("web", nil))
	w.wantRefusal(err, "approval_not_proven")
	if sawLive != 0 {
		t.Fatalf("expected 0 live grants after target delete+re-enroll, saw %d", sawLive)
	}

	// Even without ClearTarget, a re-enrolled target with a new CreatedAt cannot reuse a prior grant.
	w.decide = func(a gate.ActionV1) (gate.ActionV1Decision, error) {
		d := w.tap(a, w.phone, scope(a, 60, 5, nil))
		grantID = d.GrantID
		return d, nil
	}
	if _, err := w.sign(w.login("web", nil)); err != nil {
		t.Fatal(err)
	}
	w.mu.Lock()
	w.targets[0].CreatedAt = w.targets[0].CreatedAt.Add(time.Second)
	w.mu.Unlock()
	w.opened = 0
	w.decide = func(a gate.ActionV1) (gate.ActionV1Decision, error) {
		sawLive = len(a.ProxyVerifiedGrantIDs)
		return gate.ActionV1Decision{Decision: "allow", GrantID: grantID}, nil
	}
	_, err = w.sign(w.login("web", nil))
	w.wantRefusal(err, "approval_not_proven")
	if sawLive != 0 {
		t.Fatalf("expected 0 live grants when CreatedAt changed, saw %d", sawLive)
	}
}

func TestClearTargetAndCredentialCancelPendingAndDropGrants(t *testing.T) {
	w := newWorld(t)
	var grantID string
	w.decide = func(a gate.ActionV1) (gate.ActionV1Decision, error) {
		d := w.tap(a, w.phone, scope(a, 60, 5, nil))
		grantID = d.GrantID
		return d, nil
	}
	if _, err := w.sign(w.login("web", nil)); err != nil {
		t.Fatal(err)
	}
	// ClearCredential drops grants and rejects reuse.
	w.b.ClearCredential("deploy")
	w.opened = 0
	w.decide = func(a gate.ActionV1) (gate.ActionV1Decision, error) {
		if len(a.ProxyVerifiedGrantIDs) != 0 {
			t.Errorf("expected 0 live grants after ClearCredential, got %v", a.ProxyVerifiedGrantIDs)
		}
		return gate.ActionV1Decision{Decision: "allow", GrantID: grantID}, nil
	}
	_, err := w.sign(w.login("web", nil))
	w.wantRefusal(err, "approval_not_proven")

	// ClearTarget cancels an in-flight waiting login immediately.
	w.opened = 0
	waiting := make(chan struct{})
	canceled := make(chan struct{})
	w.b.o.Authorizer = &blockingAuth{
		onCall: func(ctx context.Context) {
			close(waiting)
			<-ctx.Done()
			close(canceled)
		},
	}
	done := make(chan error, 1)
	go func() {
		_, err := w.sign(w.login("web", nil))
		done <- err
	}()
	<-waiting
	w.b.ClearTarget("web")
	<-canceled
	w.wantRefusal(<-done, "ended")
}

type blockingAuth struct {
	onCall func(ctx context.Context)
}

func (b *blockingAuth) AuthorizeAction(ctx context.Context, _ gate.ActionV1) (gate.ActionV1Decision, error) {
	b.onCall(ctx)
	return gate.ActionV1Decision{}, ctx.Err()
}

func (b *blockingAuth) ReportOutcome(context.Context, gate.ActionOutcomeReport) error { return nil }

func TestNonCanonicalIPv6TriggersHostkeyChanged(t *testing.T) {
	w := newWorld(t)
	w.mu.Lock()
	w.targets[0].DialHost = "2001:db8::1"
	w.mu.Unlock()
	// Stranger host key dialing non-canonical 2001:0db8::1 must fail closed with hostkey_changed.
	req := w.login("other", nil)
	req.DialHost = "2001:0db8::1"
	_, err := w.sign(req)
	w.wantRefusal(err, "hostkey_changed")

	// IPv4-mapped IPv6 matches canonical IPv4 target.
	w.mu.Lock()
	w.targets[0].DialHost = "198.51.100.7"
	w.mu.Unlock()
	req = w.login("other", nil)
	req.DialHost = "::ffff:198.51.100.7"
	_, err = w.sign(req)
	w.wantRefusal(err, "hostkey_changed")
}

// TestApproverFloor: the strictest of the target and the floor decides which
// passkey may sign, and the gate process hears both.
func TestApproverFloor(t *testing.T) {
	strictness := []string{store.ApproverAnyPasskey, store.ApproverIOSIfPaired, store.ApproverIOSRequired}
	for target, requirement := range strictness {
		for floor := -1; floor < len(strictness); floor++ {
			for _, paired := range []bool{true, false} {
				for _, phone := range []bool{true, false} {
					w := newWorld(t)
					w.paired, w.targets[0].ApproverRequirement = paired, requirement
					if floor >= 0 {
						w.b.o.ApproverFloor = strictness[floor]
					}
					passkey := w.browser
					if phone {
						passkey = w.phone
					}
					var args struct {
						Requirement string `json:"approver_requirement"`
						Floor       string `json:"approver_floor"`
					}
					w.decide = func(a gate.ActionV1) (gate.ActionV1Decision, error) {
						if err := json.Unmarshal(a.Operation.DisplayArgs, &args); err != nil {
							t.Error(err)
						}
						return w.tap(a, passkey, nil), nil
					}
					_, err := w.sign(w.login("web", nil))
					strictest := strictness[max(target, floor)]
					want := phone || strictest == store.ApproverAnyPasskey || strictest == store.ApproverIOSIfPaired && !paired
					if (err == nil) != want || args.Requirement != requirement || args.Floor != w.b.o.ApproverFloor {
						t.Errorf("target %s, floor %q, paired %v, phone %v: %v, asked %+v", requirement, w.b.o.ApproverFloor, paired, phone, err, args)
					}
				}
			}
		}
	}
}
