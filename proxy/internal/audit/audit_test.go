package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/testing/softpasskey"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

var t0 = time.Date(2026, 10, 23, 12, 0, 0, 0, time.UTC)

// dummyAssertion satisfies Append; only TestVerifySignatures checks signatures.
var dummyAssertion = &webauthn.Assertion{ClientDataJSON: []byte("{}"), AuthenticatorData: []byte{0}, Signature: []byte{0}}

func entries() []Entry {
	return []Entry{
		{Time: t0, PasskeyID: []byte{1, 2, 0xfb}, Kind: "vault.setup", Action: json.RawMessage(`{"kind":"vault.setup"}`),
			Nonce: []byte{1}, Assertion: dummyAssertion},
		{Time: t0.Add(time.Minute), PasskeyID: []byte{1, 2, 0xfb}, Kind: "vault.unlock",
			Action: json.RawMessage(`{"duration_s":3600,"kind":"vault.unlock"}`), Duration: time.Hour,
			Nonce: []byte{2}, Assertion: dummyAssertion},
		{Time: t0.Add(time.Hour + time.Minute), Kind: KindExpire},
		{Time: t0.Add(2 * time.Hour), PasskeyID: []byte{1, 2, 0xfb}, Kind: "credential.put",
			Nonce: []byte{3}, Assertion: dummyAssertion,
			Action: json.RawMessage(`{"allow":[{"host":"api.github.com","methods":["GET"],"path":"/repos/<o>/**"}],"ciphertext_sha256":"ab","deny":[],"gate":"github","id":"github-main","inject":[],"kind":"credential.put"}`)},
	}
}

func writeLog(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries()[:2] {
		if err := l.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()
	// Reopen: the chain continues from the last record on disk.
	l, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries()[2:] {
		if err := l.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()
	return path
}

func TestAppendVerify(t *testing.T) {
	path := writeLog(t)
	n, err := VerifyChain(path)
	if err != nil || n != 4 {
		t.Fatalf("Verify = %d, %v", n, err)
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v", info.Mode().Perm())
	}
	data, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	want := []string{
		`{"prev":"","time":"2026-10-23T12:00:00Z","passkey_id":"AQL7","kind":"vault.setup","action":{"kind":"vault.setup"},"nonce":"AQ","assertion":{"client_data_json":"e30","authenticator_data":"AA","signature":"AA"}}`,
		`"kind":"vault.unlock","action":{"duration_s":3600,"kind":"vault.unlock"},"duration_s":3600,"nonce":"Ag"`,
		`"time":"2026-10-23T13:01:00Z","kind":"vault.expire"}`,
		`"path":"/repos/<o>/**"`, // canonical action kept byte for byte, no HTML escaping
	}
	for i, w := range want {
		if !strings.Contains(lines[i], w) {
			t.Errorf("line %d = %s, want it to contain %s", i, lines[i], w)
		}
	}
}

// TestRecords: the log counts the records it opened with and each one
// appended since, which the vault state read serves (C281).
func TestRecords(t *testing.T) {
	path := writeLog(t)
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if n := l.Records(); n != 4 {
		t.Fatalf("Records after Open = %d, want 4", n)
	}
	if err := l.Append(Entry{Time: time.Date(2026, 10, 23, 14, 0, 0, 0, time.UTC), Kind: "vault.lock"}); err != nil {
		t.Fatal(err)
	}
	if n := l.Records(); n != 5 {
		t.Fatalf("Records after Append = %d, want 5", n)
	}
}

func TestVerifyDetectsTampering(t *testing.T) {
	path := writeLog(t)
	data, _ := os.ReadFile(path)
	lines := bytes.SplitAfter(data, []byte("\n"))[:4]
	join := func(ls ...[]byte) []byte { return bytes.Join(ls, nil) }

	cases := map[string][]byte{
		"edited record":    bytes.Replace(data, []byte(`"duration_s":3600,"nonce"`), []byte(`"duration_s":7200,"nonce"`), 1),
		"deleted record":   join(lines[0], lines[2], lines[3]),
		"deleted first":    join(lines[1], lines[2], lines[3]),
		"swapped records":  join(lines[0], lines[2], lines[1], lines[3]),
		"partial last":     data[:len(data)-5],
		"unknown field":    bytes.Replace(data, []byte(`{"prev":""`), []byte(`{"prev":"","x":1`), 1),
		"not JSON":         append(bytes.Clone(data), []byte("garbage\n")...),
		"trailing in last": append(bytes.Clone(data[:len(data)-1]), []byte(`{"kind":"x"}`+"\n")...),
		"inserted foreign": join(lines[0], []byte(`{"prev":"","time":"2026-10-23T12:00:00Z","kind":"vault.lock"}`+"\n"), lines[1]),
	}
	for name, tampered := range cases {
		if err := os.WriteFile(path, tampered, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyChain(path); !errors.Is(err, ErrBrokenChain) {
			t.Errorf("%s: Verify = %v, want ErrBrokenChain", name, err)
		}
		if _, err := Open(path); !errors.Is(err, ErrBrokenChain) {
			t.Errorf("%s: Open = %v, want ErrBrokenChain", name, err)
		}
	}
}

func TestAppendRejects(t *testing.T) {
	l, err := Open(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for name, e := range map[string]Entry{
		"no kind":              {Time: t0},
		"no time":              {Kind: "vault.lock"},
		"negative duration":    {Time: t0, Kind: "vault.unlock", Duration: -time.Second},
		"action with newline":  {Time: t0, Kind: "vault.lock", Action: json.RawMessage("{\n\"kind\":\"vault.lock\"}")},
		"action not JSON":      {Time: t0, Kind: "vault.lock", Action: json.RawMessage(`{"kind"`)},
		"action with trailing": {Time: t0, Kind: "vault.lock", Action: json.RawMessage(`{"kind":"vault.lock"} `)},
	} {
		if err := l.Append(e); !errors.Is(err, ErrBadEntry) {
			t.Errorf("%s: %v, want ErrBadEntry", name, err)
		}
	}
}

func TestEmptyLogVerifies(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	if n, err := VerifyChain(path); err != nil || n != 0 {
		t.Errorf("Verify empty = %d, %v", n, err)
	}
	if _, err := VerifyChain(filepath.Join(t.TempDir(), "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Verify missing = %v", err)
	}
}

func TestTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if got, err := l.Tail(10); err != nil || len(got) != 0 {
		t.Fatalf("empty Tail = %d records, %v", len(got), err)
	}
	for _, e := range entries() {
		if err := l.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	data, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	got, err := l.Tail(2)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || string(got[0]) != lines[2] || string(got[1]) != lines[3] {
		t.Fatalf("Tail(2) = %q", got)
	}
	if all, _ := l.Tail(100); len(all) != 4 {
		t.Fatalf("Tail(100) = %d records", len(all))
	}
}

func TestAppendRejectsPasskeyWithoutAssertion(t *testing.T) {
	l, err := Open(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for name, e := range map[string]Entry{
		"no assertion":          {Time: t0, Kind: "vault.lock", PasskeyID: []byte{1}, Nonce: []byte{1}},
		"no nonce":              {Time: t0, Kind: "vault.lock", PasskeyID: []byte{1}, Assertion: dummyAssertion},
		"assertion, no passkey": {Time: t0, Kind: "vault.lock", Nonce: []byte{1}, Assertion: dummyAssertion},
	} {
		if err := l.Append(e); !errors.Is(err, ErrBadEntry) {
			t.Errorf("%s: %v, want ErrBadEntry", name, err)
		}
	}
}

// signedEntry builds an entry the way internal/admin does: a nonce, the
// challenge over the canonical action, and the passkey's assertion over it.
func signedEntry(t *testing.T, c *softpasskey.Credential, at time.Time, action string) Entry {
	t.Helper()
	canonical, err := webauthn.CanonicalAction([]byte(action))
	if err != nil {
		t.Fatal(err)
	}
	nonce := bytes.Repeat([]byte{byte(at.Minute())}, 32)
	challenge, _ := webauthn.ChallengeFor(canonical, nonce)
	a, err := c.Assert(challenge)
	if err != nil {
		t.Fatal(err)
	}
	var head struct{ Kind string }
	_ = json.Unmarshal(canonical, &head)
	return Entry{Time: at, PasskeyID: c.ID, Kind: head.Kind, Action: canonical, Nonce: nonce, Assertion: &a}
}

func passkeyActionJSON(kind string, c *softpasskey.Credential, reg webauthn.Registration) string {
	b, _ := json.Marshal(map[string]any{
		"kind": kind, "credential_id": webauthn.Base64URL(c.ID), "public_key": reg.PublicKey, "alg": reg.Alg,
	})
	return string(b)
}

// TestVerifySecurityChanges (C289): a security.start holds a
// passkey.remove or passkey.add signed by a passkey that unlocks; a cancel
// ends it; a finish by its signer at least 24 h and at most 8 days later
// applies it. Any other order or signer fails.
func TestVerifySecurityChanges(t *testing.T) {
	auth := softpasskey.New("vault.test", "https://vault.test")
	first, reg1, _ := auth.Register([]byte{0})
	second, reg2, _ := auth.Register([]byte{0})
	unlocking := func(kind string, c *softpasskey.Credential, reg webauthn.Registration) string {
		b, _ := json.Marshal(map[string]any{"kind": kind, "credential_id": webauthn.Base64URL(c.ID), "public_key": reg.PublicKey, "alg": reg.Alg, "wrapped_vault_key": "AAAA"})
		return string(b)
	}
	write := func(es ...Entry) string {
		path := filepath.Join(t.TempDir(), "audit.jsonl")
		l, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		for _, e := range es {
			if err := l.Append(e); err != nil {
				t.Fatal(err)
			}
		}
		return path
	}
	setup := signedEntry(t, first, t0, unlocking("vault.setup", first, reg1))
	add := signedEntry(t, first, t0.Add(time.Minute), unlocking("passkey.add", second, reg2))
	start := signedEntry(t, first, t0.Add(2*time.Minute), `{"credential_id":"`+string(mustB64(second.ID))+`","kind":"passkey.remove"}`)
	start.Kind = KindSecurityStart
	sum := sha256.Sum256(start.Nonce)
	id := string(mustB64(sum[:16]))
	end := func(kind string, c *softpasskey.Credential, after time.Duration) Entry {
		return signedEntry(t, c, start.Time.Add(after), `{"id":"`+id+`","kind":"`+kind+`"}`)
	}
	n, keys, err := Verify(write(setup, add, start, end(KindSecurityFinish, first, 24*time.Hour+3*time.Minute)))
	if err != nil || n != 4 || len(keys) != 1 || !bytes.Equal(keys[0].CredentialID, first.ID) {
		t.Fatalf("Verify = %d, %d keys, %v", n, len(keys), err)
	}
	if _, keys, err := Verify(write(setup, add, start, end(KindSecurityCancel, second, 3*time.Minute))); err != nil || len(keys) != 2 {
		t.Fatalf("cancel: %d keys, %v", len(keys), err)
	}
	for name, es := range map[string][]Entry{
		"finish within 24 h":    {setup, add, start, end(KindSecurityFinish, first, 23*time.Hour)},
		"finish after 8 days":   {setup, add, start, end(KindSecurityFinish, first, 8*24*time.Hour+time.Hour)},
		"finish by another":     {setup, add, start, end(KindSecurityFinish, second, 24*time.Hour+3*time.Minute)},
		"finish after a cancel": {setup, add, start, end(KindSecurityCancel, second, 3*time.Minute), end(KindSecurityFinish, first, 24*time.Hour+4*time.Minute)},
		"finish of no start":    {setup, add, end(KindSecurityFinish, first, 24*time.Hour+3*time.Minute)},
	} {
		if _, _, err := Verify(write(es...)); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s: Verify = %v, want ErrBadSignature", name, err)
		}
	}
}

func mustB64(b []byte) []byte { return []byte(base64.RawURLEncoding.EncodeToString(b)) }

func TestVerifySignatures(t *testing.T) {
	auth := softpasskey.New("vault.test", "https://vault.test")
	first, reg1, _ := auth.Register([]byte{0})
	second, reg2, _ := auth.Register([]byte{0})
	stranger, _, _ := auth.Register([]byte{0})

	write := func(es ...Entry) string {
		path := filepath.Join(t.TempDir(), "audit.jsonl")
		l, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		for _, e := range es {
			if err := l.Append(e); err != nil {
				t.Fatal(err)
			}
		}
		return path
	}
	setup := signedEntry(t, first, t0, passkeyActionJSON("vault.setup", first, reg1))
	add := signedEntry(t, first, t0.Add(time.Minute), passkeyActionJSON("passkey.add", second, reg2))
	bySecond := signedEntry(t, second, t0.Add(2*time.Minute), `{"kind":"vault.unlock","duration_s":60}`)
	remove := signedEntry(t, second, t0.Add(3*time.Minute), `{"kind":"passkey.remove","credential_id":"`+base64.RawURLEncoding.EncodeToString(first.ID)+`"}`)
	expire := Entry{Time: t0.Add(4 * time.Minute), Kind: KindExpire}

	// The removed first passkey's records verify through the setup record; the
	// log leaves only the second passkey trusted (D101).
	path := write(setup, add, bySecond, remove, expire)
	n, keys, err := Verify(path)
	if err != nil || n != 5 {
		t.Fatalf("Verify = %d, %v", n, err)
	}
	if len(keys) != 1 || !bytes.Equal(keys[0].CredentialID, second.ID) || !bytes.Equal(keys[0].PublicKey, reg2.PublicKey) || keys[0].Alg != reg2.Alg {
		t.Fatalf("Verify keys = %+v, want only the second passkey", keys)
	}

	forged := signedEntry(t, stranger, t0.Add(5*time.Minute), `{"kind":"token.revoke","id":"AAAAAAAAAAA"}`)
	swapped := bySecond
	swapped.Action = json.RawMessage(`{"duration_s":3600,"kind":"vault.unlock"}`)
	selfSigned := signedEntry(t, stranger, t0.Add(6*time.Minute), passkeyActionJSON("vault.setup", first, reg1))
	// D83: a removed passkey's later records fail.
	byRemoved := signedEntry(t, first, t0.Add(7*time.Minute), `{"kind":"token.revoke","id":"AAAAAAAAAAA"}`)
	if _, _, err := Verify(write(setup, add, bySecond, remove, byRemoved)); !errors.Is(err, ErrBadSignature) {
		t.Errorf("record by a removed passkey: Verify = %v, want ErrBadSignature", err)
	}
	// D83: the origin and RP ID hash must match the setup record's, and UV must be set.
	withAuth := func(edit func(a *softpasskey.Authenticator), at time.Time) Entry {
		saved := *auth
		edit(auth)
		defer func() { *auth = saved }()
		return signedEntry(t, second, at, `{"kind":"vault.unlock","duration_s":60}`)
	}
	wrongOrigin := withAuth(func(a *softpasskey.Authenticator) { a.Origin = "https://evil.test" }, t0.Add(8*time.Minute))
	wrongRPID := withAuth(func(a *softpasskey.Authenticator) { a.RPID = "evil.test" }, t0.Add(9*time.Minute))
	noUV := withAuth(func(a *softpasskey.Authenticator) { a.NoUV = true }, t0.Add(10*time.Minute))

	cases := map[string][]Entry{
		"wrong origin":           {setup, add, wrongOrigin},
		"wrong rp id":            {setup, add, wrongRPID},
		"no user verification":   {setup, add, noUV},
		"unknown passkey":        {setup, forged},
		"action changed":         {setup, add, swapped},
		"setup by another key":   {selfSigned},
		"lock without assertion": {setup, {Time: t0, Kind: "credential.delete"}},
	}
	for name, es := range cases {
		if _, _, err := Verify(write(es...)); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s: Verify = %v, want ErrBadSignature", name, err)
		}
	}
}

func TestVerifyFetchGet(t *testing.T) {
	auth := softpasskey.New("vault.test", "https://vault.test")
	first, reg1, _ := auth.Register([]byte{0})
	write := func(es ...Entry) string {
		path := filepath.Join(t.TempDir(), "audit.jsonl")
		l, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		for _, e := range es {
			if err := l.Append(e); err != nil {
				t.Fatal(err)
			}
		}
		return path
	}
	setup := signedEntry(t, first, t0, passkeyActionJSON("vault.setup", first, reg1))
	get, err := FetchGet(t0.Add(time.Minute), "github", "github-ro", "api.github.com:443", "/repos/o/r/compare/a...b&c", "")
	if err != nil {
		t.Fatal(err)
	}
	path := write(setup, get)
	if n, _, err := Verify(path); err != nil || n != 2 {
		t.Fatalf("Verify = %d, %v", n, err)
	}
	data, _ := os.ReadFile(path)
	want := `"kind":"fetch.get","action":{"credential_id":"github-ro","gate":"github","host":"api.github.com:443","kind":"fetch.get","path":"/repos/o/r/compare/a...b&c"}}`
	if !strings.HasSuffix(strings.TrimSpace(string(data)), want) || strings.Count(string(data), "passkey_id") != 1 {
		t.Fatalf("log = %s, want the last record to end with %s", data, want)
	}

	if _, err := FetchGet(t0, "github", "", "api.github.com:443", "/x", ""); !errors.Is(err, ErrBadEntry) {
		t.Errorf("FetchGet without a credential id = %v, want ErrBadEntry", err)
	}
	if _, err := FetchGet(t0, "", "github-ro", "api.github.com:443", "/x", ""); !errors.Is(err, ErrBadEntry) {
		t.Errorf("FetchGet without a gate = %v, want ErrBadEntry", err)
	}
	fields := `"credential_id":"github-ro","gate":"github","host":"api.github.com:443","kind":"fetch.get","path":"/x"`
	bare := func(action string) Entry {
		return Entry{Time: t0.Add(time.Minute), Kind: KindFetchGet, Action: json.RawMessage(action)}
	}
	withPasskey := signedEntry(t, first, t0.Add(2*time.Minute), `{`+fields+`}`)
	withDuration := bare(`{` + fields + `}`)
	withDuration.Duration = time.Minute
	cases := map[string]Entry{
		"with passkey":     withPasskey,
		"with duration":    withDuration,
		"no action":        {Time: t0.Add(time.Minute), Kind: KindFetchGet},
		"no credential id": bare(`{"gate":"github","host":"api.github.com:443","kind":"fetch.get","path":"/x"}`),
		"no gate":          bare(`{"credential_id":"github-ro","host":"api.github.com:443","kind":"fetch.get","path":"/x"}`),
		// audit verify reads only gate.
		"authorizer member":   bare(`{"authorizer":"github","credential_id":"github-ro","host":"api.github.com:443","kind":"fetch.get","path":"/x"}`),
		"both members":        bare(`{"authorizer":"github",` + fields + `}`),
		"empty host":          bare(`{"credential_id":"github-ro","gate":"github","host":"","kind":"fetch.get","path":"/x"}`),
		"relative path":       bare(`{"credential_id":"github-ro","gate":"github","host":"api.github.com:443","kind":"fetch.get","path":"x"}`),
		"unknown field":       bare(`{` + fields + `,"query":"page=2"}`),
		"action kind differs": bare(`{"credential_id":"github-ro","gate":"github","host":"api.github.com:443","kind":"vault.lock","path":"/x"}`),
		"action not object":   bare(`"fetch.get"`),
		"empty subresource":   bare(`{` + fields + `,"subresource":""}`),
		"subresource query":   bare(`{` + fields + `,"subresource":"policy=1"}`),
	}
	for name, e := range cases {
		if _, _, err := Verify(write(setup, e)); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s: Verify = %v, want ErrBadSignature", name, err)
		}
	}
}

// An S3 subresource GET's fetch.get carries subresource, and an operation
// fetch writes fetch.call; audit verify accepts both, written beside a
// fetch.get without subresource, and refuses each malformed one.
func TestVerifyAWSFetchRecords(t *testing.T) {
	auth := softpasskey.New("vault.test", "https://vault.test")
	first, reg1, _ := auth.Register([]byte{0})
	write := func(es ...Entry) string {
		path := filepath.Join(t.TempDir(), "audit.jsonl")
		l, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		for _, e := range es {
			if err := l.Append(e); err != nil {
				t.Fatal(err)
			}
		}
		return path
	}
	setup := signedEntry(t, first, t0, passkeyActionJSON("vault.setup", first, reg1))
	plain, err1 := FetchGet(t0.Add(time.Minute), "github", "github-ro", "api.github.com:443", "/repos/o/r", "")
	sub, err2 := FetchGet(t0.Add(time.Minute), "aws", "aws-main", "s3.us-east-1.amazonaws.com:443", "/my-bucket", "policy")
	call, err3 := FetchCall(t0.Add(time.Minute), "aws", "aws-main", "iam.amazonaws.com:443", "iam:GetRole")
	if err := errors.Join(err1, err2, err3); err != nil {
		t.Fatal(err)
	}
	if want := `{"credential_id":"aws-main","gate":"aws","host":"s3.us-east-1.amazonaws.com:443","kind":"fetch.get","path":"/my-bucket","subresource":"policy"}`; string(sub.Action) != want {
		t.Fatalf("fetch.get action %s, want %s", sub.Action, want)
	}
	if want := `{"credential_id":"aws-main","gate":"aws","host":"iam.amazonaws.com:443","kind":"fetch.call","operation":"iam:GetRole"}`; string(call.Action) != want || call.Kind != KindFetchCall {
		t.Fatalf("fetch.call %s action %s, want %s", call.Kind, call.Action, want)
	}
	if strings.Contains(string(plain.Action), "subresource") {
		t.Fatalf("a fetch.get without a subresource carries the member: %s", plain.Action)
	}
	if n, _, err := Verify(write(setup, plain, sub, call)); err != nil || n != 4 {
		t.Fatalf("Verify = %d, %v", n, err)
	}

	for name, err := range map[string]error{
		"no operation":       errOf(FetchCall(t0, "aws", "aws-main", "iam.amazonaws.com:443", "")),
		"bare operation":     errOf(FetchCall(t0, "aws", "aws-main", "iam.amazonaws.com:443", "GetRole")),
		"no service model":   errOf(FetchCall(t0, "aws", "aws-main", "iam.amazonaws.com:443", ":GetRole")),
		"call no gate":       errOf(FetchCall(t0, "", "aws-main", "iam.amazonaws.com:443", "iam:GetRole")),
		"subresource query":  errOf(FetchGet(t0, "aws", "aws-main", "s3.us-east-1.amazonaws.com:443", "/b", "policy=1")),
		"subresource two":    errOf(FetchGet(t0, "aws", "aws-main", "s3.us-east-1.amazonaws.com:443", "/b", "acl&policy")),
		"call no credential": errOf(FetchCall(t0, "aws", "", "iam.amazonaws.com:443", "iam:GetRole")),
	} {
		if !errors.Is(err, ErrBadEntry) {
			t.Errorf("%s: %v, want ErrBadEntry", name, err)
		}
	}

	fields := `"credential_id":"aws-main","gate":"aws","host":"iam.amazonaws.com:443","kind":"fetch.call","operation":"iam:GetRole"`
	bare := func(action string) Entry {
		return Entry{Time: t0.Add(time.Minute), Kind: KindFetchCall, Action: json.RawMessage(action)}
	}
	withDuration := bare(`{` + fields + `}`)
	withDuration.Duration = time.Minute
	for name, e := range map[string]Entry{
		"with passkey":        signedEntry(t, first, t0.Add(2*time.Minute), `{`+fields+`}`),
		"with duration":       withDuration,
		"no action":           {Time: t0.Add(time.Minute), Kind: KindFetchCall},
		"no operation":        bare(`{"credential_id":"aws-main","gate":"aws","host":"iam.amazonaws.com:443","kind":"fetch.call"}`),
		"path member":         bare(`{` + fields + `,"path":"/"}`),
		"subresource member":  bare(`{` + fields + `,"subresource":"acl"}`),
		"action kind differs": bare(`{"credential_id":"aws-main","gate":"aws","host":"iam.amazonaws.com:443","kind":"fetch.get","operation":"iam:GetRole"}`),
	} {
		if _, _, err := Verify(write(setup, e)); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s: Verify = %v, want ErrBadSignature", name, err)
		}
	}
}

func errOf(_ Entry, err error) error { return err }

func TestVerifyPutMany(t *testing.T) {
	auth := softpasskey.New("vault.test", "https://vault.test")
	first, reg1, _ := auth.Register([]byte{0})
	write := func(es ...Entry) string {
		path := filepath.Join(t.TempDir(), "audit.jsonl")
		l, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		for _, e := range es {
			if err := l.Append(e); err != nil {
				t.Fatal(err)
			}
		}
		return path
	}
	setup := signedEntry(t, first, t0, passkeyActionJSON("vault.setup", first, reg1))
	sum := strings.Repeat("ab", 32)
	item := func(id, extra string) string {
		return `{"allow":[{"host":"api.openai.com","methods":["*"],"path":"/v1/**"}],"ciphertext_sha256":"` + sum +
			`","deny":[],"gate":"","group":"","id":"` + id + `","inject":[{"host":"api.openai.com","scheme":"bearer"}],"replaces":false` + extra + `}`
	}
	putMany := func(items ...string) string {
		return `{"kind":"credential.put_many","credentials":[` + strings.Join(items, ",") + `]}`
	}
	// A record from before env existed has no env member; a later one has it.
	ok := signedEntry(t, first, t0.Add(time.Minute), putMany(item("anthropic", ""), item("openai", "")))
	withEnv := signedEntry(t, first, t0.Add(90*time.Second), putMany(item("gemini", `,"env":["GEMINI_API_KEY","GOOGLE_API_KEY"]`), item("openai", `,"env":[]`)))
	// One with a placeholder and a folder.
	withPlaceholder := signedEntry(t, first, t0.Add(100*time.Second), putMany(item("openai", `,"env":[],"folder":"folder-1","placeholder":"scro-openai"`)))
	if n, _, err := Verify(write(setup, ok, withEnv, withPlaceholder)); err != nil || n != 4 {
		t.Fatalf("Verify = %d, %v", n, err)
	}

	withDuration := ok
	withDuration.Duration = time.Minute
	cases := map[string]Entry{
		"with duration":     withDuration,
		"with a ciphertext": signedEntry(t, first, t0.Add(2*time.Minute), putMany(item("openai", `,"ciphertext":"AAAA"`))),
		"unsorted":          signedEntry(t, first, t0.Add(3*time.Minute), putMany(item("openai", ""), item("anthropic", ""))),
		"duplicate id":      signedEntry(t, first, t0.Add(4*time.Minute), putMany(item("openai", ""), item("openai", ""))),
		"no credentials":    signedEntry(t, first, t0.Add(5*time.Minute), putMany()),
		"short hash": signedEntry(t, first, t0.Add(6*time.Minute),
			strings.Replace(putMany(item("openai", "")), sum, "ab", 1)),
		"missing replaces": signedEntry(t, first, t0.Add(7*time.Minute),
			strings.Replace(putMany(item("openai", "")), `,"replaces":false`, "", 1)),
		"missing gate": signedEntry(t, first, t0.Add(12*time.Minute),
			strings.Replace(putMany(item("openai", "")), `"gate":"",`, "", 1)),
		"authorizer member": signedEntry(t, first, t0.Add(13*time.Minute),
			strings.Replace(putMany(item("openai", "")), `"gate":""`, `"authorizer":""`, 1)),
		"null env":        signedEntry(t, first, t0.Add(8*time.Minute), putMany(item("openai", `,"env":null`))),
		"unsorted env":    signedEntry(t, first, t0.Add(9*time.Minute), putMany(item("openai", `,"env":["B","A"]`))),
		"invalid name":    signedEntry(t, first, t0.Add(10*time.Minute), putMany(item("openai", `,"env":["OPENAI-KEY"]`))),
		"env not names":   signedEntry(t, first, t0.Add(11*time.Minute), putMany(item("openai", `,"env":"OPENAI_API_KEY"`))),
		"bad placeholder": signedEntry(t, first, t0.Add(14*time.Minute), putMany(item("openai", `,"placeholder":"scro openai"`))),
		"bad folder":      signedEntry(t, first, t0.Add(15*time.Minute), putMany(item("openai", `,"folder":" folder-1"`))),
	}
	for name, e := range cases {
		if _, _, err := Verify(write(setup, e)); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s: Verify = %v, want ErrBadSignature", name, err)
		}
	}
}

// A credential.put_many that sealed an intake carries its intake member
// (docs/intake.md §4); audit verify checks its shape.
func TestVerifyPutManyIntake(t *testing.T) {
	auth := softpasskey.New("vault.test", "https://vault.test")
	first, reg1, _ := auth.Register([]byte{0})
	write := func(es ...Entry) string {
		path := filepath.Join(t.TempDir(), "audit.jsonl")
		l, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		for _, e := range es {
			if err := l.Append(e); err != nil {
				t.Fatal(err)
			}
		}
		return path
	}
	setup := signedEntry(t, first, t0, passkeyActionJSON("vault.setup", first, reg1))
	item := `{"allow":[{"host":"api.openai.com","methods":["*"],"path":"/v1/**"}],"ciphertext_sha256":"` + strings.Repeat("ab", 32) +
		`","deny":[],"env":["OPENAI_API_KEY"],"gate":"","group":"","id":"openai","inject":[{"host":"api.openai.com","scheme":"bearer"}],"replaces":false}`
	id := base64.RawURLEncoding.EncodeToString(make([]byte, 16))
	sealed := func(intake string) string {
		return `{"kind":"credential.put_many","credentials":[` + item + `],"intake":` + intake + `}`
	}
	ok := signedEntry(t, first, t0.Add(time.Minute), sealed(`{"id":"`+id+`","entries":[{"credential_id":"openai","index":0,"env_name":"OPENAI_API_KEY"},{"credential_id":"openai","index":3,"env_name":"OPENAI_API_KEY"}]}`))
	if n, _, err := Verify(write(setup, ok)); err != nil || n != 2 {
		t.Fatalf("Verify = %d, %v", n, err)
	}
	at := t0.Add(2 * time.Minute)
	for name, intake := range map[string]string{
		"unknown member":      `{"id":"` + id + `","entries":[{"credential_id":"openai","index":0,"env_name":"OPENAI_API_KEY"}],"state":"sealed"}`,
		"entry member":        `{"id":"` + id + `","entries":[{"credential_id":"openai","index":0,"env_name":"OPENAI_API_KEY","value":"x"}]}`,
		"short id":            `{"id":"` + id[:20] + `","entries":[{"credential_id":"openai","index":0,"env_name":"OPENAI_API_KEY"}]}`,
		"no entries":          `{"id":"` + id + `","entries":[]}`,
		"index twice":         `{"id":"` + id + `","entries":[{"credential_id":"openai","index":1,"env_name":"OPENAI_API_KEY"},{"credential_id":"openai","index":1,"env_name":"OPENAI_API_KEY"}]}`,
		"no index":            `{"id":"` + id + `","entries":[{"credential_id":"openai","env_name":"OPENAI_API_KEY"}]}`,
		"another credential":  `{"id":"` + id + `","entries":[{"credential_id":"gemini","index":0,"env_name":"GEMINI_API_KEY"}]}`,
		"no placeholder name": `{"id":"` + id + `","entries":[{"credential_id":"openai","index":0,"env_name":""}]}`,
	} {
		at = at.Add(time.Minute)
		if _, _, err := Verify(write(setup, signedEntry(t, first, at, sealed(intake)))); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s: Verify = %v, want ErrBadSignature", name, err)
		}
	}
}

func TestVerifySetCredentials(t *testing.T) {
	auth := softpasskey.New("vault.test", "https://vault.test")
	first, reg1, _ := auth.Register([]byte{0})
	write := func(es ...Entry) string {
		path := filepath.Join(t.TempDir(), "audit.jsonl")
		l, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		for _, e := range es {
			if err := l.Append(e); err != nil {
				t.Fatal(err)
			}
		}
		return path
	}
	setup := signedEntry(t, first, t0, passkeyActionJSON("vault.setup", first, reg1))
	set := func(at time.Duration, action string) Entry { return signedEntry(t, first, t0.Add(at), action) }
	ok := set(time.Minute, `{"credentials":["github-main","openai"],"id":"AAECAwQFBgc","kind":"token.set_credentials"}`)
	if n, _, err := Verify(write(setup, ok)); err != nil || n != 2 {
		t.Fatalf("Verify = %d, %v", n, err)
	}
	// [] leaves a token with no credentials, for scro import (C138).
	none := set(90*time.Second, `{"credentials":[],"id":"AAECAwQFBgc","kind":"token.set_credentials"}`)
	if n, _, err := Verify(write(setup, ok, none)); err != nil || n != 3 {
		t.Fatalf("Verify with no credentials = %d, %v", n, err)
	}
	withDuration := ok
	withDuration.Duration = time.Minute
	cases := map[string]Entry{
		"with duration":    withDuration,
		"no credentials":   set(2*time.Minute, `{"id":"AAECAwQFBgc","kind":"token.set_credentials"}`),
		"repeated":         set(3*time.Minute, `{"credentials":["openai","openai"],"id":"AAECAwQFBgc","kind":"token.set_credentials"}`),
		"no id":            set(4*time.Minute, `{"credentials":["openai"],"kind":"token.set_credentials"}`),
		"extra member":     set(5*time.Minute, `{"credentials":["openai"],"id":"AAECAwQFBgc","kind":"token.set_credentials","ttl_s":60}`),
		"empty credential": set(6*time.Minute, `{"credentials":[""],"id":"AAECAwQFBgc","kind":"token.set_credentials"}`),
		"credentials null": set(7*time.Minute, `{"credentials":null,"id":"AAECAwQFBgc","kind":"token.set_credentials"}`),
	}
	for name, e := range cases {
		if _, _, err := Verify(write(setup, e)); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s: Verify = %v, want ErrBadSignature", name, err)
		}
	}
}

// TestVerifyEdits: a credential.set_folder, token.set_label, token.set_cidrs,
// token.set_alerts, credential.set_rules, credential.set_env or
// credential.set_tokens record verifies with exactly its action's members, well formed, and no duration.
func TestVerifyEdits(t *testing.T) {
	auth := softpasskey.New("vault.test", "https://vault.test")
	first, reg1, _ := auth.Register([]byte{0})
	write := func(es ...Entry) string {
		path := filepath.Join(t.TempDir(), "audit.jsonl")
		l, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		for _, e := range es {
			if err := l.Append(e); err != nil {
				t.Fatal(err)
			}
		}
		return path
	}
	setup := signedEntry(t, first, t0, passkeyActionJSON("vault.setup", first, reg1))
	at := t0
	set := func(action string) Entry { at = at.Add(time.Minute); return signedEntry(t, first, at, action) }
	ok := []Entry{
		set(`{"folder":"folder-1","ids":["anthropic","openai"],"kind":"credential.set_folder"}`),
		set(`{"folder":"","ids":["openai"],"kind":"credential.set_folder"}`),
		set(`{"id":"AAECAwQFBgc","kind":"token.set_label","label":"Laptop · Claude"}`),
		set(`{"id":"AAECAwQFBgc","kind":"token.set_label","label":""}`),
		set(`{"id":"AAECAwQFBgc","kind":"token.set_cidrs","source_cidrs":["10.0.0.0/8","fc00::/7"]}`),
		// Key-bound machine tokens may clear source CIDRs to allow any address.
		set(`{"id":"AAECAwQFBgc","kind":"token.set_cidrs","source_cidrs":[]}`),
		// C159: back to waiting for its next first use.
		set(`{"bind_first_use":true,"id":"AAECAwQFBgc","kind":"token.set_cidrs","source_cidrs":[]}`),
		// C179.
		set(`{"alerts_s":[86400,14400],"id":"AAECAwQFBgc","kind":"token.set_alerts"}`),
		set(`{"alerts_s":[],"id":"AAECAwQFBgc","kind":"token.set_alerts"}`),
		// C205.
		set(`{"allow":[` + cfAllow + `],"deny":[],"id":"cloudflare-k3n9x2ab","inject":[` + cfInject + `],"kind":"credential.set_rules"}`),
		// C366: it adds the gate, with a group.
		set(`{"allow":[` + cfAllow + `],"deny":[],"gate":"cloudflare","group":"cloudflare","id":"cloudflare-k3n9x2ab","inject":[` + cfInject + `],"kind":"credential.set_rules"}`),
		// C209; a name C204 refuses in an action stays valid in the log.
		set(`{"env":["CF_API_TOKEN","CLOUDFLARE_API_TOKEN"],"id":"cloudflare-k3n9x2ab","kind":"credential.set_env"}`),
		set(`{"env":[],"id":"cloudflare-k3n9x2ab","kind":"credential.set_env"}`),
		set(`{"env":["PATH"],"id":"cloudflare-k3n9x2ab","kind":"credential.set_env"}`),
		set(`{"add":[` + tokA + `,` + tokB + `],"id":"openai","kind":"credential.set_tokens"}`),
		set(`{"id":"openai","kind":"credential.set_tokens","remove":[` + tokA + `]}`),
		set(`{"add":[` + tokB + `],"id":"openai","kind":"credential.set_tokens","remove":[` + tokA + `]}`),
	}
	if n, _, err := Verify(write(append([]Entry{setup}, ok...)...)); err != nil || n != 1+len(ok) {
		t.Fatalf("Verify = %d, %v", n, err)
	}
	withDuration := ok[0]
	withDuration.Duration = time.Minute
	cases := map[string]Entry{
		"with duration":     withDuration,
		"folder no ids":     set(`{"folder":"f","ids":[],"kind":"credential.set_folder"}`),
		"folder unsorted":   set(`{"folder":"f","ids":["openai","anthropic"],"kind":"credential.set_folder"}`),
		"folder repeated":   set(`{"folder":"f","ids":["openai","openai"],"kind":"credential.set_folder"}`),
		"folder missing":    set(`{"ids":["openai"],"kind":"credential.set_folder"}`),
		"folder bad":        set(`{"folder":"f\n","ids":["openai"],"kind":"credential.set_folder"}`),
		"folder extra":      set(`{"folder":"f","ids":["openai"],"kind":"credential.set_folder","id":"x"}`),
		"label missing":     set(`{"id":"AAECAwQFBgc","kind":"token.set_label"}`),
		"label no id":       set(`{"kind":"token.set_label","label":"x"}`),
		"label control":     set(`{"id":"AAECAwQFBgc","kind":"token.set_label","label":"a\u0007"}`),
		"label too long":    set(`{"id":"AAECAwQFBgc","kind":"token.set_label","label":"` + strings.Repeat("a", 101) + `"}`),
		"cidrs missing":     set(`{"id":"AAECAwQFBgc","kind":"token.set_cidrs"}`),
		"cidrs not canonic": set(`{"id":"AAECAwQFBgc","kind":"token.set_cidrs","source_cidrs":["10.0.0.1/8"]}`),
		"cidrs extra":       set(`{"id":"AAECAwQFBgc","kind":"token.set_cidrs","source_cidrs":["10.0.0.0/8"],"ttl_s":1}`),
		"first use false":   set(`{"bind_first_use":false,"id":"AAECAwQFBgc","kind":"token.set_cidrs","source_cidrs":[]}`),
		"first use cidrs":   set(`{"bind_first_use":true,"id":"AAECAwQFBgc","kind":"token.set_cidrs","source_cidrs":["10.0.0.0/8"]}`),
		"first use no list": set(`{"bind_first_use":true,"id":"AAECAwQFBgc","kind":"token.set_cidrs"}`),
		"alerts missing":    set(`{"id":"AAECAwQFBgc","kind":"token.set_alerts"}`),
		"alerts no id":      set(`{"alerts_s":[3600],"kind":"token.set_alerts"}`),
		"alerts unsorted":   set(`{"alerts_s":[3600,86400],"id":"AAECAwQFBgc","kind":"token.set_alerts"}`),
		"alerts too short":  set(`{"alerts_s":[60],"id":"AAECAwQFBgc","kind":"token.set_alerts"}`),
		"alerts extra":      set(`{"alerts_s":[3600],"id":"AAECAwQFBgc","kind":"token.set_alerts","label":"x"}`),
		"rules no id":       set(`{"allow":[` + cfAllow + `],"deny":[],"inject":[` + cfInject + `],"kind":"credential.set_rules"}`),
		"rules no allow":    set(`{"allow":[],"deny":[],"id":"cloudflare-k3n9x2ab","inject":[` + cfInject + `],"kind":"credential.set_rules"}`),
		"rules deny null":   set(`{"allow":[` + cfAllow + `],"deny":null,"id":"cloudflare-k3n9x2ab","inject":[` + cfInject + `],"kind":"credential.set_rules"}`),
		"rules no inject":   set(`{"allow":[` + cfAllow + `],"deny":[],"id":"cloudflare-k3n9x2ab","inject":[],"kind":"credential.set_rules"}`),
		"rules extra":       set(`{"allow":[` + cfAllow + `],"deny":[],"env":[],"id":"cloudflare-k3n9x2ab","inject":[` + cfInject + `],"kind":"credential.set_rules"}`),
		"rules empty gate":  set(`{"allow":[` + cfAllow + `],"deny":[],"gate":"","id":"cloudflare-k3n9x2ab","inject":[` + cfInject + `],"kind":"credential.set_rules"}`),
		"rules group alone": set(`{"allow":[` + cfAllow + `],"deny":[],"group":"cloudflare","id":"cloudflare-k3n9x2ab","inject":[` + cfInject + `],"kind":"credential.set_rules"}`),
		"env no id":         set(`{"env":["CF_API_TOKEN"],"kind":"credential.set_env"}`),
		"env null":          set(`{"env":null,"id":"cloudflare-k3n9x2ab","kind":"credential.set_env"}`),
		"env unsorted":      set(`{"env":["CLOUDFLARE_API_TOKEN","CF_API_TOKEN"],"id":"cloudflare-k3n9x2ab","kind":"credential.set_env"}`),
		"env bad name":      set(`{"env":["1X"],"id":"cloudflare-k3n9x2ab","kind":"credential.set_env"}`),
		"env extra":         set(`{"env":[],"id":"cloudflare-k3n9x2ab","kind":"credential.set_env","label":""}`),
		"tokens no id":      set(`{"add":[` + tokA + `],"kind":"credential.set_tokens"}`),
		"tokens none":       set(`{"id":"openai","kind":"credential.set_tokens"}`),
		"tokens empty":      set(`{"add":[],"id":"openai","kind":"credential.set_tokens","remove":[` + tokA + `]}`),
		"tokens unsorted":   set(`{"add":[` + tokB + `,` + tokA + `],"id":"openai","kind":"credential.set_tokens"}`),
		"tokens repeated":   set(`{"add":[` + tokA + `,` + tokA + `],"id":"openai","kind":"credential.set_tokens"}`),
		"tokens in both":    set(`{"add":[` + tokA + `],"id":"openai","kind":"credential.set_tokens","remove":[` + tokA + `]}`),
		"tokens no stamp":   set(`{"add":[{"id":"AAECAwQFBgc"}],"id":"openai","kind":"credential.set_tokens"}`),
		"tokens bad stamp":  set(`{"add":[{"id":"AAECAwQFBgc","stamp":"00FF"}],"id":"openai","kind":"credential.set_tokens"}`),
		"tokens extra":      set(`{"add":[` + tokA + `],"id":"openai","kind":"credential.set_tokens","label":""}`),
		"tokens inner":      set(`{"add":[{"agent_id":"x","id":"AAECAwQFBgc","stamp":"000102030405060708090a0b0c0d0e0f"}],"id":"openai","kind":"credential.set_tokens"}`),
	}
	for name, e := range cases {
		if _, _, err := Verify(write(setup, e)); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s: Verify = %v, want ErrBadSignature", name, err)
		}
	}
}

// tokA and tokB are tokens of a credential.set_tokens action.
const (
	tokA = `{"id":"AAECAwQFBgc","stamp":"000102030405060708090a0b0c0d0e0f"}`
	tokB = `{"id":"BBECAwQFBgc","stamp":"f0e0d0c0b0a090807060504030201000"}`
)

// cfAllow and cfInject are a Cloudflare credential's allow rule and injection.
const (
	cfAllow  = `{"host":"api.cloudflare.com","methods":["*"],"path":"/client/v4/**"}`
	cfInject = `{"host":"api.cloudflare.com","scheme":"bearer"}`
)

// TestVerifyAskOnlyCredentials checks that credential.add, credential.set_rules
// and credential.put_many accept ask-only rules (allow: [], non-empty ask) and
// allow verification to proceed to subsequent records, while missing allow,
// null allow, and empty allow with empty or absent ask still fail closed for
// credential.add and credential.set_rules (and missing allow fails closed for
// credential.put_many).
func TestVerifyAskOnlyCredentials(t *testing.T) {
	auth := softpasskey.New("vault.test", "https://vault.test")
	first, reg1, _ := auth.Register([]byte{0})
	write := func(es ...Entry) string {
		path := filepath.Join(t.TempDir(), "audit.jsonl")
		l, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		for _, e := range es {
			if err := l.Append(e); err != nil {
				t.Fatal(err)
			}
		}
		return path
	}
	sum := strings.Repeat("ab", 32)
	askRule := `{"host":"api.example.com","methods":["POST"],"path":"/v1/jobs"}`
	injRule := `{"host":"api.example.com","scheme":"bearer"}`
	setup := signedEntry(t, first, t0, passkeyActionJSON("vault.setup", first, reg1))
	at := t0
	next := func(action, ctSHA string) Entry {
		at = at.Add(time.Minute)
		e := signedEntry(t, first, at, action)
		e.CiphertextSHA256 = ctSHA
		return e
	}

	okAdd := next(`{"allow":[],"ask":[`+askRule+`],"deny":[],"env":["EXAMPLE_API_KEY"],"gate":"","group":"","id":"custom-ask1","inject":[`+injRule+`],"kind":"credential.add","sealed_sha256":"`+sum+`"}`, sum)
	okSet := next(`{"allow":[],"ask":[`+askRule+`],"deny":[],"id":"custom-ask1","inject":[`+injRule+`],"kind":"credential.set_rules"}`, "")
	okPutMany := next(`{"credentials":[{"allow":[],"ask":[`+askRule+`],"ciphertext_sha256":"`+sum+`","deny":[],"env":["EXAMPLE_API_KEY"],"gate":"","group":"","id":"custom-ask2","inject":[`+injRule+`],"replaces":false}],"kind":"credential.put_many"}`, "")
	after := Entry{Time: at.Add(time.Minute), Kind: "vault.lock"}
	if n, _, err := Verify(write(setup, okAdd, okSet, okPutMany, after)); err != nil || n != 5 {
		t.Fatalf("Verify ask-only chain = %d, %v, want 5, nil", n, err)
	}

	cases := map[string]Entry{
		"add missing allow":               next(`{"ask":[`+askRule+`],"deny":[],"env":["EXAMPLE_API_KEY"],"gate":"","group":"","id":"custom-ask1","inject":[`+injRule+`],"kind":"credential.add","sealed_sha256":"`+sum+`"}`, sum),
		"add null allow":                  next(`{"allow":null,"ask":[`+askRule+`],"deny":[],"env":["EXAMPLE_API_KEY"],"gate":"","group":"","id":"custom-ask1","inject":[`+injRule+`],"kind":"credential.add","sealed_sha256":"`+sum+`"}`, sum),
		"add empty allow no ask":          next(`{"allow":[],"deny":[],"env":["EXAMPLE_API_KEY"],"gate":"","group":"","id":"custom-ask1","inject":[`+injRule+`],"kind":"credential.add","sealed_sha256":"`+sum+`"}`, sum),
		"add empty allow empty ask":       next(`{"allow":[],"ask":[],"deny":[],"env":["EXAMPLE_API_KEY"],"gate":"","group":"","id":"custom-ask1","inject":[`+injRule+`],"kind":"credential.add","sealed_sha256":"`+sum+`"}`, sum),
		"set_rules missing allow":         next(`{"ask":[`+askRule+`],"deny":[],"id":"custom-ask1","inject":[`+injRule+`],"kind":"credential.set_rules"}`, ""),
		"set_rules null allow":            next(`{"allow":null,"ask":[`+askRule+`],"deny":[],"id":"custom-ask1","inject":[`+injRule+`],"kind":"credential.set_rules"}`, ""),
		"set_rules empty allow no ask":    next(`{"allow":[],"deny":[],"id":"custom-ask1","inject":[`+injRule+`],"kind":"credential.set_rules"}`, ""),
		"set_rules empty allow empty ask": next(`{"allow":[],"ask":[],"deny":[],"id":"custom-ask1","inject":[`+injRule+`],"kind":"credential.set_rules"}`, ""),
		"put_many missing allow":          next(`{"credentials":[{"ask":[`+askRule+`],"ciphertext_sha256":"`+sum+`","deny":[],"env":["EXAMPLE_API_KEY"],"gate":"","group":"","id":"custom-ask2","inject":[`+injRule+`],"replaces":false}],"kind":"credential.put_many"}`, ""),
	}
	for name, e := range cases {
		if _, _, err := Verify(write(setup, e)); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s: Verify = %v, want ErrBadSignature", name, err)
		}
	}
}

// C159: the proxy process records a token's first use as token.bind, with no
// passkey; audit verify accepts exactly that and refuses each other form.
func TestVerifyTokenBind(t *testing.T) {
	auth := softpasskey.New("vault.test", "https://vault.test")
	first, reg1, _ := auth.Register([]byte{0})
	write := func(es ...Entry) string {
		path := filepath.Join(t.TempDir(), "audit.jsonl")
		l, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		for _, e := range es {
			if err := l.Append(e); err != nil {
				t.Fatal(err)
			}
		}
		return path
	}
	setup := signedEntry(t, first, t0, passkeyActionJSON("vault.setup", first, reg1))
	bind, err := TokenBind(t0.Add(time.Minute), "AAECAwQFBgc", netip.MustParsePrefix("203.0.113.7/32"))
	if err != nil {
		t.Fatal(err)
	}
	path := write(setup, bind)
	if n, _, err := Verify(path); err != nil || n != 2 {
		t.Fatalf("Verify = %d, %v", n, err)
	}
	data, _ := os.ReadFile(path)
	if want := `"kind":"token.bind","action":{"id":"AAECAwQFBgc","kind":"token.bind","source_cidrs":["203.0.113.7/32"]}}`; !strings.HasSuffix(strings.TrimSpace(string(data)), want) {
		t.Fatalf("log = %s, want the last record to end with %s", data, want)
	}
	if _, err := TokenBind(t0, "", netip.MustParsePrefix("203.0.113.7/32")); !errors.Is(err, ErrBadEntry) {
		t.Errorf("TokenBind without an id = %v, want ErrBadEntry", err)
	}
	bare := func(action string) Entry {
		return Entry{Time: t0.Add(time.Minute), Kind: KindTokenBind, Action: json.RawMessage(action)}
	}
	withDuration := bare(`{"id":"AAECAwQFBgc","kind":"token.bind","source_cidrs":["203.0.113.7/32"]}`)
	withDuration.Duration = time.Minute
	for name, e := range map[string]Entry{
		"with passkey":  signedEntry(t, first, t0.Add(2*time.Minute), `{"id":"AAECAwQFBgc","kind":"token.bind","source_cidrs":["203.0.113.7/32"]}`),
		"with duration": withDuration,
		"two prefixes":  bare(`{"id":"AAECAwQFBgc","kind":"token.bind","source_cidrs":["203.0.113.7/32","198.51.100.1/32"]}`),
		"no prefix":     bare(`{"id":"AAECAwQFBgc","kind":"token.bind","source_cidrs":[]}`),
		"not canonical": bare(`{"id":"AAECAwQFBgc","kind":"token.bind","source_cidrs":["203.0.113.7/24"]}`),
		"no id":         bare(`{"kind":"token.bind","source_cidrs":["203.0.113.7/32"]}`),
		"extra member":  bare(`{"id":"AAECAwQFBgc","kind":"token.bind","source_cidrs":["203.0.113.7/32"],"agent_id":"x"}`),
	} {
		if _, _, err := Verify(write(setup, e)); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s: Verify = %v, want ErrBadSignature", name, err)
		}
	}
}

// TestVerifyExtend: a vault.extend record verifies when a passkey that unlocks
// signed it and it carries its action's duration; a passkey that approves only,
// a duration that differs, none, or another member fails (C2).
func TestVerifyExtend(t *testing.T) {
	auth := softpasskey.New("vault.test", "https://vault.test")
	first, reg1, _ := auth.Register([]byte{0})
	approver, reg2, _ := auth.Register([]byte{0})
	write := func(es ...Entry) string {
		path := filepath.Join(t.TempDir(), "audit.jsonl")
		l, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		for _, e := range es {
			if err := l.Append(e); err != nil {
				t.Fatal(err)
			}
		}
		return path
	}
	withWrapped := func(action string) string {
		var m map[string]any
		_ = json.Unmarshal([]byte(action), &m)
		m["prf_salt"] = webauthn.Base64URL(bytes.Repeat([]byte{1}, 32))
		m["wrapped_vault_key"] = webauthn.Base64URL(bytes.Repeat([]byte{2}, 60))
		b, _ := json.Marshal(m)
		return string(b)
	}
	setup := signedEntry(t, first, t0, withWrapped(passkeyActionJSON("vault.setup", first, reg1)))
	add := signedEntry(t, first, t0.Add(time.Minute), passkeyActionJSON("passkey.add", approver, reg2))
	extend := func(c *softpasskey.Credential, at time.Duration, action string, d time.Duration) Entry {
		e := signedEntry(t, c, t0.Add(at), action)
		e.Duration = d
		return e
	}
	ok := extend(first, 2*time.Minute, `{"duration_s":7200,"kind":"vault.extend"}`, 2*time.Hour)
	if n, _, err := Verify(write(setup, add, ok)); err != nil || n != 3 {
		t.Fatalf("Verify = %d, %v", n, err)
	}
	cases := map[string]Entry{
		"approves only":      extend(approver, 3*time.Minute, `{"duration_s":7200,"kind":"vault.extend"}`, 2*time.Hour),
		"duration differs":   extend(first, 4*time.Minute, `{"duration_s":7200,"kind":"vault.extend"}`, time.Hour),
		"no duration":        extend(first, 5*time.Minute, `{"duration_s":0,"kind":"vault.extend"}`, 0),
		"duration_s missing": extend(first, 6*time.Minute, `{"kind":"vault.extend"}`, 0),
		"extra member":       extend(first, 7*time.Minute, `{"duration_s":60,"kind":"vault.extend","vault_key":"AA"}`, time.Minute),
	}
	for name, e := range cases {
		if _, _, err := Verify(write(setup, add, e)); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s: Verify = %v, want ErrBadSignature", name, err)
		}
	}
}

// TestVerifyCAReplace: a ca.replace record verifies when a passkey that unlocks
// signed it with no extra members and zero duration; approves-only, extra
// members or a duration fail.
func TestVerifyCAReplace(t *testing.T) {
	auth := softpasskey.New("vault.test", "https://vault.test")
	first, reg1, _ := auth.Register([]byte{0})
	approver, reg2, _ := auth.Register([]byte{0})
	write := func(es ...Entry) string {
		path := filepath.Join(t.TempDir(), "audit.jsonl")
		l, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range es {
			if err := l.Append(e); err != nil {
				t.Fatal(err)
			}
		}
		l.Close()
		return path
	}
	withWrapped := func(action string) string {
		var m map[string]any
		_ = json.Unmarshal([]byte(action), &m)
		m["prf_salt"] = webauthn.Base64URL(bytes.Repeat([]byte{1}, 32))
		m["wrapped_vault_key"] = webauthn.Base64URL(bytes.Repeat([]byte{2}, 60))
		b, _ := json.Marshal(m)
		return string(b)
	}
	setup := signedEntry(t, first, t0, withWrapped(passkeyActionJSON("vault.setup", first, reg1)))
	add := signedEntry(t, first, t0.Add(time.Minute), passkeyActionJSON("passkey.add", approver, reg2))
	ok := signedEntry(t, first, t0.Add(2*time.Minute), `{"kind":"ca.replace"}`)
	if n, _, err := Verify(write(setup, add, ok)); err != nil || n != 3 {
		t.Fatalf("Verify = %d, %v", n, err)
	}
	withDur := signedEntry(t, first, t0.Add(3*time.Minute), `{"kind":"ca.replace"}`)
	withDur.Duration = time.Minute
	cases := map[string]Entry{
		"approves only": signedEntry(t, approver, t0.Add(4*time.Minute), `{"kind":"ca.replace"}`),
		"extra member":  signedEntry(t, first, t0.Add(5*time.Minute), `{"extra":true,"kind":"ca.replace"}`),
		"with duration": withDur,
	}
	for name, e := range cases {
		if _, _, err := Verify(write(setup, add, e)); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s: Verify = %v, want ErrBadSignature", name, err)
		}
	}
}

// TestVerifyJWTTrustPut: a jwt_trust.put record verifies only when a passkey
// that unlocks signed an action that passes the full trust validation the
// put itself runs (store.ValidateJWTTrust).
func TestVerifyJWTTrustPut(t *testing.T) {
	auth := softpasskey.New("vault.test", "https://vault.test")
	first, reg1, _ := auth.Register([]byte{0})
	approver, reg2, _ := auth.Register([]byte{0})
	write := func(es ...Entry) string {
		path := filepath.Join(t.TempDir(), "audit.jsonl")
		l, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		for _, e := range es {
			if err := l.Append(e); err != nil {
				t.Fatal(err)
			}
		}
		return path
	}
	var setupAction map[string]any
	_ = json.Unmarshal([]byte(passkeyActionJSON("vault.setup", first, reg1)), &setupAction)
	setupAction["prf_salt"] = webauthn.Base64URL(bytes.Repeat([]byte{1}, 32))
	setupAction["wrapped_vault_key"] = webauthn.Base64URL(bytes.Repeat([]byte{2}, 60))
	setupJSON, _ := json.Marshal(setupAction)
	setup := signedEntry(t, first, t0, string(setupJSON))
	add := signedEntry(t, first, t0.Add(time.Minute), passkeyActionJSON("passkey.add", approver, reg2))
	put := func(edit func(map[string]any)) string {
		a := map[string]any{
			"kind": KindJWTTrustPut, "id": "gha-web", "issuer": "https://token.actions.githubusercontent.com",
			"profile": "github-actions", "algorithms": []string{"RS256"}, "require_jti": true,
			"claims":   map[string]string{"repository_owner_id": "12345", "repository_id": "67890"},
			"agent_id": "ci-web", "credentials": []string{}, "ttl_s": 900,
		}
		edit(a)
		b, _ := json.Marshal(a)
		return string(b)
	}
	at := 2 * time.Minute
	next := func(c *softpasskey.Credential, action string) Entry {
		at += time.Minute
		return signedEntry(t, c, t0.Add(at), action)
	}
	if n, _, err := Verify(write(setup, add, next(first, put(func(map[string]any) {})))); err != nil || n != 3 {
		t.Fatalf("Verify = %d, %v", n, err)
	}
	cases := map[string]Entry{
		"approves only":          next(approver, put(func(map[string]any) {})),
		"shared issuer unpinned": next(first, put(func(a map[string]any) { delete(a, "claims") })),
		"non-numeric repo id": next(first, put(func(a map[string]any) {
			a["claims"] = map[string]string{"repository_owner_id": "12345", "repository_id": "acme/web"}
		})),
		"unsupported algorithm": next(first, put(func(a map[string]any) { a["algorithms"] = []string{"HS256"} })),
		"no algorithm":          next(first, put(func(a map[string]any) { a["algorithms"] = []string{} })),
		"http issuer":           next(first, put(func(a map[string]any) { a["issuer"] = "http://issuer.example" })),
		"jwks_uri on another host": next(first, put(func(a map[string]any) {
			a["jwks_uri"] = "https://evil.example/jwks"
		})),
		"unknown profile":         next(first, put(func(a map[string]any) { a["profile"] = "saml" })),
		"uppercase agent_id":      next(first, put(func(a map[string]any) { a["agent_id"] = "CI-Web" })),
		"ttl_s under a minute":    next(first, put(func(a map[string]any) { a["ttl_s"] = 30 })),
		"no credentials array":    next(first, put(func(a map[string]any) { delete(a, "credentials") })),
		"credential listed twice": next(first, put(func(a map[string]any) { a["credentials"] = []string{"gh", "gh"} })),
		"unknown member":          next(first, put(func(a map[string]any) { a["extra"] = true })),
	}
	for name, e := range cases {
		if _, _, err := Verify(write(setup, add, e)); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s: Verify = %v, want ErrBadSignature", name, err)
		}
	}
}

// TestVerifyCredentialAddMany: a batch's record names one stored ciphertext
// per credential of its action; any other shape fails closed.
func TestVerifyCredentialAddMany(t *testing.T) {
	auth := softpasskey.New("vault.test", "https://vault.test")
	first, reg1, _ := auth.Register([]byte{0})
	sum := strings.Repeat("ab", 32)
	cred := func(id string) string {
		return `{"allow":[{"host":"api.example.com","methods":["GET"],"path":"/**"}],"deny":[],"env":["EXAMPLE_API_KEY"],"gate":"","group":"","id":"` + id +
			`","inject":[{"host":"api.example.com","scheme":"bearer"}],"sealed_sha256":"` + sum + `"}`
	}
	many := func(offer string, creds ...string) string {
		return `{"credentials":[` + strings.Join(creds, ",") + `],"kind":"credential.add_many"` + offer + `}`
	}
	offer := `,"offer":"AAECAwQFBgcICQoLDA0ODw"`
	verify := func(action string, sums ...string) error {
		path := filepath.Join(t.TempDir(), "audit.jsonl")
		l, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		e := signedEntry(t, first, t0.Add(time.Minute), action)
		e.CiphertextsSHA256 = sums
		for _, one := range []Entry{signedEntry(t, first, t0, passkeyActionJSON("vault.setup", first, reg1)), e} {
			if err := l.Append(one); err != nil {
				t.Fatal(err)
			}
		}
		_, _, err = Verify(path)
		return err
	}
	if err := verify(many(offer, cred("one"), cred("two")), sum, sum); err != nil {
		t.Fatalf("Verify of a stored batch = %v", err)
	}
	for name, err := range map[string]error{
		"one ciphertext for two":    verify(many(offer, cred("one"), cred("two")), sum),
		"no ciphertexts":            verify(many(offer, cred("one"), cred("two"))),
		"a ciphertext not a hash":   verify(many(offer, cred("one"), cred("two")), sum, "x"),
		"one credential":            verify(many(offer, cred("one")), sum),
		"one id twice":              verify(many(offer, cred("one"), cred("one")), sum, sum),
		"no offer":                  verify(many("", cred("one"), cred("two")), sum, sum),
		"a member it does not have": verify(many(offer+`,"x":1`, cred("one"), cred("two")), sum, sum),
	} {
		if !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s: Verify = %v, want ErrBadSignature", name, err)
		}
	}
}

// TestVerifyTokenReleaseCredentials: Verify takes the no-passkey release
// records an older proxy process wrote, and refuses one that names nothing.
func TestVerifyTokenReleaseCredentials(t *testing.T) {
	auth := softpasskey.New("vault.test", "https://vault.test")
	first, reg1, _ := auth.Register([]byte{0})
	setup := signedEntry(t, first, t0, passkeyActionJSON("vault.setup", first, reg1))
	verify := func(action string) error {
		path := filepath.Join(t.TempDir(), "audit.jsonl")
		l, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		for _, e := range []Entry{setup, {Time: t0.Add(time.Minute), Kind: KindTokenReleaseCredentials, Action: json.RawMessage(action)}} {
			if err := l.Append(e); err != nil {
				t.Fatal(err)
			}
		}
		_, _, err = Verify(path)
		return err
	}
	if err := verify(`{"agent_addr":"198.51.100.7","credentials":["openai"],"id":"AAECAwQFBgc","kind":"token.release_credentials"}`); err != nil {
		t.Fatalf("Verify = %v", err)
	}
	if err := verify(`{"agent_addr":"198.51.100.7","credentials":[],"id":"AAECAwQFBgc","kind":"token.release_credentials"}`); err == nil {
		t.Fatal("Verify took a release that names no credential")
	}
}

func TestRotateAndVerifySegmentedChain(t *testing.T) {
	dir := t.TempDir()
	active := filepath.Join(dir, "audit.jsonl")
	hmacKey := []byte("0123456789abcdef0123456789abcdef")

	l, err := Open(active)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.SetCheckpointKey(hmacKey); err != nil {
		t.Fatal(err)
	}
	if err := l.SetCheckpointKey(nil); err == nil {
		t.Fatal("SetCheckpointKey accepted empty key")
	}
	if _, err := l.Rotate(hmacKey); err == nil {
		t.Fatal("Rotate accepted empty audit log")
	}
	for _, e := range entries()[:2] {
		if err := l.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	seg0, err := l.Rotate(nil)
	if err != nil {
		t.Fatalf("first Rotate: %v", err)
	}
	if l.Records() != 3 {
		t.Fatalf("after first Rotate Records() = %d, want 3 (2 + checkpoint)", l.Records())
	}
	for _, e := range entries()[2:] {
		if err := l.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}

	// Unkeyed Open must refuse a validly-signed leading audit.checkpoint.
	if _, err := Open(active); !errors.Is(err, ErrBrokenChain) {
		t.Fatalf("Open(active) with valid leading checkpoint err = %v, want ErrBrokenChain", err)
	}
	// OpenWithCheckpointKey must reject short and wrong keys.
	if _, err := OpenWithCheckpointKey(active, []byte("too-short")); err == nil {
		t.Fatal("OpenWithCheckpointKey accepted short key")
	}
	if _, err := OpenWithCheckpointKey(active, []byte("wrong-key-0123456789abcdef012345")); !errors.Is(err, ErrBrokenChain) {
		t.Fatalf("OpenWithCheckpointKey with wrong key err = %v, want ErrBrokenChain", err)
	}

	// Reopening active segment with its checkpoint key verifies the chain and preserves segmentSeq and cumulative Records().
	l2, err := OpenWithCheckpointKey(active, hmacKey)
	if err != nil {
		t.Fatalf("reopen active rotated segment: %v", err)
	}
	if l2.Records() != 5 {
		t.Fatalf("reopened Records() = %d, want 5", l2.Records())
	}
	seg1, err := l2.Rotate(nil)
	if err != nil {
		t.Fatalf("second Rotate: %v", err)
	}
	if err := l2.Append(Entry{Time: t0.Add(3 * time.Hour), Kind: KindExpire}); err != nil {
		t.Fatal(err)
	}
	if err := l2.Close(); err != nil {
		t.Fatal(err)
	}

	// Both unkeyed Open on forged checkpoint and keyed OpenWithCheckpointKey on tampered first_record_seq must fail closed.
	forgedActiveDir := t.TempDir()
	forgedActive := filepath.Join(forgedActiveDir, "audit.jsonl")
	rawSeg0, _ := os.ReadFile(seg0)
	if err := os.WriteFile(segmentArchivePath(forgedActive, 0), rawSeg0, 0o600); err != nil {
		t.Fatal(err)
	}
	rawSeg1, _ := os.ReadFile(seg1)
	seg1Lines := strings.Split(strings.TrimSuffix(string(rawSeg1), "\n"), "\n")
	var forgedCPHead record
	if err := json.Unmarshal([]byte(seg1Lines[0]), &forgedCPHead); err != nil {
		t.Fatal(err)
	}
	var forgedCPAction CheckpointAction
	if err := json.Unmarshal(forgedCPHead.Action, &forgedCPAction); err != nil {
		t.Fatal(err)
	}
	forgedCPAction.TipHashHMAC = strings.Repeat("f", 64)
	forgedCPHead.Action, _ = json.Marshal(forgedCPAction)
	forgedHeadLine, _ := encode(forgedCPHead)
	if err := os.WriteFile(forgedActive, append(forgedHeadLine, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(forgedActive); !errors.Is(err, ErrBrokenChain) {
		t.Fatalf("Open(forgedActive) err = %v, want ErrBrokenChain", err)
	}
	if _, err := OpenWithCheckpointKey(forgedActive, hmacKey); !errors.Is(err, ErrBrokenChain) {
		t.Fatalf("OpenWithCheckpointKey(forgedActive) err = %v, want ErrBrokenChain", err)
	}

	// Tampered first_record_seq (even with recomputed prev links) must fail closed under OpenWithCheckpointKey.
	tamperedDir := t.TempDir()
	tamperedActive := filepath.Join(tamperedDir, "audit.jsonl")
	if err := os.WriteFile(segmentArchivePath(tamperedActive, 0), rawSeg0, 0o600); err != nil {
		t.Fatal(err)
	}
	var tamHead record
	if err := json.Unmarshal([]byte(seg1Lines[0]), &tamHead); err != nil {
		t.Fatal(err)
	}
	var tamCP CheckpointAction
	if err := json.Unmarshal(tamHead.Action, &tamCP); err != nil {
		t.Fatal(err)
	}
	tamCP.FirstRecordSeq = 999
	tamHead.Action, _ = json.Marshal(tamCP)
	tamHeadLine, _ := encode(tamHead)
	tamLines := []string{string(tamHeadLine)}
	tamPrev := hashLine(tamHeadLine)
	for _, ln := range seg1Lines[1:] {
		var r record
		_ = json.Unmarshal([]byte(ln), &r)
		r.Prev = tamPrev
		b, _ := encode(r)
		tamPrev = hashLine(b)
		tamLines = append(tamLines, string(b))
	}
	if err := os.WriteFile(tamperedActive, []byte(strings.Join(tamLines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenWithCheckpointKey(tamperedActive, hmacKey); !errors.Is(err, ErrBrokenChain) {
		t.Fatalf("OpenWithCheckpointKey(tamperedActive) err = %v, want ErrBrokenChain", err)
	}

	segments := []string{seg0, seg1, active}
	total, err := VerifySegmentedChain(segments, hmacKey)
	if err != nil {
		t.Fatalf("VerifySegmentedChain failed: %v", err)
	}
	if total != 7 {
		t.Fatalf("VerifySegmentedChain total = %d, want 7", total)
	}

	// Wrong HMAC key must fail closed.
	if _, err := VerifySegmentedChain(segments, []byte("wrong-key-0123456789abcdef012345")); err == nil {
		t.Fatal("VerifySegmentedChain accepted wrong HMAC key")
	}
	// Empty HMAC key must fail closed.
	if _, err := VerifySegmentedChain(segments, nil); err == nil {
		t.Fatal("VerifySegmentedChain accepted empty HMAC key")
	}
	// Missing middle segment must fail.
	if _, err := VerifySegmentedChain([]string{seg0, active}, hmacKey); err == nil {
		t.Fatal("VerifySegmentedChain accepted missing middle segment")
	}
	// Missing segment 0 must fail.
	if _, err := VerifySegmentedChain([]string{seg1, active}, hmacKey); err == nil {
		t.Fatal("VerifySegmentedChain accepted missing segment 0")
	}

	// Truncated tail on seg0 must fail verification.
	truncSeg0 := filepath.Join(dir, "trunc-seg0.jsonl")
	raw0, _ := os.ReadFile(seg0)
	lines0 := strings.Split(strings.TrimSuffix(string(raw0), "\n"), "\n")
	if err := os.WriteFile(truncSeg0, []byte(lines0[0]+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySegmentedChain([]string{truncSeg0, seg1, active}, hmacKey); err == nil {
		t.Fatal("VerifySegmentedChain accepted truncated segment tail")
	}

	// Forged checkpoint HMAC in seg1 must fail.
	forgedSeg1 := filepath.Join(dir, "forged-seg1.jsonl")
	raw1, _ := os.ReadFile(seg1)
	lines1 := strings.Split(strings.TrimSuffix(string(raw1), "\n"), "\n")
	var cpRec record
	if err := json.Unmarshal([]byte(lines1[0]), &cpRec); err != nil {
		t.Fatal(err)
	}
	var cp CheckpointAction
	if err := json.Unmarshal(cpRec.Action, &cp); err != nil {
		t.Fatal(err)
	}
	cp.TipHashHMAC = strings.Repeat("0", 64)
	cpRec.Action, _ = json.Marshal(cp)
	forgedFirst, _ := encode(cpRec)
	// Rewrite subsequent prev links so only the HMAC check catches the forgery.
	var rebuilt []string
	prev := hashLine(forgedFirst)
	rebuilt = append(rebuilt, string(forgedFirst))
	for _, ln := range lines1[1:] {
		var r record
		_ = json.Unmarshal([]byte(ln), &r)
		r.Prev = prev
		b, _ := encode(r)
		prev = hashLine(b)
		rebuilt = append(rebuilt, string(b))
	}
	if err := os.WriteFile(forgedSeg1, []byte(strings.Join(rebuilt, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySegmentedChain([]string{seg0, forgedSeg1, active}, hmacKey); err == nil {
		t.Fatal("VerifySegmentedChain accepted forged checkpoint HMAC")
	}

	// Short keys (< 32 bytes) must be rejected everywhere.
	shortKey := []byte("too-short")
	if _, err := ComputeCheckpointHMAC(shortKey, 1, 2, strings.Repeat("a", 64)); err == nil {
		t.Fatal("ComputeCheckpointHMAC accepted short key")
	}
	if _, err := VerifySegmentedChain(segments, shortKey); err == nil {
		t.Fatal("VerifySegmentedChain accepted short key")
	}
	lShort, err := Open(filepath.Join(dir, "short.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer lShort.Close()
	if err := lShort.SetCheckpointKey(shortKey); err == nil {
		t.Fatal("SetCheckpointKey accepted short key")
	}
	if err := lShort.Append(Entry{Time: t0, Kind: KindExpire}); err != nil {
		t.Fatal(err)
	}
	if _, err := lShort.Rotate(shortKey); err == nil {
		t.Fatal("Rotate accepted short key")
	}
	// Log.Append must refuse audit.checkpoint directly.
	if err := lShort.Append(Entry{Time: t0.Add(time.Minute), Kind: RecordKindCheckpoint, Action: json.RawMessage(`{"kind":"audit.checkpoint"}`)}); err == nil {
		t.Fatal("Append accepted audit.checkpoint")
	}

	// Unkeyed Verify must refuse audit.checkpoint records without HMAC verification.
	if _, _, err := Verify(active); err == nil {
		t.Fatal("unkeyed Verify accepted audit.checkpoint without HMAC key")
	}

	// Mid-segment checkpoint must be rejected by Open.
	midPath := filepath.Join(dir, "mid-cp.jsonl")
	rawAct, _ := os.ReadFile(active)
	midLines := strings.Split(strings.TrimSuffix(string(rawAct), "\n"), "\n")
	baseRec := record{Prev: "", Time: t0, Kind: KindExpire}
	firstLine, _ := encode(baseRec)
	var cpMid record
	_ = json.Unmarshal([]byte(midLines[0]), &cpMid)
	cpMid.Prev = hashLine(firstLine)
	secondLine, _ := encode(cpMid)
	if err := os.WriteFile(midPath, append(append(firstLine, '\n'), append(secondLine, '\n')...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(midPath); err == nil {
		t.Fatal("Open accepted mid-segment audit.checkpoint")
	}

	// Overflow guard on FirstRecordSeq in Open.
	ovfPath := filepath.Join(dir, "ovf-cp.jsonl")
	mac, err := ComputeCheckpointHMAC(hmacKey, 1, ^uint64(0), strings.Repeat("b", 64))
	if err != nil {
		t.Fatal(err)
	}
	ovfAction, _ := json.Marshal(CheckpointAction{
		Kind:               RecordKindCheckpoint,
		SegmentSeq:         1,
		FirstRecordSeq:     ^uint64(0),
		PrevSegmentTipHash: strings.Repeat("b", 64),
		TipHashHMAC:        mac,
	})
	ovfRec, _ := encode(record{Prev: "", Time: t0, Kind: RecordKindCheckpoint, Action: ovfAction})
	if err := os.WriteFile(ovfPath, append(ovfRec, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(ovfPath); !errors.Is(err, ErrBrokenChain) {
		t.Fatalf("Open accepted overflowing FirstRecordSeq: err = %v", err)
	}
	if _, err := OpenWithCheckpointKey(ovfPath, hmacKey); !errors.Is(err, ErrBrokenChain) {
		t.Fatalf("OpenWithCheckpointKey accepted overflowing FirstRecordSeq: err = %v", err)
	}

	// Archived segment present while active log is missing or empty must fail closed.
	crashDir := t.TempDir()
	crashActive := filepath.Join(crashDir, "audit.jsonl")
	if err := os.WriteFile(segmentArchivePath(crashActive, 0), raw0, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(crashActive); err == nil {
		t.Fatal("Open silently reset to segment 0 while archived segment existed and active was missing")
	}
	if err := os.WriteFile(crashActive, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(crashActive); err == nil {
		t.Fatal("Open silently reset to segment 0 while archived segment existed and active was empty")
	}
}
