package store

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/sshkey"
)

func newSSHPublicKey(t *testing.T) *sshkey.PublicKey {
	t.Helper()
	key, err := sshkey.Generate(sshkey.DefaultType)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	return key.Public()
}

func sshCredential(t *testing.T, id string) Credential {
	t.Helper()
	meta, err := NewSSHKeyMeta(newSSHPublicKey(t).AuthorizedKey("me@laptop"), false, "")
	if err != nil {
		t.Fatal(err)
	}
	return Credential{ID: id, Gate: SSHGate, SSH: meta, Ciphertext: []byte{1}}
}

func sshTarget(t *testing.T, id string) SSHTarget {
	t.Helper()
	host := newSSHPublicKey(t)
	return SSHTarget{
		Schema: SSHTargetSchema, ID: id, Label: "Build box", Env: "staging", DialHost: "build.example.com", Port: DefaultSSHPort,
		HostKeys:     []SSHTargetHostKey{{host.Algorithm(), base64.StdEncoding.EncodeToString(host.Blob()), host.Fingerprint()}},
		AllowedUsers: []string{"deploy"}, ApproverRequirement: ApproverIOSIfPaired, Revision: 1, MAC: bytes.Repeat([]byte{1}, 32),
	}
}

func TestValidateSSHCredential(t *testing.T) {
	if err := ValidateSSHCredential(sshCredential(t, "box")); err != nil {
		t.Fatal(err)
	}
	if err := ValidateSSHCredential(Credential{ID: "plain", Gate: "github"}); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Credential){
		"no gate":          func(c *Credential) { c.Gate = "" },
		"no public key":    func(c *Credential) { c.SSH = nil },
		"injects":          func(c *Credential) { c.Inject = []Injection{{Host: "a.example", Scheme: SchemeBearer}} },
		"env":              func(c *Credential) { c.Env = []string{"KEY"} },
		"fingerprint":      func(c *Credential) { c.SSH.FingerprintSHA256 = "SHA256:x" },
		"algorithm":        func(c *Credential) { c.SSH.Algorithm = sshkey.AlgEd25519 },
		"deprecation":      func(c *Credential) { c.SSH.DeprecatedAfter = "2099-01-01" },
		"comment":          func(c *Credential) { c.SSH.PublicKey += " me@laptop" },
		"unbound, no pin":  func(c *Credential) { c.SSH.AllowLegacyUnbound = true },
		"pin, not unbound": func(c *Credential) { c.SSH.PinnedTargetID = "box" },
	} {
		c := sshCredential(t, "box")
		change(&c)
		if ValidateSSHCredential(c) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	http := Credential{ID: "http", Inject: []Injection{{Host: "a.example", Scheme: SchemeSSHPrivateKey}}}
	if ValidateSSHCredential(http) == nil {
		t.Error("an SSH key scheme in an HTTP injection: accepted")
	}
}

func TestCheckSSHTargets(t *testing.T) {
	cred := sshCredential(t, "box-key")
	good := sshTarget(t, "box")
	good.AllowedCredentialIDs = []string{"box-key"}
	if err := CheckSSHTargets([]SSHTarget{good, sshTarget(t, "other")}, []Credential{cred}); err != nil {
		t.Fatal(err)
	}
	for raw, want := range map[string]string{
		"2001:0db8::1":      "2001:db8::1",
		"::ffff:192.0.2.1":  "192.0.2.1",
		"build.example.com": "build.example.com",
	} {
		got, err := CanonicalSSHHost(raw)
		if err != nil || got != want {
			t.Errorf("CanonicalSSHHost(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
	if _, err := CanonicalSSHHost("2001:db8::1%eth0"); err == nil {
		t.Error("zoned IPv6 accepted")
	}
	sameKey := good.Clone()
	sameKey.ID = "twin"
	for name, list := range map[string][]SSHTarget{"duplicate id": {good, good}, "duplicate host key": {good, sameKey}} {
		if CheckSSHTargets(list, []Credential{cred}) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, change := range map[string]func(*SSHTarget){
		"schema":             func(x *SSHTarget) { x.Schema = "ssh.target.v2" },
		"id":                 func(x *SSHTarget) { x.ID = "Box" },
		"the unknown id":     func(x *SSHTarget) { x.ID = SSHUnknownTarget },
		"env":                func(x *SSHTarget) { x.Env = "prod" },
		"dial host":          func(x *SSHTarget) { x.DialHost = "-oProxyCommand=x" },
		"port":               func(x *SSHTarget) { x.Port = 0 },
		"revision":           func(x *SSHTarget) { x.Revision = 0 },
		"no host key":        func(x *SSHTarget) { x.HostKeys = nil },
		"fingerprint":        func(x *SSHTarget) { x.HostKeys[0].FingerprintSHA256 = "SHA256:x" },
		"host key twice":     func(x *SSHTarget) { x.HostKeys = append(x.HostKeys, x.HostKeys[0]) },
		"no user":            func(x *SSHTarget) { x.AllowedUsers = nil },
		"user is an option":  func(x *SSHTarget) { x.AllowedUsers = []string{"-l"} },
		"user twice":         func(x *SSHTarget) { x.AllowedUsers = []string{"a", "a"} },
		"unknown credential": func(x *SSHTarget) { x.AllowedCredentialIDs = []string{"nope"} },
		"approver":           func(x *SSHTarget) { x.ApproverRequirement = "" },
		"no MAC":             func(x *SSHTarget) { x.MAC = nil },
	} {
		x := good.Clone()
		change(&x)
		if CheckSSHTargets([]SSHTarget{x}, []Credential{cred}) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSSHTargetContractAndMAC(t *testing.T) {
	target := sshTarget(t, "box")
	contract, err := target.ContractSHA256()
	if err != nil {
		t.Fatal(err)
	}
	message, err := target.MACMessage()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(message, []byte("scro/v1/ssh-target\x00")) || bytes.Contains(message, []byte(`"mac"`)) {
		t.Fatalf("MAC message: %q", message)
	}
	same := target.Clone()
	same.MAC = bytes.Repeat([]byte{9}, 32)
	if got, _ := same.ContractSHA256(); got != contract {
		t.Error("the MAC changes the contract digest")
	}
	for name, change := range map[string]func(*SSHTarget){
		"users":    func(x *SSHTarget) { x.AllowedUsers = append(x.AllowedUsers, "root") },
		"approver": func(x *SSHTarget) { x.ApproverRequirement = ApproverAnyPasskey },
		"revision": func(x *SSHTarget) { x.Revision++ },
	} {
		x := target.Clone()
		change(&x)
		if got, _ := x.ContractSHA256(); got == contract {
			t.Errorf("%s: the contract digest did not change", name)
		}
		if got, _ := x.MACMessage(); bytes.Equal(got, message) {
			t.Errorf("%s: the MAC message did not change", name)
		}
	}
}

// A vault with no SSH record keeps the state encoding, and so the MACs, it had.
func TestSSHAbsentFromOtherRecords(t *testing.T) {
	cred, err := json.Marshal(Credential{ID: "plain"})
	if err != nil {
		t.Fatal(err)
	}
	state, err := json.Marshal(State{Version: stateVersion})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(cred), `"ssh"`) || strings.Contains(string(state), "ssh_targets") {
		t.Fatalf("an SSH member is present: %s %s", cred, state)
	}
}

func TestSSHCloneIsDeep(t *testing.T) {
	st := State{Credentials: []Credential{sshCredential(t, "k")}, SSHTargets: []SSHTarget{sshTarget(t, "box")}}
	c := st.Clone()
	c.Credentials[0].SSH.PinnedTargetID = "changed"
	c.SSHTargets[0].AllowedUsers[0] = "changed"
	c.SSHTargets[0].HostKeys[0].Algorithm = "changed"
	if st.Credentials[0].SSH.PinnedTargetID != "" || st.SSHTargets[0].AllowedUsers[0] != "deploy" || st.SSHTargets[0].HostKeys[0].Algorithm == "changed" {
		t.Fatal("the clone shares memory")
	}
}

func TestStricterApprover(t *testing.T) {
	for _, c := range [][3]string{
		{ApproverAnyPasskey, ApproverIOSIfPaired, ApproverIOSIfPaired},
		{ApproverIOSRequired, ApproverIOSIfPaired, ApproverIOSRequired},
		{ApproverAnyPasskey, ApproverAnyPasskey, ApproverAnyPasskey},
		{ApproverAnyPasskey, "other", ApproverIOSRequired},
	} {
		if StricterApprover(c[0], c[1]) != c[2] || StricterApprover(c[1], c[0]) != c[2] {
			t.Errorf("%v: %s", c, StricterApprover(c[0], c[1]))
		}
	}
}
