package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/vault"
)

type stillClock struct{}

func (stillClock) Now() time.Time { return time.Date(2026, 10, 23, 12, 0, 0, 0, time.UTC) }
func (stillClock) AfterFunc(time.Duration, func()) func() bool {
	return func() bool { return true }
}

func TestRecordMAC(t *testing.T) {
	key := bytes.Repeat([]byte{7}, vault.KeySize)
	check, _ := vault.SealVaultCheck(key)
	v := vault.New(check, stillClock{}, nil)
	ct, _ := vault.SealCredential(key, "github-main", []byte("ghp_generated"))
	cred := Credential{
		ID:         "github-main",
		Ciphertext: ct,
		Allow:      []allowlist.Rule{{Host: "api.github.com", Methods: []string{"GET"}, Path: "/**"}},
		Deny:       []allowlist.Rule{{Host: "api.github.com", Methods: []string{"*"}, Path: "/authorizations"}},
		Inject:     []Injection{{Host: "api.github.com", Scheme: SchemeToken}},
		Gate:       "github",
		Group:      "github",
	}
	tok := Token{
		ID: "AAAAAAAAAAA", AgentID: "laptop", SecretHash: HashSecret([]byte("s")),
		Credentials: []string{"github-main"},
		SourceCIDRs: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
		ExpiresAt:   stillClock{}.Now().Add(time.Hour),
	}

	if _, err := OpenCredential(v, cred); !errors.Is(err, vault.ErrLocked) {
		t.Fatalf("locked open: %v", err)
	}
	if err := v.Unlock(key, time.Hour); err != nil {
		t.Fatal(err)
	}
	msg, _ := cred.MACMessage()
	cred.MAC, _ = v.RecordMAC(msg)
	msg, _ = tok.MACMessage()
	tok.MAC, _ = v.RecordMAC(msg)

	if got, err := OpenCredential(v, cred); err != nil || string(got) != "ghp_generated" {
		t.Fatalf("open = %q, %v", got, err)
	}
	cred.UpdatedAt = time.Now() // not covered
	if _, err := OpenCredential(v, cred); err != nil {
		t.Fatalf("updated_at changed the MAC: %v", err)
	}
	if err := CheckTokenMAC(v, tok); err != nil {
		t.Fatal(err)
	}

	tampered := []func(c *Credential){
		func(c *Credential) { c.Gate = "" },
		func(c *Credential) { c.Group = "" },
		func(c *Credential) { c.Group = "other" },
		func(c *Credential) { c.Deny = []allowlist.Rule{} },
		func(c *Credential) { c.Allow[0].Methods = []string{"*"} },
		func(c *Credential) { c.Inject[0].Host = "evil.example" },
		func(c *Credential) { c.Ciphertext, _ = vault.SealCredential(key, "github-main", []byte("other")) },
		func(c *Credential) { c.Placeholder = "scro-github-main" },
		func(c *Credential) { c.Folder = "folder-1" },
	}
	for i, f := range tampered {
		c := cred.clone()
		f(&c)
		if _, err := OpenCredential(v, c); !errors.Is(err, vault.ErrRecordMAC) {
			t.Errorf("credential tamper %d: %v", i, err)
		}
	}
	for i, f := range []func(t *Token){
		func(t *Token) { t.ExpiresAt = t.ExpiresAt.Add(time.Hour) },
		func(t *Token) { t.SourceCIDRs = nil },
		func(t *Token) { t.Credentials = append(t.Credentials, "other") },
		func(t *Token) { t.AgentID = "other" },
		func(t *Token) { t.Label = "other" },
		// C159: the first-use members are part of the record.
		func(t *Token) { t.BindFirstUse = true },
		func(t *Token) { t.BoundAt = stillClock{}.Now() },
	} {
		c := tok.clone()
		f(&c)
		if err := CheckTokenMAC(v, c); !errors.Is(err, vault.ErrRecordMAC) {
			t.Errorf("token tamper %d: %v", i, err)
		}
	}
	_ = v.Lock(vault.EventLock)
	if err := CheckTokenMAC(v, tok); !errors.Is(err, vault.ErrLocked) {
		t.Fatalf("locked token check: %v", err)
	}
}

// An empty group is absent from the canonical record, so a credential stored
// before groups existed keeps its record MAC.
func TestCredentialMACMessageOmitsEmptyGroup(t *testing.T) {
	c := Credential{ID: "github-main", Allow: []allowlist.Rule{}, Deny: []allowlist.Rule{}, Inject: []Injection{}}
	msg, err := c.MACMessage()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(msg, []byte(`"group"`)) {
		t.Fatalf("empty group in MAC message: %s", msg)
	}
	c.Group = "github"
	if msg, _ = c.MACMessage(); !bytes.Contains(msg, []byte(`"group":"github"`)) {
		t.Fatalf("group missing from MAC message: %s", msg)
	}
}

// The gate is "gate" in state.json and in the canonical record the record MAC
// covers (C4); an empty gate is absent from both.
func TestCredentialGateMember(t *testing.T) {
	c := Credential{ID: "github-main", Allow: []allowlist.Rule{}, Deny: []allowlist.Rule{}, Inject: []Injection{}}
	for _, gate := range []string{"", "github"} {
		c.Gate = gate
		msg, err := c.MACMessage()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		for what, b := range map[string][]byte{"MAC message": msg, "state.json": raw} {
			if bytes.Contains(b, []byte(`"authorizer"`)) {
				t.Errorf("gate %q: %s carries authorizer: %s", gate, what, b)
			}
			if has := bytes.Contains(b, []byte(`"gate":"github"`)); has != (gate != "") {
				t.Errorf("gate %q: %s = %s", gate, what, b)
			}
			if gate == "" && bytes.Contains(b, []byte(`"gate"`)) {
				t.Errorf("empty gate in %s: %s", what, b)
			}
		}
	}
}

func TestValidateGate(t *testing.T) {
	for gate, ok := range map[string]bool{
		"": true, "github": true, "aws2": true, "a": true, strings.Repeat("a", 32): true,
		strings.Repeat("a", 33): false, "GitHub": false, "git-hub": false, "git_hub": false,
		"2github": false, " github": false, "github\n": false, "gïthub": false,
	} {
		if err := ValidateGate(gate); (err == nil) != ok {
			t.Errorf("ValidateGate(%q) = %v, want ok %v", gate, err, ok)
		}
	}
	st := State{Version: stateVersion}
	_ = setUp(&st)
	st.Credentials = []Credential{{ID: "x", Ciphertext: []byte{1}, MAC: make([]byte, 32), Gate: "Git-Hub"}}
	if err := st.Validate(); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("Validate with gate Git-Hub = %v, want ErrInvalidState", err)
	}
}

func TestCheckGroups(t *testing.T) {
	c := func(id, gate, group string) Credential {
		return Credential{ID: id, Gate: gate, Group: group}
	}
	for name, tc := range map[string]struct {
		creds []Credential
		ok    bool
	}{
		"ungrouped without gate": {[]Credential{c("a", "", ""), c("b", "", "")}, true},
		"one group, one gate":    {[]Credential{c("a", "x", "g"), c("b", "x", "g"), c("c", "y", "h")}, true},
		"group without gate":     {[]Credential{c("a", "", "g")}, false},
		"group with two gates":   {[]Credential{c("a", "x", "g"), c("b", "y", "g")}, false},
	} {
		if err := CheckGroups(tc.creds); (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The service principal is absent from the canonical record of every other
// credential, which so keeps its record MAC, and covered by an Azure one's.
func TestCredentialMACMessageAzure(t *testing.T) {
	c := Credential{ID: "azure-main", Allow: []allowlist.Rule{}, Deny: []allowlist.Rule{}, Inject: []Injection{}}
	msg, err := c.MACMessage()
	if err != nil || bytes.Contains(msg, []byte(`"azure":`)) {
		t.Fatalf("MAC message without a service principal: %s, %v", msg, err)
	}
	c.Azure = &AzureIdentity{TenantID: "11111111-2222-3333-4444-555555555555", ClientID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}
	if msg, err = c.MACMessage(); err != nil || !bytes.Contains(msg, []byte(`"azure":{"client_id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","tenant_id":"11111111-2222-3333-4444-555555555555"}`)) {
		t.Fatalf("MAC message of an Azure credential: %s, %v", msg, err)
	}
}
