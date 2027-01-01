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

func TestPasskeyPrincipalMACBackwardCompatAndTamperDetection(t *testing.T) {
	key := bytes.Repeat([]byte{9}, vault.KeySize)
	check, _ := vault.SealVaultCheck(key)
	v := vault.New(check, stillClock{}, nil)
	if err := v.Unlock(key, time.Hour); err != nil {
		t.Fatal(err)
	}
	now := stillClock{}.Now()

	// Legacy passkey (no principal_id, no roles) omits both fields from JSON and MAC message.
	legacy := Passkey{
		CredentialID:    []byte{1, 2, 3},
		Name:            "MacBook",
		PublicKey:       []byte{4, 5, 6},
		Alg:             -7,
		PRFSalt:         bytes.Repeat([]byte{1}, 32),
		WrappedVaultKey: bytes.Repeat([]byte{2}, 60),
		CreatedAt:       now,
	}
	if got := legacy.EffectivePrincipalID(); got != DefaultPrincipalID {
		t.Fatalf("legacy EffectivePrincipalID() = %q, want %q", got, DefaultPrincipalID)
	}
	if got := legacy.EffectiveRoles(); len(got) != 1 || got[0] != DefaultRole {
		t.Fatalf("legacy EffectiveRoles() = %v, want [%q]", got, DefaultRole)
	}
	legacyMsg, err := legacy.MACMessage()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(legacyMsg, []byte(`"principal_id"`)) || bytes.Contains(legacyMsg, []byte(`"roles"`)) {
		t.Fatalf("legacy passkey MAC message must omit principal_id and roles: %s", legacyMsg)
	}
	legacy.MAC, err = v.RecordMAC(legacyMsg)
	if err != nil {
		t.Fatal(err)
	}
	legacyState := State{Version: stateVersion, VaultCheck: check, Passkeys: []Passkey{legacy}}
	if err := legacyState.Seal(v); err != nil {
		t.Fatal(err)
	}
	if err := legacyState.CheckRecords(v); err != nil {
		t.Fatalf("legacy state CheckRecords failed: %v", err)
	}

	// Explicit default principal_id="owner" or roles=["owner"] changes the MAC
	// message and MUST NOT verify against a legacy passkey MAC.
	explicitPrincipal := legacy.clone()
	explicitPrincipal.PrincipalID = DefaultPrincipalID
	explicitPrincipalMsg, err := explicitPrincipal.MACMessage()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(explicitPrincipalMsg, []byte(`"principal_id":"owner"`)) {
		t.Fatalf("explicit principal_id=owner missing from MAC message: %s", explicitPrincipalMsg)
	}
	if v.CheckRecordMAC(explicitPrincipalMsg, legacy.MAC) == nil {
		t.Fatal("legacy MAC unexpectedly verified explicit principal_id=owner")
	}
	explicitRole := legacy.clone()
	explicitRole.Roles = []string{DefaultRole}
	explicitRoleMsg, err := explicitRole.MACMessage()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(explicitRoleMsg, []byte(`"roles":["owner"]`)) {
		t.Fatalf("explicit roles=[owner] missing from MAC message: %s", explicitRoleMsg)
	}
	if v.CheckRecordMAC(explicitRoleMsg, legacy.MAC) == nil {
		t.Fatal("legacy MAC unexpectedly verified explicit roles=[owner]")
	}

	// Legacy approves-only passkey defaults EffectiveRoles() to ["approver"] (never ["owner"]),
	// and injecting roles=["owner"] fails both CheckRecords and Validate.
	approvesOnly := Passkey{
		CredentialID: []byte{11, 12, 13},
		Name:         "Approver Key",
		PublicKey:    []byte{14, 15, 16},
		Alg:          -8,
		CreatedAt:    now,
	}
	if got := approvesOnly.EffectiveRoles(); len(got) != 1 || got[0] != "approver" {
		t.Fatalf("approves-only EffectiveRoles() = %v, want [approver]", got)
	}
	aoMsg, err := approvesOnly.MACMessage()
	if err != nil {
		t.Fatal(err)
	}
	approvesOnly.MAC, err = v.RecordMAC(aoMsg)
	if err != nil {
		t.Fatal(err)
	}
	aoState := State{Version: stateVersion, VaultCheck: check, Passkeys: []Passkey{legacy, approvesOnly}}
	if err := aoState.Seal(v); err != nil {
		t.Fatal(err)
	}
	if err := aoState.CheckRecords(v); err != nil {
		t.Fatalf("approves-only state CheckRecords failed: %v", err)
	}
	injected := aoState.Clone()
	injected.Passkeys[1].Roles = []string{DefaultRole}
	if err := injected.CheckRecords(v); !errors.Is(err, vault.ErrRecordMAC) {
		t.Fatalf("injecting roles=[owner] on approves-only passkey CheckRecords = %v, want ErrRecordMAC", err)
	}
	for _, privRole := range []string{"owner", "security_owner", "org_admin"} {
		bad := aoState.Clone()
		bad.Passkeys[1].Roles = []string{privRole}
		if err := bad.Validate(); !errors.Is(err, ErrInvalidState) {
			t.Errorf("approves-only role %q: Validate = %v, want ErrInvalidState", privRole, err)
		}
	}

	// Escalating a legacy passkey to a non-default principal_id or role fails MAC check.
	escalated := legacy.clone()
	escalated.PrincipalID = "alice@example.com"
	if msg, _ := escalated.MACMessage(); v.CheckRecordMAC(msg, legacy.MAC) == nil {
		t.Fatal("legacy MAC unexpectedly verified non-default principal_id")
	}
	escalatedRole := legacy.clone()
	escalatedRole.Roles = []string{"owner", "auditor"}
	if msg, _ := escalatedRole.MACMessage(); v.CheckRecordMAC(msg, legacy.MAC) == nil {
		t.Fatal("legacy MAC unexpectedly verified non-default roles")
	}

	// Non-default principal_id and roles are cryptographically bound into the MAC.
	alice := Passkey{
		CredentialID: []byte{7, 8, 9},
		Name:         "Alice Phone",
		PublicKey:    []byte{10, 11, 12},
		Alg:          -7,
		PrincipalID:  "alice@example.com",
		Roles:        []string{"approver"},
		CreatedAt:    now,
	}
	if got := alice.EffectivePrincipalID(); got != "alice@example.com" {
		t.Fatalf("EffectivePrincipalID() = %q, want alice@example.com", got)
	}
	if got := alice.EffectiveRoles(); len(got) != 1 || got[0] != "approver" {
		t.Fatalf("EffectiveRoles() = %v, want [approver]", got)
	}
	// Mutating the slice returned by EffectiveRoles must not mutate the passkey.
	copied := alice.EffectiveRoles()
	copied[0] = "owner"
	if alice.Roles[0] != "approver" {
		t.Fatal("EffectiveRoles returned alias to backing slice")
	}
	aliceMsg, err := alice.MACMessage()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(aliceMsg, []byte(`"principal_id":"alice@example.com"`)) || !bytes.Contains(aliceMsg, []byte(`"roles":["approver"]`)) {
		t.Fatalf("non-default fields missing from MAC message: %s", aliceMsg)
	}
	alice.MAC, err = v.RecordMAC(aliceMsg)
	if err != nil {
		t.Fatal(err)
	}
	aliceState := State{Version: stateVersion, VaultCheck: check, Passkeys: []Passkey{legacy, alice}}
	if err := aliceState.Seal(v); err != nil {
		t.Fatal(err)
	}
	if err := aliceState.CheckRecords(v); err != nil {
		t.Fatalf("alice state CheckRecords failed: %v", err)
	}

	for name, mutate := range map[string]func(*Passkey){
		"swap principal_id":     func(p *Passkey) { p.PrincipalID = "bob@example.com" },
		"clear principal_id":    func(p *Passkey) { p.PrincipalID = "" },
		"default principal_id":  func(p *Passkey) { p.PrincipalID = DefaultPrincipalID },
		"escalate role":         func(p *Passkey) { p.Roles = []string{"owner"} },
		"append role":           func(p *Passkey) { p.Roles = []string{"approver", "security_owner"} },
		"clear roles":           func(p *Passkey) { p.Roles = nil },
		"replace with orgadmin": func(p *Passkey) { p.Roles = []string{"org_admin"} },
	} {
		tampered := alice.clone()
		mutate(&tampered)
		tamperedState := aliceState.Clone()
		tamperedState.Passkeys[1] = tampered
		if err := tamperedState.CheckRecords(v); !errors.Is(err, vault.ErrRecordMAC) {
			t.Errorf("%s: CheckRecords = %v, want ErrRecordMAC", name, err)
		}
	}

	// Validate rejects invalid principal_id or roles.
	for name, mutate := range map[string]func(*Passkey){
		"space in principal_id": func(p *Passkey) { p.PrincipalID = "alice smith" },
		"long principal_id":     func(p *Passkey) { p.PrincipalID = strings.Repeat("a", 129) },
		"unknown role":          func(p *Passkey) { p.Roles = []string{"superadmin"} },
		"duplicate role":        func(p *Passkey) { p.Roles = []string{"approver", "approver"} },
	} {
		bad := aliceState.Clone()
		mutate(&bad.Passkeys[1])
		if err := bad.Validate(); !errors.Is(err, ErrInvalidState) {
			t.Errorf("%s: Validate = %v, want ErrInvalidState", name, err)
		}
	}
}
