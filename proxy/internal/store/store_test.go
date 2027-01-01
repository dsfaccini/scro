package store

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
)

func testPasskey(id byte) Passkey {
	return Passkey{
		CredentialID:    []byte{id},
		Name:            "laptop",
		PublicKey:       []byte{1},
		Alg:             -7,
		PRFSalt:         []byte{2},
		WrappedVaultKey: []byte{3},
		CreatedAt:       time.Date(2026, 10, 23, 12, 0, 0, 0, time.UTC),
		MAC:             make([]byte, 32),
	}
}

func setUp(st *State) error {
	st.VaultCheck = []byte{9}
	st.Passkeys = append(st.Passkeys, testPasskey(1))
	st.StateSeq, st.StateMAC = 2, make([]byte, 32)
	return nil
}

func TestOpenMissingStartsEmpty(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if got := s.Snapshot(); got.VaultCheck != nil || len(got.Passkeys) != 0 {
		t.Fatalf("snapshot = %+v", got)
	}
}

func TestUpdatePersistsAndReloads(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	cred := Credential{
		ID:         "github-main",
		Ciphertext: []byte("ct"),
		Allow:      []allowlist.Rule{{Host: "api.github.com", Methods: []string{"GET"}, Path: "/**"}},
		Deny:       []allowlist.Rule{},
		Inject:     []Injection{{Host: "api.github.com", Scheme: SchemeToken}},
		MAC:        make([]byte, 32),
	}
	err = s.Update(func(st *State) error {
		_ = setUp(st)
		st.Credentials = append(st.Credentials, cred)
		st.Tokens = append(st.Tokens, Token{ID: "tok", SecretHash: HashSecret([]byte("x")), MAC: make([]byte, 32)})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, want 0600", info.Mode().Perm())
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("data dir holds %d entries, want only %s", len(entries), FileName)
	}
	again, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := again.Credential("github-main")
	if !ok || string(got.Ciphertext) != "ct" || got.Allow[0].Path != "/**" {
		t.Fatalf("reloaded credential = %+v", got)
	}
	if _, ok := again.Token("tok"); !ok {
		t.Fatal("token not reloaded")
	}
}

func TestUpdateFailureLeavesStateUnchanged(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir)
	if err := s.Update(setUp); err != nil {
		t.Fatal(err)
	}
	boom := errors.New("boom")
	if err := s.Update(func(st *State) error {
		st.Passkeys = nil
		return boom
	}); !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
	// Invalid result: a duplicate passkey.
	if err := s.Update(func(st *State) error {
		st.Passkeys = append(st.Passkeys, testPasskey(1))
		return nil
	}); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("err = %v, want ErrInvalidState", err)
	}
	if n := len(s.Snapshot().Passkeys); n != 1 {
		t.Fatalf("passkeys = %d, want 1", n)
	}
	again, _ := Open(dir)
	if n := len(again.Snapshot().Passkeys); n != 1 {
		t.Fatalf("on disk passkeys = %d, want 1", n)
	}
}

// C159: a token that waits for its first use holds no source CIDR, and one a
// first use bound holds exactly one. C179: a token's alerts keep
// ValidateAlerts when state.json loads.
func TestValidateFirstUse(t *testing.T) {
	tok := Token{ID: "AAAAAAAAAAA", SecretHash: make([]byte, 32), MAC: make([]byte, 32)}
	one := []netip.Prefix{netip.MustParsePrefix("203.0.113.7/32")}
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	for name, c := range map[string]struct {
		edit func(*Token)
		ok   bool
	}{
		"waiting":               {func(t *Token) { t.BindFirstUse = true }, true},
		"bound":                 {func(t *Token) { t.SourceCIDRs, t.BoundAt = one, now }, true},
		"waiting with cidrs":    {func(t *Token) { t.BindFirstUse, t.SourceCIDRs = true, one }, false},
		"waiting and bound":     {func(t *Token) { t.BindFirstUse, t.BoundAt = true, now }, false},
		"bound without a cidr":  {func(t *Token) { t.BoundAt = now }, false},
		"alerts":                {func(t *Token) { t.Alerts = []int64{86400, 14400} }, true},
		"alerts shortest first": {func(t *Token) { t.Alerts = []int64{14400, 86400} }, false},
		"bound with two prefixes": {func(t *Token) {
			t.SourceCIDRs, t.BoundAt = append(slices.Clone(one), netip.MustParsePrefix("198.51.100.0/24")), now
		}, false},
	} {
		s, _ := Open(t.TempDir())
		if err := s.Update(setUp); err != nil {
			t.Fatal(err)
		}
		tk := tok
		c.edit(&tk)
		err := s.Update(func(st *State) error { st.Tokens = append(st.Tokens, tk); return nil })
		if (err == nil) != c.ok {
			t.Errorf("%s: Update = %v, want ok %v", name, err, c.ok)
		}
	}
}

func TestSnapshotIsACopy(t *testing.T) {
	s, _ := Open(t.TempDir())
	if err := s.Update(setUp); err != nil {
		t.Fatal(err)
	}
	snap := s.Snapshot()
	snap.Passkeys[0].WrappedVaultKey[0] = 0xff
	snap.VaultCheck[0] = 0xff
	if got := s.Snapshot(); got.Passkeys[0].WrappedVaultKey[0] == 0xff || got.VaultCheck[0] == 0xff {
		t.Fatal("snapshot aliases store memory")
	}
}

func TestOpenRejects(t *testing.T) {
	cases := map[string]string{
		"corrupt":       `{"version":1,`,
		"unknown field": `{"version":1,"vault_check":null,"passkeys":null,"credentials":null,"tokens":null,"vault_key":"AAAA"}`,
		"trailing":      `{"version":1} {}`,
		"version":       `{"version":7}`,
		"no check":      `{"version":1,"passkeys":[{"credential_id":"AQ==","public_key":"AQ==","prf_salt":"AQ==","wrapped_vault_key":"AQ=="}]}`,
		"no passkey":    `{"version":1,"vault_check":"AQ=="}`,
	}
	for name, content := range cases {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, FileName), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(dir); err == nil {
			t.Errorf("%s: Open accepted", name)
		}
	}
}

// An earlier state.json opens, and the next write stores the current version.
func TestOpenReadsOlderVersions(t *testing.T) {
	for _, oldVer := range []string{`{"version":1}`, `{"version":2}`, `{"version":3}`, `{"version":4}`} {
		dir := t.TempDir()
		path := filepath.Join(dir, FileName)
		if err := os.WriteFile(path, []byte(oldVer), 0o600); err != nil {
			t.Fatal(err)
		}
		s, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Update(setUp); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), `"version": 5,`) {
			t.Fatalf("state.json after a write = %s, want version 5", data)
		}
	}
}

func TestConcurrentUpdates(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir)
	if err := s.Update(setUp); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = s.Update(func(st *State) error {
				st.Passkeys = append(st.Passkeys, testPasskey(byte(10+i)))
				return nil
			})
			_ = s.Snapshot()
		}()
	}
	wg.Wait()
	again, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(again.Snapshot().Passkeys); n != 21 {
		t.Fatalf("passkeys = %d, want 21", n)
	}
}

func simulateV5Reader(raw []byte) error {
	var st State
	if err := json.Unmarshal(raw, &st); err != nil {
		return err
	}
	if st.Version != 5 {
		return errors.New("version is not 5")
	}
	for _, c := range st.Credentials {
		if len(c.Placeholder) > LegacyMaxPlaceholderLen {
			return errors.New("placeholder exceeds legacy 128-byte limit")
		}
	}
	return nil
}

func TestConditionalStateVersion(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, FileName)
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	baseCred := func(id, placeholder string) Credential {
		return Credential{
			ID:          id,
			Ciphertext:  []byte("ct"),
			Allow:       []allowlist.Rule{{Host: "api.example.com", Methods: []string{"GET"}, Path: "/**"}},
			Deny:        []allowlist.Rule{},
			Inject:      []Injection{{Host: "api.example.com", Scheme: SchemeBearer}},
			Placeholder: placeholder,
			MAC:         make([]byte, 32),
		}
	}

	// Short non-JWT placeholder stays at version 5 and passes a v5-only reader.
	if err := s.Update(func(st *State) error {
		_ = setUp(st)
		st.Credentials = []Credential{baseCred("short", "scro-short")}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := simulateV5Reader(raw); err != nil {
		t.Fatalf("short-only state rejected by v5 reader: %v", err)
	}

	// Short JWT placeholder (<= 128 bytes) bumps to version 6.
	jwtShort, err := FormatJWTPlaceholder("scro-api")
	if err != nil {
		t.Fatal(err)
	}
	if len(jwtShort) > LegacyMaxPlaceholderLen {
		t.Fatalf("expected short JWT placeholder <= %d bytes, got %d", LegacyMaxPlaceholderLen, len(jwtShort))
	}
	if err := s.Update(func(st *State) error {
		st.Credentials = []Credential{baseCred("jwt-short", jwtShort)}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(path)
	if err := simulateV5Reader(raw); err == nil {
		t.Fatal("JWT state unexpectedly passed v5 reader")
	}
	if reopened, err := Open(dir); err != nil || reopened.Snapshot().Version != stateVersion {
		t.Fatalf("reopen JWT v6 state = (%v, %v), want version %d", reopened, err, stateVersion)
	}

	// Deleting the last JWT credential drops back to version 5.
	if err := s.Update(func(st *State) error {
		st.Credentials = []Credential{baseCred("short", "scro-short")}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(path)
	if err := simulateV5Reader(raw); err != nil {
		t.Fatalf("state after removing JWT rejected by v5 reader: %v", err)
	}

	// Non-JWT placeholder > 128 bytes bumps to version 6.
	longPlain := "scro-" + strings.Repeat("x", LegacyMaxPlaceholderLen)
	if err := s.Update(func(st *State) error {
		st.Credentials = []Credential{baseCred("long-plain", longPlain)}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(path)
	if err := simulateV5Reader(raw); err == nil {
		t.Fatal(">128-byte placeholder state unexpectedly passed v5 reader")
	}

	// Valid v5 state opens cleanly at version 5.
	v5Cred := baseCred("short", "scro-short")
	v5State := State{
		Version:     baseStateVersion,
		Credentials: []Credential{v5Cred},
	}
	_ = setUp(&v5State)
	v5Bytes, err := json.Marshal(v5State)
	if err != nil {
		t.Fatal(err)
	}
	v5Dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(v5Dir, FileName), v5Bytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if opened, err := Open(v5Dir); err != nil || opened.Snapshot().Version != baseStateVersion {
		t.Fatalf("Open valid v5 = (%v, %v), want version %d", opened, err, baseStateVersion)
	}

	// Valid v6 state with JWT placeholder and >128-byte non-JWT placeholder opens cleanly at version 6.
	v6State := State{
		Version:     stateVersion,
		Credentials: []Credential{baseCred("jwt-short", jwtShort), baseCred("long-plain", longPlain)},
	}
	_ = setUp(&v6State)
	v6Bytes, err := json.Marshal(v6State)
	if err != nil {
		t.Fatal(err)
	}
	v6Dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(v6Dir, FileName), v6Bytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if opened, err := Open(v6Dir); err != nil || opened.Snapshot().Version != stateVersion {
		t.Fatalf("Open valid v6 = (%v, %v), want version %d", opened, err, stateVersion)
	}

	// Malformed v5 state carrying a JWT-shaped placeholder is rejected with ErrInvalidState.
	var badJWT State
	if err := json.Unmarshal(raw, &badJWT); err != nil {
		t.Fatal(err)
	}
	badJWT.Version = baseStateVersion
	badJWT.Credentials = []Credential{baseCred("jwt-short", jwtShort)}
	badJWTBytes, err := json.Marshal(badJWT)
	if err != nil {
		t.Fatal(err)
	}
	badJWTDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(badJWTDir, FileName), badJWTBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(badJWTDir); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("Open malformed v5 with JWT = %v, want ErrInvalidState", err)
	}

	// Malformed v5 state carrying a >128-byte non-JWT placeholder is rejected with ErrInvalidState.
	var badLong State
	if err := json.Unmarshal(raw, &badLong); err != nil {
		t.Fatal(err)
	}
	badLong.Version = baseStateVersion
	badLong.Credentials = []Credential{baseCred("long-plain", longPlain)}
	badLongBytes, err := json.Marshal(badLong)
	if err != nil {
		t.Fatal(err)
	}
	badLongDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(badLongDir, FileName), badLongBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(badLongDir); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("Open malformed v5 with >128-byte placeholder = %v, want ErrInvalidState", err)
	}
}
