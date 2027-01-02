package pgbroker

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/gate"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/jackc/pgx/v5/pgconn"
)

func selfSignedCA(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "pgbroker-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	b := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	sum := sha256.Sum256(b)
	return string(b), hex.EncodeToString(sum[:])
}

func TestCheckDialAddrNetguard(t *testing.T) {
	// Always blocked even with allow_private_endpoint=true.
	for _, raw := range []string{
		"127.0.0.1", "::1", "169.254.169.254", "fe80::1",
		"192.0.0.1", "198.18.0.1", "198.19.255.254",
		"224.0.0.1", "240.0.0.1", "100.100.100.100", "172.30.0.5",
	} {
		if err := CheckDialAddr(netip.MustParseAddr(raw), true, false, nil); err == nil {
			t.Errorf("expected %s to be blocked unconditionally", raw)
		}
	}
	// SelfAddrs / host interface prefixes blocked even with allow_private_endpoint=true.
	selfBlocked := []netip.Prefix{netip.MustParsePrefix("198.51.100.10/32"), netip.MustParsePrefix("2001:db8::1/128")}
	for _, raw := range []string{"198.51.100.10", "2001:db8::1"} {
		if err := CheckDialAddr(netip.MustParseAddr(raw), true, false, selfBlocked); err == nil {
			t.Errorf("expected self address %s to be blocked", raw)
		}
	}
	// Private ranges blocked when allow_private_endpoint=false, permitted when true.
	for _, raw := range []string{"10.0.1.5", "172.16.0.10", "192.168.1.20", "100.64.0.2", "fd00::1"} {
		addr := netip.MustParseAddr(raw)
		if err := CheckDialAddr(addr, false, false, nil); err == nil {
			t.Errorf("expected private %s blocked without allow_private_endpoint", raw)
		}
		if err := CheckDialAddr(addr, true, false, nil); err != nil {
			t.Errorf("expected private %s allowed with allow_private_endpoint: %v", raw, err)
		}
	}
	// Public routable IP allowed.
	if err := CheckDialAddr(netip.MustParseAddr("198.51.100.10"), false, false, nil); err != nil {
		t.Errorf("expected public IP allowed: %v", err)
	}
	// extraBlocked must win over allowLoopbackTest for loopback addresses.
	loopbackBlocked := []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	if err := CheckDialAddr(netip.MustParseAddr("127.0.0.1"), true, true, loopbackBlocked); err == nil {
		t.Error("expected extraBlocked to override allowLoopbackTest for 127.0.0.1")
	}
	if err := CheckDialAddr(netip.MustParseAddr("127.0.0.2"), true, true, loopbackBlocked); err != nil {
		t.Errorf("expected unblocked loopback 127.0.0.2 allowed in loopback test mode: %v", err)
	}
}

func TestBuildPGConnConfigIgnoresEnvAndPinsTLSSCRAM(t *testing.T) {
	t.Setenv("PGHOST", "evil.example")
	t.Setenv("PGUSER", "postgres")
	t.Setenv("PGPASSWORD", "leak")
	caPEM, caSHA := selfSignedCA(t)
	target := store.PGTarget{
		Schema:         store.PGTargetSchema,
		TargetID:       "sample-prod",
		TargetRevision: 1,
		Environment:    "production",
		Endpoint:       store.PGEndpoint{Host: "198.51.100.10", Port: 5432, Database: "appdb"},
		TLS:            store.PGTLSConfig{Mode: "verify-full", ServerName: "db.internal.example", CAPEM: caPEM, CASHA256: caSHA},
		Auth:           store.PGAuthConfig{Method: "scram-sha-256", ChannelBinding: "require"},
	}
	cfg, err := BuildPGConnConfig(target, "scro_reader", []byte("pw"), DialOptions{})
	if err != nil {
		t.Fatalf("BuildPGConnConfig: %v", err)
	}
	if cfg.Host != "198.51.100.10" || cfg.User != "scro_reader" || cfg.RequireAuth != "scram-sha-256" || cfg.ChannelBinding != "require" || cfg.Fallbacks != nil {
		t.Fatalf("unexpected cfg: host=%s user=%s auth=%s cb=%s fallbacks=%v", cfg.Host, cfg.User, cfg.RequireAuth, cfg.ChannelBinding, cfg.Fallbacks)
	}
	if cfg.TLSConfig == nil || cfg.TLSConfig.ServerName != "db.internal.example" {
		t.Fatalf("expected pinned TLSConfig, got %+v", cfg.TLSConfig)
	}
	if cfg.MaxProtocolMessageBodyLen != MaxProtocolMessageBodyLen {
		t.Fatalf("unexpected MaxProtocolMessageBodyLen: %d", cfg.MaxProtocolMessageBodyLen)
	}
}

func TestMapPgErrorStripsRawDiagnostics(t *testing.T) {
	se := MapPgError(&pgconn.PgError{Code: "42501", Message: "permission denied for table secret_users", Detail: "internal_secret"})
	if se.Code != CodeForbidden {
		t.Fatalf("code = %s, want %s", se.Code, CodeForbidden)
	}
	if strings.Contains(se.Error(), "secret_users") || strings.Contains(se.Error(), "internal_secret") {
		t.Fatalf("raw DB diagnostic leaked: %s", se.Error())
	}
}

func TestMCPFramingAndDuplicateKeyRejection(t *testing.T) {
	caPEM, caSHA := selfSignedCA(t)
	minVal := int64(1)
	maxLen := 16
	target := store.PGTarget{
		Schema:         store.PGTargetSchema,
		TargetID:       "sample-prod",
		TargetRevision: 1,
		Environment:    "production",
		Endpoint:       store.PGEndpoint{Host: "198.51.100.10", Port: 5432, Database: "appdb"},
		TLS:            store.PGTLSConfig{Mode: "verify-full", ServerName: "db.internal.example", CAPEM: caPEM, CASHA256: caSHA},
		Auth:           store.PGAuthConfig{Method: "scram-sha-256", ChannelBinding: "require"},
		Principals: store.PGPrincipals{
			ReadCredentialID: "pg-read", ReadDBUser: "scro_reader",
			ExecCredentialID: "pg-exec", ExecDBUser: "scro_exec",
		},
		TenantByAgent: map[string]store.PGTenantEntry{"laptop": {TenantID: "acme", DisplayName: "Acme"}},
		Operations: []store.PGOperation{
			{
				OperationID: "item.status", MCPToolName: "item_status", Kind: store.PGOpRead,
				Description: "Read item status", SQLRevision: "2026-12-22.1",
				TargetObject: store.PGTargetObject{Kind: "view", Schema: "app_scro", Name: "v_status", ExpectedOwner: "app_owner", ExpectedObjectSHA256: strings.Repeat("a", 64)},
				SQLTemplate:  "SELECT item_id, state FROM app_scro.v_status WHERE tenant_id = $1 AND item_id = $2",
				ParamOrder:   []string{"$tenant_id", "item_id"},
				InputSchema:  store.PGInputSchema{Fields: []store.PGInputField{{Name: "item_id", Type: "int64", Min: &minVal}}},
				OutputSchema: store.PGOutputSchema{Cardinality: "zero_or_one", Columns: []store.PGOutputColumn{{Name: "item_id", Type: "int64"}, {Name: "state", Type: "text", MaxLen: &maxLen}}},
				Limits:       store.PGLimits{MaxRows: 1, MaxBytes: 1024, TimeoutMs: 2000},
			},
		},
	}
	b := New(Options{
		Store: fakeStore{targets: map[string]store.PGTarget{"sample-prod": target}},
		Vault: fakeVault{unlocked: true},
	})
	caller := CallerContext{AgentID: "laptop", AllowedCreds: []string{"pg-read"}}

	// Duplicate JSON key rejected.
	reqDup := httptest.NewRequest(http.MethodPost, "/mcp/sample-prod", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"ping"}`))
	recDup := httptest.NewRecorder()
	b.ServeHTTP(recDup, reqDup, caller)
	if recDup.Code != http.StatusBadRequest {
		t.Fatalf("dup key status = %d, want 400", recDup.Code)
	}

	// tools/list returns item_status.
	reqList := httptest.NewRequest(http.MethodPost, "/mcp/sample-prod", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`))
	recList := httptest.NewRecorder()
	b.ServeHTTP(recList, reqList, caller)
	if recList.Code != http.StatusOK || !bytes.Contains(recList.Body.Bytes(), []byte("item_status")) {
		t.Fatalf("tools/list failed: %d %s", recList.Code, recList.Body.String())
	}

	// Unknown method refused.
	reqUnk := httptest.NewRequest(http.MethodPost, "/mcp/sample-prod", strings.NewReader(`{"jsonrpc":"2.0","id":3,"method":"resources/list"}`))
	recUnk := httptest.NewRecorder()
	b.ServeHTTP(recUnk, reqUnk, caller)
	if recUnk.Code != http.StatusForbidden {
		t.Fatalf("unknown method status = %d, want 403", recUnk.Code)
	}

	// Rate limiter enforces cross-lease bucket.
	rl := newRateLimiter(time.Now)
	if !rl.allow("laptop\x00sample-prod\x00item.status", 60, 1) {
		t.Fatal("first call should pass")
	}
	if rl.allow("laptop\x00sample-prod\x00item.status", 60, 1) {
		t.Fatal("second immediate call should be rate limited")
	}

	// Strict arg validation rejects extra field, duplicate keys, and string-as-int coercion.
	if _, err := ValidateAndExtractArgs(target.Operations[0], json.RawMessage(`{"item_id":1,"extra":true}`)); err == nil {
		t.Fatal("expected extra argument rejected")
	}
	if _, err := ValidateAndExtractArgs(target.Operations[0], json.RawMessage(`{"item_id":1,"item_id":2}`)); err == nil {
		t.Fatal("expected duplicate key rejected")
	}
	if _, err := ValidateAndExtractArgs(target.Operations[0], json.RawMessage(`{"item_id":"1"}`)); err == nil {
		t.Fatal("expected string-as-int coercion rejected")
	}
	if err := checkPGCredential(store.Credential{ID: "pg-read", Gate: "github"}, store.PGRoleRead, "scro_reader"); err == nil {
		t.Fatal("expected non-pg credential rejected")
	}
	if err := checkPGCredential(store.Credential{ID: "pg-read", Gate: "pg", PGPrincipal: &store.PGPrincipal{DBUser: "wrong", RoleKind: store.PGRoleRead}}, store.PGRoleRead, "scro_reader"); err == nil {
		t.Fatal("expected mismatched db_user rejected")
	}
	rid := randomID("req_")
	if len(rid) != 26 || !strings.HasPrefix(rid, "req_") {
		t.Fatalf("randomID(req_) = %q (len %d), want req_ + 22 base64url chars", rid, len(rid))
	}
}

func TestMidHoldDriftAndDeadlineExpiredRefusedPreExec(t *testing.T) {
	caPEM, caSHA := selfSignedCA(t)
	minVal := int64(1)
	maxLen := 16
	makeTarget := func(rev int64) store.PGTarget {
		return store.PGTarget{
			Schema:         store.PGTargetSchema,
			TargetID:       "sample-prod",
			TargetRevision: rev,
			Environment:    "production",
			Endpoint:       store.PGEndpoint{Host: "198.51.100.10", Port: 5432, Database: "appdb"},
			TLS:            store.PGTLSConfig{Mode: "verify-full", ServerName: "db.internal.example", CAPEM: caPEM, CASHA256: caSHA},
			Auth:           store.PGAuthConfig{Method: "scram-sha-256", ChannelBinding: "require"},
			Principals: store.PGPrincipals{
				ReadCredentialID: "pg-read", ReadDBUser: "scro_reader",
				ExecCredentialID: "pg-exec", ExecDBUser: "scro_exec",
			},
			TenantByAgent: map[string]store.PGTenantEntry{"laptop": {TenantID: "acme", DisplayName: "Acme"}},
			Operations: []store.PGOperation{
				{
					OperationID: "item.status", MCPToolName: "item_status", Kind: store.PGOpRead,
					Description: "Read item status", SQLRevision: "2026-12-22.1",
					TargetObject: store.PGTargetObject{Kind: "view", Schema: "app_scro", Name: "v_status", ExpectedOwner: "app_owner", ExpectedObjectSHA256: strings.Repeat("a", 64)},
					SQLTemplate:  "SELECT item_id, state FROM app_scro.v_status WHERE tenant_id = $1 AND item_id = $2",
					ParamOrder:   []string{"$tenant_id", "item_id"},
					InputSchema:  store.PGInputSchema{Fields: []store.PGInputField{{Name: "item_id", Type: "int64", Min: &minVal}}},
					OutputSchema: store.PGOutputSchema{Cardinality: "zero_or_one", Columns: []store.PGOutputColumn{{Name: "item_id", Type: "int64"}, {Name: "state", Type: "text", MaxLen: &maxLen}}},
					Limits:       store.PGLimits{MaxRows: 1, MaxBytes: 1024, TimeoutMs: 2000},
				},
			},
		}
	}
	caller := CallerContext{AgentID: "laptop", AllowedCreds: []string{"pg-read"}}

	// 1. Target revision changed during hold -> SCRO_PG_TARGET_DRIFT + refused_pre_exec.
	mutStore := &mutableFakeStore{
		target: makeTarget(1),
		creds: map[string]store.Credential{
			"pg-read": {ID: "pg-read", Gate: "pg", Ciphertext: []byte("r1"), PGPrincipal: &store.PGPrincipal{DBUser: "scro_reader", RoleKind: store.PGRoleRead}},
			"pg-exec": {ID: "pg-exec", Gate: "pg", Ciphertext: []byte("e1"), PGPrincipal: &store.PGPrincipal{DBUser: "scro_exec", RoleKind: store.PGRoleExec}},
		},
	}
	auth1 := &hookAuthorizer{onAuthorize: func() {
		mutStore.target = makeTarget(2)
	}}
	b1 := New(Options{Store: mutStore, Vault: fakeVault{unlocked: true}, Authorizer: auth1, SeamSecret: "0123456789abcdef0123456789abcdef"})
	res1 := b1.CallTool(context.Background(), caller, "sample-prod", "item_status", json.RawMessage(`{"item_id":1}`))
	if res1.Refusal == nil || res1.Refusal.Code != CodeTargetDrift || auth1.lastOutcome.State != "refused_pre_exec" {
		t.Fatalf("expected target drift refused_pre_exec, got %+v outcome=%+v", res1, auth1.lastOutcome)
	}

	// 2. Credential rotated during hold -> SCRO_PG_TARGET_DRIFT + refused_pre_exec.
	mutStore2 := &mutableFakeStore{
		target: makeTarget(1),
		creds: map[string]store.Credential{
			"pg-read": {ID: "pg-read", Gate: "pg", Ciphertext: []byte("r1"), PGPrincipal: &store.PGPrincipal{DBUser: "scro_reader", RoleKind: store.PGRoleRead}},
			"pg-exec": {ID: "pg-exec", Gate: "pg", Ciphertext: []byte("e1"), PGPrincipal: &store.PGPrincipal{DBUser: "scro_exec", RoleKind: store.PGRoleExec}},
		},
	}
	auth2 := &hookAuthorizer{onAuthorize: func() {
		mutStore2.creds["pg-read"] = store.Credential{ID: "pg-read", Gate: "pg", Ciphertext: []byte("r2-rotated"), PGPrincipal: &store.PGPrincipal{DBUser: "scro_reader", RoleKind: store.PGRoleRead}}
	}}
	b2 := New(Options{Store: mutStore2, Vault: fakeVault{unlocked: true}, Authorizer: auth2, SeamSecret: "0123456789abcdef0123456789abcdef"})
	res2 := b2.CallTool(context.Background(), caller, "sample-prod", "item_status", json.RawMessage(`{"item_id":1}`))
	if res2.Refusal == nil || res2.Refusal.Code != CodeTargetDrift || auth2.lastOutcome.State != "refused_pre_exec" {
		t.Fatalf("expected cred rotation drift refused_pre_exec, got %+v outcome=%+v", res2, auth2.lastOutcome)
	}

	// 3. Expired dispatch deadline -> SCRO_PG_UNAVAILABLE + refused_pre_exec.
	now := time.Now()
	mutStore3 := &mutableFakeStore{
		target: makeTarget(1),
		creds: map[string]store.Credential{
			"pg-read": {ID: "pg-read", Gate: "pg", Ciphertext: []byte("r1"), PGPrincipal: &store.PGPrincipal{DBUser: "scro_reader", RoleKind: store.PGRoleRead}},
			"pg-exec": {ID: "pg-exec", Gate: "pg", Ciphertext: []byte("e1"), PGPrincipal: &store.PGPrincipal{DBUser: "scro_exec", RoleKind: store.PGRoleExec}},
		},
	}
	auth3 := &hookAuthorizer{deadlineMs: now.Add(-time.Second).UnixMilli()}
	b3 := New(Options{Store: mutStore3, Vault: fakeVault{unlocked: true}, Authorizer: auth3, SeamSecret: "0123456789abcdef0123456789abcdef", Now: func() time.Time { return now }})
	res3 := b3.CallTool(context.Background(), caller, "sample-prod", "item_status", json.RawMessage(`{"item_id":1}`))
	if res3.Refusal == nil || res3.Refusal.Code != CodeUnavailable || auth3.lastOutcome.RefusalReason != "dispatch_deadline_expired" {
		t.Fatalf("expected dispatch_deadline_expired, got %+v outcome=%+v", res3, auth3.lastOutcome)
	}
}

type mutableFakeStore struct {
	target store.PGTarget
	creds  map[string]store.Credential
}

func (m *mutableFakeStore) PGTarget(id string) (store.PGTarget, bool) {
	if m.target.TargetID != id {
		return store.PGTarget{}, false
	}
	return m.target, true
}
func (m *mutableFakeStore) Credential(id string) (store.Credential, bool) {
	c, ok := m.creds[id]
	return c, ok
}

type hookAuthorizer struct {
	onAuthorize func()
	deadlineMs  int64
	lastOutcome gate.ActionOutcomeReport
}

func (a *hookAuthorizer) AuthorizeAction(_ context.Context, act gate.ActionV1) (gate.ActionV1Decision, error) {
	if a.onAuthorize != nil {
		a.onAuthorize()
	}
	return gate.ActionV1Decision{
		Schema:             gate.ActionV1DecisionSchema,
		Decision:           "allow",
		ActionID:           act.Operation.ActionID,
		RequestID:          act.Operation.RequestID,
		CredentialID:       act.Operation.CredentialID,
		CredentialStamp:    act.Operation.CredentialStamp,
		PolicyVersion:      1,
		DispatchDeadlineMs: a.deadlineMs,
	}, nil
}

func (a *hookAuthorizer) ReportOutcome(_ context.Context, r gate.ActionOutcomeReport) error {
	a.lastOutcome = r
	return nil
}

type fakeStore struct {
	targets map[string]store.PGTarget
	creds   map[string]store.Credential
}

func (f fakeStore) PGTarget(id string) (store.PGTarget, bool) {
	t, ok := f.targets[id]
	return t, ok
}
func (f fakeStore) Credential(id string) (store.Credential, bool) {
	c, ok := f.creds[id]
	return c, ok
}

type fakeVault struct{ unlocked bool }

func (v fakeVault) Unlocked() bool                              { return v.unlocked }
func (v fakeVault) OpenSecret(store.Credential) ([]byte, error) { return []byte("pw"), nil }

var _ = context.Background

// TestPGMultipleTargetsDeterministicSelection verifies that a machine token
// holding multiple vaulted PG credentials across two enrolled targets selects
// deterministically by (target_id, operation kind) without any HTTP placeholder
// header, sending exactly one credential_id to the pg gate.
func TestPGMultipleTargetsDeterministicSelection(t *testing.T) {
	t.Parallel()
	caPEM, caSHA := selfSignedCA(t)
	minVal := int64(1)
	maxLen := 64
	makeTarget := func(targetID, readCredID, execCredID string) store.PGTarget {
		return store.PGTarget{
			Schema:         store.PGTargetSchema,
			TargetID:       targetID,
			TargetRevision: 1,
			Environment:    "production",
			Endpoint:       store.PGEndpoint{Host: "198.51.100.10", Port: 5432, Database: targetID},
			TLS:            store.PGTLSConfig{Mode: "verify-full", ServerName: "db.internal.example", CAPEM: caPEM, CASHA256: caSHA},
			Auth:           store.PGAuthConfig{Method: "scram-sha-256", ChannelBinding: "require"},
			Principals: store.PGPrincipals{
				ReadCredentialID: readCredID,
				ReadDBUser:       "scro_reader",
				ExecCredentialID: execCredID,
				ExecDBUser:       "scro_exec",
			},
			TenantByAgent: map[string]store.PGTenantEntry{
				"laptop": {TenantID: "acme", DisplayName: "Acme"},
			},
			Operations: []store.PGOperation{
				{
					OperationID:  "item.status",
					MCPToolName:  "item_status",
					Kind:         store.PGOpRead,
					Description:  "Read item status",
					SQLRevision:  "2026-12-22.1",
					TargetObject: store.PGTargetObject{Kind: "view", Schema: "app_scro", Name: "v_status", ExpectedOwner: "app_owner", ExpectedObjectSHA256: strings.Repeat("a", 64)},
					SQLTemplate:  "SELECT item_id, state FROM app_scro.v_status WHERE tenant_id = $1 AND item_id = $2",
					ParamOrder:   []string{"$tenant_id", "item_id"},
					InputSchema:  store.PGInputSchema{Fields: []store.PGInputField{{Name: "item_id", Type: "int64", Min: &minVal}}},
					OutputSchema: store.PGOutputSchema{Cardinality: "zero_or_one", Columns: []store.PGOutputColumn{{Name: "item_id", Type: "int64"}, {Name: "state", Type: "text", MaxLen: &maxLen}}},
					Limits:       store.PGLimits{MaxRows: 1, MaxBytes: 1024, TimeoutMs: 2000},
				},
				{
					OperationID:  "item.retry",
					MCPToolName:  "item_retry",
					Kind:         store.PGOpMutation,
					Description:  "Retry item",
					SQLRevision:  "2026-12-22.1",
					TargetObject: store.PGTargetObject{Kind: "function", Schema: "app_scro", Name: "fn_retry", ExpectedOwner: "app_owner", ExpectedObjectSHA256: strings.Repeat("b", 64)},
					SQLTemplate:  "SELECT status FROM app_scro.fn_retry($1, $2)",
					ParamOrder:   []string{"$tenant_id", "item_id"},
					InputSchema:  store.PGInputSchema{Fields: []store.PGInputField{{Name: "item_id", Type: "int64", Min: &minVal}}},
					OutputSchema: store.PGOutputSchema{Cardinality: "one", Columns: []store.PGOutputColumn{{Name: "status", Type: "text", MaxLen: &maxLen}}},
					Limits:       store.PGLimits{MaxRows: 1, MaxBytes: 1024, TimeoutMs: 2000},
				},
			},
		}
	}

	st := fakeStore{
		targets: map[string]store.PGTarget{
			"alpha": makeTarget("alpha", "pg-alpha-read", "pg-alpha-exec"),
			"beta":  makeTarget("beta", "pg-beta-read", "pg-beta-exec"),
		},
		creds: map[string]store.Credential{
			"pg-alpha-read": {ID: "pg-alpha-read", Gate: "pg", Ciphertext: []byte("ar"), PGPrincipal: &store.PGPrincipal{DBUser: "scro_reader", RoleKind: store.PGRoleRead}},
			"pg-alpha-exec": {ID: "pg-alpha-exec", Gate: "pg", Ciphertext: []byte("ae"), PGPrincipal: &store.PGPrincipal{DBUser: "scro_exec", RoleKind: store.PGRoleExec}},
			"pg-beta-read":  {ID: "pg-beta-read", Gate: "pg", Ciphertext: []byte("br"), PGPrincipal: &store.PGPrincipal{DBUser: "scro_reader", RoleKind: store.PGRoleRead}},
			"pg-beta-exec":  {ID: "pg-beta-exec", Gate: "pg", Ciphertext: []byte("be"), PGPrincipal: &store.PGPrincipal{DBUser: "scro_exec", RoleKind: store.PGRoleExec}},
		},
	}

	var seen []string
	auth := &recordingPGAuthorizer{onAction: func(act gate.ActionV1) {
		seen = append(seen, act.Identity.TargetID+":"+act.Operation.Kind+":"+act.Operation.CredentialID)
	}}
	b := New(Options{Store: st, Vault: fakeVault{unlocked: true}, Authorizer: auth, SeamSecret: "0123456789abcdef0123456789abcdef"})

	callerAll := CallerContext{
		AgentID:      "laptop",
		AllowedCreds: []string{"pg-alpha-read", "pg-alpha-exec", "pg-beta-read", "pg-beta-exec"},
	}
	for _, tc := range []struct {
		target string
		tool   string
	}{
		{"alpha", "item_status"},
		{"alpha", "item_retry"},
		{"beta", "item_status"},
		{"beta", "item_retry"},
	} {
		_ = b.CallTool(context.Background(), callerAll, tc.target, tc.tool, json.RawMessage(`{"item_id":7}`))
	}
	want := []string{
		"alpha:read:pg-alpha-read",
		"alpha:mutation:pg-alpha-exec",
		"beta:read:pg-beta-read",
		"beta:mutation:pg-beta-exec",
	}
	if strings.Join(seen, ",") != strings.Join(want, ",") {
		t.Fatalf("selected PG credentials = %v, want %v", seen, want)
	}

	// Token holding only alpha's credentials is refused on beta before hitting the gate.
	callerAlphaOnly := CallerContext{AgentID: "laptop", AllowedCreds: []string{"pg-alpha-read", "pg-alpha-exec"}}
	res := b.CallTool(context.Background(), callerAlphaOnly, "beta", "item_status", json.RawMessage(`{"item_id":7}`))
	if res.Refusal == nil || res.Refusal.Code != CodeForbidden {
		t.Fatalf("cross-target call without beta cred = %+v, want SCRO_PG_PERMISSION_DENIED", res)
	}
	if len(seen) != 4 {
		t.Fatalf("unauthorized target call reached gate: seen=%v", seen)
	}
}

type recordingPGAuthorizer struct {
	onAction func(gate.ActionV1)
}

func (a *recordingPGAuthorizer) AuthorizeAction(_ context.Context, act gate.ActionV1) (gate.ActionV1Decision, error) {
	if a.onAction != nil {
		a.onAction(act)
	}
	return gate.ActionV1Decision{
		Schema:    gate.ActionV1DecisionSchema,
		Decision:  "deny",
		ActionID:  act.Operation.ActionID,
		RequestID: act.Operation.RequestID,
		Message:   "scro: stopped after credential selection check",
	}, nil
}

func (a *recordingPGAuthorizer) ReportOutcome(_ context.Context, _ gate.ActionOutcomeReport) error {
	return nil
}

type staticPGResolver []netip.Addr

func (r staticPGResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return r, nil
}

func TestDialRefusesBlockedEndpoints(t *testing.T) {
	caPEM, caSHA := selfSignedCA(t)
	blocked := netip.MustParseAddrPort("10.0.0.5:5432")
	for _, tc := range []struct {
		name  string
		addrs staticPGResolver
		port  int
		want  string
	}{
		{"blocked endpoint", staticPGResolver{blocked.Addr()}, 5432, ""},
		{"IPv4-mapped blocked endpoint", staticPGResolver{netip.MustParseAddr("::ffff:10.0.0.5")}, 5432, ""},
		{"one of several is blocked", staticPGResolver{netip.MustParseAddr("10.0.0.6"), blocked.Addr()}, 5432, ""},
		{"zoned link-local IPv6", staticPGResolver{netip.MustParseAddr("fe80::1%eth0")}, 5432, ""},
		{"zoned loopback IPv6", staticPGResolver{netip.MustParseAddr("::1%lo")}, 5432, ""},
		{"zoned private IPv6", staticPGResolver{netip.MustParseAddr("fc00::1%eth0")}, 5432, ""},
		{"another port", staticPGResolver{blocked.Addr()}, 5433, "10.0.0.5:5433"},
		{"another address", staticPGResolver{netip.MustParseAddr("10.0.0.6")}, 5432, "10.0.0.6:5432"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dialed := ""
			cfg, err := BuildPGConnConfig(store.PGTarget{
				Endpoint: store.PGEndpoint{Host: "db.example", Port: tc.port, Database: "appdb", AllowPrivateEndpoint: true},
				TLS:      store.PGTLSConfig{Mode: "verify-full", ServerName: "db.example", CAPEM: caPEM, CASHA256: caSHA},
			}, "scro_reader", []byte("pw"), DialOptions{
				Resolver:  tc.addrs,
				IsBlocked: func(ap netip.AddrPort) bool { return ap == blocked },
				Dial: func(_ context.Context, _, address string) (net.Conn, error) {
					dialed = address
					return nil, net.ErrClosed
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			_, err = cfg.DialFunc(t.Context(), "tcp", net.JoinHostPort("db.example", strconv.Itoa(tc.port)))
			if dialed != tc.want || (tc.want == "") != errors.Is(err, ErrEndpointBlocked) {
				t.Fatalf("dialed %q, err %v; want dial %q", dialed, err, tc.want)
			}
		})
	}
}
