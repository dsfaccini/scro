package store

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func selfSignedCAPEM(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-pg-ca"},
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
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	sum := sha256.Sum256(pemBytes)
	return string(pemBytes), hex.EncodeToString(sum[:])
}

func samplePGTarget(t *testing.T) PGTarget {
	t.Helper()
	caPEM, caSHA := selfSignedCAPEM(t)
	maxLen := 32
	minVal := int64(1)
	return PGTarget{
		Schema:         PGTargetSchema,
		TargetID:       "sample-prod",
		TargetRevision: 1,
		Environment:    "production",
		Endpoint:       PGEndpoint{Host: "db.internal.example", Port: 5432, Database: "appdb", AllowPrivateEndpoint: false},
		TLS:            PGTLSConfig{Mode: "verify-full", ServerName: "db.internal.example", CAPEM: caPEM, CASHA256: caSHA},
		Auth:           PGAuthConfig{Method: "scram-sha-256", ChannelBinding: "require"},
		Principals: PGPrincipals{
			ReadCredentialID: "pg-sample-reader",
			ReadDBUser:       "scro_reader",
			ExecCredentialID: "pg-sample-exec",
			ExecDBUser:       "scro_exec",
		},
		TenantByAgent: map[string]PGTenantEntry{
			"laptop-claude": {TenantID: "acme", DisplayName: "Acme"},
		},
		Operations: []PGOperation{
			{
				OperationID: "item.status",
				MCPToolName: "item_status",
				Kind:        PGOpRead,
				Description: "Read one item status.",
				SQLRevision: "2026-12-22.1",
				TargetObject: PGTargetObject{
					Kind:                 "view",
					Schema:               "app_scro",
					Name:                 "v_status",
					ExpectedOwner:        "app_owner",
					ExpectedObjectSHA256: strings.Repeat("a", 64),
				},
				SQLTemplate: "SELECT item_id, state FROM app_scro.v_status WHERE tenant_id = $1 AND item_id = $2",
				ParamOrder:  []string{"$tenant_id", "item_id"},
				InputSchema: PGInputSchema{Fields: []PGInputField{{Name: "item_id", Type: "int64", Min: &minVal}}},
				OutputSchema: PGOutputSchema{
					Cardinality: "zero_or_one",
					Columns: []PGOutputColumn{
						{Name: "item_id", Type: "int64"},
						{Name: "state", Type: "text", MaxLen: &maxLen},
					},
				},
				Limits: PGLimits{MaxRows: 1, MaxBytes: 4096, TimeoutMs: 3000},
			},
		},
	}
}

func TestValidatePGTargetAndForbiddenSQL(t *testing.T) {
	tgt := samplePGTarget(t)
	if err := ValidatePGTarget(tgt); err != nil {
		t.Fatalf("valid target rejected: %v", err)
	}
	sum, err := tgt.Summary()
	if err != nil {
		t.Fatalf("Summary: %v", err)
	}
	if len(sum.ContractSHA256) != 64 || len(sum.Operations[0].OpSHA256) != 64 {
		t.Fatalf("expected 64-hex digests, got %+v", sum)
	}
	for _, badSQL := range []string{
		"SELECT 1; SELECT 2",
		"SELECT 1 -- comment",
		"SELECT /* comment */ 1",
		"COPY items TO PROGRAM 'id'",
		"SET ROLE app_owner",
		"DO $$ BEGIN END $$",
		"PREPARE p AS SELECT 1",
		"EXECUTE p",
	} {
		bad := tgt.Clone()
		bad.Operations[0].SQLTemplate = badSQL
		if err := ValidatePGTarget(bad); err == nil {
			t.Errorf("expected SQL %q to be rejected", badSQL)
		}
	}
	// Same read and exec credential/user must fail.
	same := tgt.Clone()
	same.Principals.ExecCredentialID = same.Principals.ReadCredentialID
	if err := ValidatePGTarget(same); err == nil {
		t.Error("expected identical read/exec credential id to be rejected")
	}
	// Unix socket path host must fail.
	sock := tgt.Clone()
	sock.Endpoint.Host = "/var/run/postgresql"
	if err := ValidatePGTarget(sock); err == nil {
		t.Error("expected Unix socket host path to be rejected")
	}
	// channel_binding=prefer must fail.
	prefer := tgt.Clone()
	prefer.Auth.ChannelBinding = "prefer"
	if err := ValidatePGTarget(prefer); err == nil {
		t.Error("expected auth.channel_binding=prefer to be rejected")
	}
	// Mutation contract invariants.
	maxLen := 16
	mut := tgt.Clone()
	mut.Operations = append(mut.Operations, PGOperation{
		OperationID: "item.retry", MCPToolName: "item_retry", Kind: PGOpMutation,
		Description: "Retry item", SQLRevision: "2026-12-22.1",
		TargetObject: PGTargetObject{Kind: "function", Schema: "app_scro", Name: "retry_item", ArgTypes: []string{"text", "bigint", "bigint", "text"}, ExpectedOwner: "app_owner", RequireSecurityDefiner: true, ExpectedSearchPath: "pg_catalog", ExpectedObjectSHA256: strings.Repeat("b", 64)},
		Preflight: &PGPreflight{
			ReadOperationID: "item.status", KeyMap: map[string]string{"item_id": "item_id"},
			RequireRow: true, RevisionColumn: "item_id", ExpectedRevisionArg: "expected_revision",
		},
		Idempotency: &PGIdempotency{
			LookupSQL:  "SELECT status, new_revision FROM app_scro.v_receipts WHERE tenant_id = $1 AND operation_id = $2 AND idempotency_key = $3",
			LookupView: PGLookupView{Schema: "app_scro", Name: "v_receipts", ExpectedOwner: "app_owner", ExpectedObjectSHA256: strings.Repeat("c", 64)},
		},
		SQLTemplate: "SELECT status, new_revision FROM app_scro.retry_item($1, $2, $3, $4)",
		ParamOrder:  []string{"$tenant_id", "item_id", "expected_revision", "$idempotency_key"},
		InputSchema: PGInputSchema{Fields: []PGInputField{{Name: "item_id", Type: "int64"}, {Name: "expected_revision", Type: "int64"}}},
		OutputSchema: PGOutputSchema{
			Cardinality: "exact_one", StatusColumn: "status", ConflictValues: []string{"conflict"},
			Columns: []PGOutputColumn{{Name: "status", Type: "text", MaxLen: &maxLen}, {Name: "new_revision", Type: "int64"}},
		},
		Limits: PGLimits{MaxRows: 1, MaxBytes: 1024, TimeoutMs: 2000},
	})
	if err := ValidatePGTarget(mut); err != nil {
		t.Fatalf("valid mutation target rejected: %v", err)
	}
	badCard := mut.Clone()
	badCard.Operations[1].OutputSchema.Cardinality = "bounded_list"
	if err := ValidatePGTarget(badCard); err == nil {
		t.Error("expected mutation with non-exact_one cardinality to be rejected")
	}
	badLookup := mut.Clone()
	badLookup.Operations[1].Idempotency.LookupSQL = "SELECT status FROM app_scro.v_receipts WHERE tenant_id = $1 AND operation_id = $2"
	if err := ValidatePGTarget(badLookup); err == nil {
		t.Error("expected idempotency.lookup_sql missing $3 to be rejected")
	}
	badRevCol := mut.Clone()
	badRevCol.Operations[1].OutputSchema.NewRevisionColumn = "missing_rev"
	if err := ValidatePGTarget(badRevCol); err == nil {
		t.Error("expected missing new_revision_column to be rejected")
	}
	badParam := mut.Clone()
	badParam.Operations[1].ParamOrder = []string{"$tenant_id", "item_id", "item_id", "$idempotency_key"}
	if err := ValidatePGTarget(badParam); err == nil {
		t.Error("expected mutation omitting expected_revision_arg from param_order to be rejected")
	}
}

func TestCheckPGTargetsRequiresRoleSeparation(t *testing.T) {
	tgt := samplePGTarget(t)
	tgt.MAC = make([]byte, 32)
	readCred := Credential{
		ID:          "pg-sample-reader",
		Ciphertext:  []byte("ct1"),
		Gate:        "pg",
		PGPrincipal: &PGPrincipal{DBUser: "scro_reader", RoleKind: PGRoleRead},
		MAC:         make([]byte, 32),
	}
	execCred := Credential{
		ID:          "pg-sample-exec",
		Ciphertext:  []byte("ct2"),
		Gate:        "pg",
		PGPrincipal: &PGPrincipal{DBUser: "scro_exec", RoleKind: PGRoleExec},
		MAC:         make([]byte, 32),
	}
	if err := CheckPGTargets([]PGTarget{tgt}, []Credential{readCred, execCred}); err != nil {
		t.Fatalf("CheckPGTargets failed: %v", err)
	}
	// Wrong role_kind fails.
	wrongRole := execCred
	wrongRole.PGPrincipal = &PGPrincipal{DBUser: "scro_exec", RoleKind: PGRoleRead}
	if err := CheckPGTargets([]PGTarget{tgt}, []Credential{readCred, wrongRole}); err == nil {
		t.Fatal("expected mismatched role_kind to fail")
	}
}
