package gate

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/requests"
)

type actionV1Vector struct {
	SeamSecret                string   `json:"seam_secret"`
	PolicyVersion             int64    `json:"policy_version"`
	Action                    ActionV1 `json:"action"`
	ExpectedActionDigest      string   `json:"expected_action_digest"`
	ExpectedRequestCommitment string   `json:"expected_request_commitment"`
	ExpectedPermitHash        string   `json:"expected_permit_hash"`
}

func TestActionV1SharedVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "testdata", "action_v1.json"))
	if err != nil {
		t.Fatalf("read action_v1.json: %v", err)
	}
	var vec actionV1Vector
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatalf("decode vector: %v", err)
	}
	digest, err := ActionDigestFromAction(vec.Action)
	if err != nil {
		t.Fatalf("ActionDigestFromAction: %v", err)
	}
	if got := hex.EncodeToString(digest[:]); got != vec.ExpectedActionDigest {
		t.Fatalf("action_digest = %s, want %s", got, vec.ExpectedActionDigest)
	}
	if got := ActionRequestCommitment(vec.SeamSecret, digest); got != vec.ExpectedRequestCommitment {
		t.Fatalf("request_commitment = %s, want %s", got, vec.ExpectedRequestCommitment)
	}
	if got := ActionPermitHash(vec.Action.Operation.ActionID, vec.Action.Operation.CredentialID, vec.Action.Operation.CredentialStamp, vec.PolicyVersion, vec.ExpectedRequestCommitment); got != vec.ExpectedPermitHash {
		t.Fatalf("permit_hash = %s, want %s", got, vec.ExpectedPermitHash)
	}

	// Oversized canonical payload fails closed.
	big := vec.Action
	big.Operation.DisplayEffect = strings.Repeat("x", MaxCanonicalActionBytes)
	if _, err := CanonicalActionV1(big); err == nil {
		t.Fatal("expected oversized action.v1 to fail")
	}
}

func TestActionClientPermitAndRecordParity(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "testdata", "action_v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vec actionV1Vector
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatal(err)
	}

	var mode string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode {
		case "allow":
			_ = json.NewEncoder(w).Encode(ActionV1Decision{
				Schema:             ActionV1DecisionSchema,
				Decision:           "allow",
				ActionID:           vec.Action.Operation.ActionID,
				RequestID:          vec.Action.Operation.RequestID,
				CredentialID:       vec.Action.Operation.CredentialID,
				CredentialStamp:    vec.Action.Operation.CredentialStamp,
				PolicyVersion:      vec.PolicyVersion,
				DispatchDeadlineMs: time.Now().Add(time.Minute).UnixMilli(),
				PermitHash:         vec.ExpectedPermitHash,
			})
		case "bad_permit":
			_ = json.NewEncoder(w).Encode(ActionV1Decision{
				Schema:          ActionV1DecisionSchema,
				Decision:        "allow",
				ActionID:        vec.Action.Operation.ActionID,
				RequestID:       vec.Action.Operation.RequestID,
				CredentialID:    vec.Action.Operation.CredentialID,
				CredentialStamp: vec.Action.Operation.CredentialStamp,
				PolicyVersion:   vec.PolicyVersion,
				PermitHash:      strings.Repeat("0", 64),
			})
		case "dup_key":
			_, _ = w.Write([]byte(`{"schema":"action.v1.decision","decision":"deny","decision":"allow"}`))
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	recs := requests.New(time.Now, time.Minute)
	cfg, err := config.Parse([]string{
		"SCRO_PROXY_VAULT_ORIGIN=https://vault.example",
		"SCRO_PROXY_GATE_URL=" + srv.URL,
		"SCRO_PROXY_SEAM_SECRET=" + vec.SeamSecret,
	})
	if err != nil {
		t.Fatalf("config.Parse: %v", err)
	}
	client := NewActionClient(*cfg.GateProcess, 5*time.Second, srv.Client(), recs)
	_ = u

	mode = "allow"
	dec, err := client.AuthorizeAction(context.Background(), vec.Action)
	if err != nil || dec.Decision != "allow" {
		t.Fatalf("expected allow, got %+v err=%v", dec, err)
	}
	mode = "bad_permit"
	if _, err := client.AuthorizeAction(context.Background(), vec.Action); err == nil {
		t.Fatal("expected permit_hash mismatch error")
	}
	mode = "dup_key"
	if _, err := client.AuthorizeAction(context.Background(), vec.Action); err == nil {
		t.Fatal("expected duplicate-key rejection")
	}
}
