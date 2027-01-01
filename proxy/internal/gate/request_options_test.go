package gate

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/requests"
)

type spyRecorder struct {
	held []requests.Record
}

func (s *spyRecorder) Held(r requests.Record) {
	s.held = append(s.held, r)
}

func (s *spyRecorder) Answered(string, requests.Outcome) error { return nil }

func TestAuthorizeForwardsRequestOptionsWithoutAffectingRequestHashOrRecord(t *testing.T) {
	var received map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &received)
		hash := RequestHash("cred_1", http.MethodDelete, "https://api.github.com/repos/org/old", map[string]string{}, BodySHA256(nil))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"decision":      "allow",
			"credential_id": "cred_1",
			"request_hash":  hash,
		})
	}))
	defer srv.Close()

	rec := &spyRecorder{}
	c := New(testGateProcess(t, srv.URL), 5*time.Second, srv.Client(), rec)
	holdZero := 0
	replyZero := 0
	d, err := c.Authorize(context.Background(), Request{
		RequestID:          "req_1",
		Gate:               "github",
		AgentID:            "laptop",
		AgentAddr:          "127.0.0.1",
		CredentialIDs:      []string{"cred_1"},
		CredentialStamps:   map[string]string{"cred_1": "0123456789abcdef0123456789abcdef"},
		Method:             http.MethodDelete,
		URL:                "https://api.github.com/repos/org/old",
		HoldMillis:         &holdZero,
		ReplyTimeoutMillis: &replyZero,
		AgentNote:          "Deleting merged preview fork",
	})
	if err != nil || !d.Allow {
		t.Fatalf("Authorize failed: d=%+v err=%v", d, err)
	}
	if v, ok := received["hold_millis"].(float64); !ok || v != 0 {
		t.Fatalf("hold_millis missing or wrong: %#v", received["hold_millis"])
	}
	if v, ok := received["reply_timeout_millis"].(float64); !ok || v != 0 {
		t.Fatalf("reply_timeout_millis missing or wrong: %#v", received["reply_timeout_millis"])
	}
	if v, ok := received["agent_note"].(string); !ok || v != "Deleting merged preview fork" {
		t.Fatalf("agent_note missing or wrong: %#v", received["agent_note"])
	}
	if len(rec.held) != 1 {
		t.Fatalf("expected 1 record, got %d", len(rec.held))
	}
	encodedRec, _ := json.Marshal(rec.held[0])
	if strings.Contains(string(encodedRec), "Deleting merged preview fork") {
		t.Fatalf("agent note leaked into Vault request record: %s", string(encodedRec))
	}
}
