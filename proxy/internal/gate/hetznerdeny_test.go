package gate

import (
	"net/http"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/hetzner"
)

func TestCheckHetznerDeny(t *testing.T) {
	good := []Decision{
		{
			Status:      http.StatusForbidden,
			ContentType: "application/json",
			Body:        hetzner.ErrorBody(hetzner.CodeDenied, "scro: denied delete Hetzner server prod-vm by policy"),
		},
		{
			Status:          http.StatusForbidden,
			ContentType:     "application/json",
			PendingApproval: true,
			Body:            hetzner.ErrorBody(hetzner.CodeApprovalPending, "scro: waiting for approval\nRun scro wait apr_abc"),
		},
		{
			Status:      http.StatusConflict,
			ContentType: "application/json",
			Body:        hetzner.ErrorBody(hetzner.CodeDenied, "scro: server name changed"),
		},
	}
	for _, d := range good {
		if err := checkHetznerDeny(d); err != nil {
			t.Errorf("checkHetznerDeny(%s): %v", d.Body, err)
		}
	}

	bad := []struct {
		name string
		d    Decision
	}{
		{"429", Decision{Status: http.StatusTooManyRequests, ContentType: "application/json", Body: hetzner.ErrorBody(hetzner.CodeDenied, "scro: denied")}},
		{"500", Decision{Status: http.StatusInternalServerError, ContentType: "application/json", Body: hetzner.ErrorBody(hetzner.CodeDenied, "scro: denied")}},
		{"wrong content type", Decision{Status: http.StatusForbidden, ContentType: "text/plain", Body: hetzner.ErrorBody(hetzner.CodeDenied, "scro: denied")}},
		{"extra root field", Decision{Status: http.StatusForbidden, ContentType: "application/json", Body: []byte(`{"error":{"code":"scro_denied","message":"scro: denied"},"extra":1}`)}},
		{"extra error field", Decision{Status: http.StatusForbidden, ContentType: "application/json", Body: []byte(`{"error":{"code":"scro_denied","message":"scro: denied","details":{}}}`)}},
		{"unknown code", Decision{Status: http.StatusForbidden, ContentType: "application/json", Body: hetzner.ErrorBody("forbidden", "scro: denied")}},
		{"no prefix", Decision{Status: http.StatusForbidden, ContentType: "application/json", Body: hetzner.ErrorBody(hetzner.CodeDenied, "denied")}},
	}
	for _, tc := range bad {
		if err := checkHetznerDeny(tc.d); err == nil {
			t.Errorf("%s: accepted, want error", tc.name)
		}
	}
}
