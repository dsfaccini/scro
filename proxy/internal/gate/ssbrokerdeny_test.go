package gate

import (
	"net/http"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/ssbroker"
)

func TestCheckSSBrokerDeny(t *testing.T) {
	deny := func(status int, contentType string, body []byte) Decision {
		return Decision{Status: status, ContentType: contentType, Body: body}
	}
	const jsonType = "application/json"
	for _, d := range []Decision{
		deny(http.StatusForbidden, jsonType, ssbroker.ErrorBody(ssbroker.CodeDenied, "scro: the policy denies it")),
		deny(http.StatusForbidden, jsonType, ssbroker.ErrorBody(ssbroker.CodeApprovalPending, "scro: waiting\nRun scro approval wait apr_abc")),
	} {
		if err := checkSSBrokerDeny(d); err != nil {
			t.Errorf("checkSSBrokerDeny(%s): %v", d.Body, err)
		}
	}
	for name, d := range map[string]Decision{
		"429":                deny(http.StatusTooManyRequests, jsonType, ssbroker.ErrorBody(ssbroker.CodeDenied, "scro: denied")),
		"200":                deny(http.StatusOK, jsonType, ssbroker.ErrorBody(ssbroker.CodeDenied, "scro: denied")),
		"wrong content type": deny(http.StatusForbidden, "text/plain", ssbroker.ErrorBody(ssbroker.CodeDenied, "scro: denied")),
		"extra member":       deny(http.StatusForbidden, jsonType, []byte(`{"error":"scro_denied","message":"scro: denied","x":1}`)),
		"duplicate member":   deny(http.StatusForbidden, jsonType, []byte(`{"error":"scro_denied","error":"scro_denied","message":"scro: denied"}`)),
		"nested error":       deny(http.StatusForbidden, jsonType, []byte(`{"error":{"code":"scro_denied"},"message":"scro: denied"}`)),
		"unknown code":       deny(http.StatusForbidden, jsonType, ssbroker.ErrorBody("forbidden", "scro: denied")),
		"no prefix":          deny(http.StatusForbidden, jsonType, ssbroker.ErrorBody(ssbroker.CodeDenied, "denied")),
		"control character":  deny(http.StatusForbidden, jsonType, ssbroker.ErrorBody(ssbroker.CodeDenied, "scro: a\x07b")),
	} {
		if err := checkSSBrokerDeny(d); err == nil {
			t.Errorf("%s: accepted, want error", name)
		}
	}
}
