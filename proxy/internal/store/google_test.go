package store

import (
	"bytes"
	"errors"
	"testing"
)

func TestValidateGoogleGrant(t *testing.T) {
	const gmail = "https://www.googleapis.com/auth/gmail.modify"
	ok := GoogleGrant{Account: "ana@example.com", Scopes: []string{gmail, "openid"}}
	if err := ValidateGoogleGrant(&ok); err != nil {
		t.Fatal(err)
	}
	if err := ValidateGoogleGrant(nil); err != nil {
		t.Fatal(err)
	}
	for name, g := range map[string]GoogleGrant{
		"no account":  {Scopes: ok.Scopes},
		"a name":      {Account: "Ana <ana@example.com>", Scopes: ok.Scopes},
		"no scopes":   {Account: ok.Account},
		"unsorted":    {Account: ok.Account, Scopes: []string{"openid", gmail}},
		"twice":       {Account: ok.Account, Scopes: []string{"openid", "openid"}},
		"two in one":  {Account: ok.Account, Scopes: []string{"openid email"}},
		"empty scope": {Account: ok.Account, Scopes: []string{""}},
	} {
		if ValidateGoogleGrant(&g) == nil {
			t.Errorf("%s is accepted", name)
		}
	}
	for _, scope := range []string{"https://www.googleapis.com/auth/cloud-platform", "https://www.googleapis.com/auth/cloud-platform.read-only"} {
		if err := ValidateGoogleGrant(&GoogleGrant{Account: ok.Account, Scopes: []string{scope}}); !errors.Is(err, ErrCloudPlatform) {
			t.Errorf("%s: %v", scope, err)
		}
	}
}

// TestGoogleGrantUnderRecordMAC: the grant changes the MAC message, and a
// credential without one keeps the message it had.
func TestGoogleGrantUnderRecordMAC(t *testing.T) {
	message := func(g *GoogleGrant) []byte {
		b, err := Credential{ID: "a", GoogleGrant: g}.MACMessage()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	none := message(nil)
	if bytes.Contains(none, []byte("google_grant")) {
		t.Error("a credential without a grant names it")
	}
	if a, b := message(&GoogleGrant{Account: "a@b.c", Scopes: []string{"x"}}), message(&GoogleGrant{Account: "a@b.c", Scopes: []string{"y"}}); bytes.Equal(a, b) || bytes.Equal(a, none) {
		t.Error("the scopes are outside the record MAC")
	}
}
