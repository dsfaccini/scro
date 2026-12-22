package gcp

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"
	"time"
)

// TestScopedExchange: Inspect names no scope and reads the account and scopes
// from Google's answer, and a token for listed scopes asks for exactly those
// and is refused when Google grants another.
func TestScopedExchange(t *testing.T) {
	granted, claims := "openid b a a", `{"aud":"cid","email":"ana@example.com","email_verified":true}`
	var asked url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		asked, _ = url.ParseQuery(string(body))
		fmt.Fprintf(w, `{"access_token":"ya29.x","expires_in":3599,"token_type":"Bearer","scope":%q,"id_token":"e30.%s.sig"}`,
			granted, base64.RawURLEncoding.EncodeToString([]byte(claims)))
	}))
	t.Cleanup(srv.Close)
	x := NewExchanger(srv.Client(), time.Now)
	x.URL = srv.URL
	root := Root{Kind: KindAuthorizedUser, ClientID: "cid", ClientSecret: "s", RefreshToken: "r"}
	ctx := context.Background()
	g, err := x.Inspect(ctx, root)
	if err != nil || g.Account != "ana@example.com" || !slices.Equal(g.Scopes, []string{"a", "b", "openid"}) || asked.Has("scope") {
		t.Fatalf("grant %+v %v, asked %v", g, err, asked)
	}
	for name, c := range map[string]string{
		"another client":     `{"aud":"other","email":"ana@example.com","email_verified":true}`,
		"an unverified mail": `{"aud":"cid","email":"ana@example.com","email_verified":false}`,
		"no claims":          `x`,
	} {
		claims = c
		if g, err := x.Inspect(ctx, root); err != nil || g.Account != "" {
			t.Errorf("%s: account %q, %v", name, g.Account, err)
		}
	}
	if _, err := x.Inspect(ctx, Root{Kind: KindServiceAccount}); err == nil {
		t.Error("a service account is inspected")
	}
	granted = "a"
	if tok, err := x.Token(ctx, "k", root, []string{"a", "b"}); err != nil || string(tok) != "ya29.x" || asked.Get("scope") != "a b" {
		t.Fatalf("token %q %v, asked %v", tok, err, asked)
	}
	granted = "a c"
	x.Forget("k", []byte("another"))
	if _, err := x.Token(ctx, "k", root, []string{"a", "b"}); err != nil {
		t.Fatalf("Forget of another token dropped the held one: %v", err)
	}
	x.Forget("k", []byte("ya29.x"))
	if _, err := x.Token(ctx, "k", root, []string{"a", "b"}); !errors.Is(err, ErrExchange) {
		t.Fatalf("a wider token: %v", err)
	}
}
