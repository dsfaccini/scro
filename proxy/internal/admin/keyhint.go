package admin

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"slices"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/azure"
	"github.com/dsfaccini/scro/proxy/internal/gcp"
	"github.com/dsfaccini/scro/proxy/internal/sigv4"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// The key hint (C472): what lets the person find a stored key on its
// provider's page.
const (
	// hintMinSecret is the shortest secret whose last 4 characters the hint
	// keeps: a shorter one, such as a password, has too little entropy to
	// spare them.
	hintMinSecret = 20
	// hintReadTimeout bounds the provider reads of one action, which run
	// under the mutation lock.
	hintReadTimeout = 5 * time.Second
	// hintMaxBody bounds a provider's answer to one read.
	hintMaxBody = 64 << 10
)

var (
	githubLogin = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$`)
	// cloudflareID is a Cloudflare token or account id: 32 lowercase hex.
	cloudflareID = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// localHint is the part of the key hint the secret itself holds: an AWS
// access key id, a Google service account's email, an Azure client id, or else the last 4
// characters of a secret of at least hintMinSecret printable ASCII
// characters without a space.
func localHint(inject []store.Injection, secret []byte) store.KeyHint {
	has := func(s store.Scheme) bool {
		return slices.ContainsFunc(inject, func(i store.Injection) bool { return i.Scheme == s })
	}
	switch {
	case has(store.SchemeSigV4):
		if kp, err := sigv4.ParseSecretOn(inject[0].Host, secret); err == nil {
			return store.KeyHint{ProviderID: string(kp.AccessKeyID())}
		}
		return store.KeyHint{}
	case has(store.SchemeGoogleOAuth):
		if root, err := gcp.ParseRoot(secret); err == nil && root.Kind == gcp.KindServiceAccount {
			return store.KeyHint{ProviderID: root.ClientEmail}
		}
		return store.KeyHint{}
	case has(store.SchemeAzureOAuth):
		if root, err := azure.ParseRoot(secret); err == nil {
			return store.KeyHint{ProviderID: root.ClientID}
		}
		return store.KeyHint{}
	case has(store.SchemeMCPOAuth):
		return store.KeyHint{}
	case len(secret) < hintMinSecret:
		return store.KeyHint{}
	}
	for _, c := range secret {
		if c <= ' ' || c > '~' {
			return store.KeyHint{}
		}
	}
	return store.KeyHint{Last4: string(secret[len(secret)-4:])}
}

// hintReader reads a key's provider id from its provider.
type hintReader struct {
	client *http.Client
}

const (
	githubAPI     = "api.github.com"
	cloudflareAPI = "api.cloudflare.com"
)

// providerID reads the provider's own id for a GitHub or a Cloudflare key:
// the GitHub login, from GET /user, or the Cloudflare token id, from
// GET /user/tokens/verify, else, for an account token, from
// GET /accounts/{account_id}/tokens/verify of its one account. It sends a
// read only where the credential's own allow and deny rules allow it, and
// returns "" on any failure: the hint is a note, never a check.
func (r *hintReader) providerID(ctx context.Context, c store.Credential, secret []byte) string {
	if r == nil {
		return ""
	}
	scheme := func(host string) store.Scheme {
		for _, i := range c.Inject {
			if h, err := allowlist.CanonicalHost(i.Host); err == nil && h == host+":443" {
				return i.Scheme
			}
		}
		return ""
	}
	switch s := scheme(githubAPI); s {
	case store.SchemeToken, store.SchemeBearer:
		var user struct {
			Login string `json:"login"`
		}
		if r.get(ctx, c, githubAPI, "/user", s, secret, &user) && githubLogin.MatchString(user.Login) {
			return user.Login
		}
		return ""
	}
	if scheme(cloudflareAPI) != store.SchemeBearer {
		return ""
	}
	var verify struct {
		Success bool `json:"success"`
		Result  struct {
			ID string `json:"id"`
		} `json:"result"`
	}
	if r.get(ctx, c, cloudflareAPI, "/client/v4/user/tokens/verify", store.SchemeBearer, secret, &verify) && verify.Success && cloudflareID.MatchString(verify.Result.ID) {
		return verify.Result.ID
	}
	var accounts struct {
		Success bool `json:"success"`
		Result  []struct {
			ID string `json:"id"`
		} `json:"result"`
	}
	if !r.get(ctx, c, cloudflareAPI, "/client/v4/accounts?per_page=2", store.SchemeBearer, secret, &accounts) || !accounts.Success ||
		len(accounts.Result) != 1 || !cloudflareID.MatchString(accounts.Result[0].ID) {
		return ""
	}
	verify.Success, verify.Result.ID = false, ""
	if r.get(ctx, c, cloudflareAPI, "/client/v4/accounts/"+accounts.Result[0].ID+"/tokens/verify", store.SchemeBearer, secret, &verify) && verify.Success && cloudflareID.MatchString(verify.Result.ID) {
		return verify.Result.ID
	}
	return ""
}

// get sends GET host path with the secret attached by scheme, when c's rules
// allow it, and decodes a 200 answer into out.
func (r *hintReader) get(ctx context.Context, c store.Credential, host, path string, scheme store.Scheme, secret []byte, out any) bool {
	if !allowlist.Match(allowlist.Request{Method: http.MethodGet, Host: host, Path: path}, c.Allow, c.Deny).Allowed {
		return false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+path, nil)
	if err != nil {
		return false
	}
	prefix := "Bearer "
	if scheme == store.SchemeToken {
		prefix = "token "
	}
	req.Header.Set("Authorization", prefix+string(secret))
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "scro")
	resp, err := r.client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	return json.NewDecoder(io.LimitReader(resp.Body, hintMaxBody)).Decode(out) == nil
}

// keyHint is the key hint of c's secret: localHint, and the provider id a
// read finds when the secret holds none, before readBy on the wall clock.
func (h *Handler) keyHint(c store.Credential, secret []byte, readBy time.Time) store.KeyHint {
	if c.SSH != nil {
		// The fingerprint names the key; the last characters of its file say nothing.
		return store.KeyHint{}
	}
	if len(c.Fields) > 0 {
		// The secret is one JSON object: its last characters say nothing.
		return store.KeyHint{}
	}
	hint := localHint(c.Inject, secret)
	if hint.ProviderID != "" || time.Now().After(readBy) {
		return hint
	}
	ctx, cancel := context.WithDeadline(context.Background(), readBy)
	defer cancel()
	hint.ProviderID = h.hints.providerID(ctx, c, secret)
	return hint
}
