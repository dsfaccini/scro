package admin_test

import (
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// TestCredentialPutSlack: a Slack credential stores only the kind of token
// its preset's placeholder names, so a rotating, an app-level or the other
// preset's token is refused once it opens, whoever sends it. A bot's and a
// user's token share one machine token.
func TestCredentialPutSlack(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)
	put := func(id string, p presets.Preset, secret string) (int, map[string]any) {
		ct, err := vault.SealCredential(vaultKey, id, []byte(secret))
		if err != nil {
			t.Fatal(err)
		}
		a := presetPut(id, p, ct, p.Env)
		a["placeholder"] = p.Placeholder + "-" + id
		return e.act(a, first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
	}
	for _, c := range []struct {
		p            presets.Preset
		secret, want string
	}{
		{presets.Slack(), "xoxp-1-2-abc", "not a Slack bot token"},
		{presets.Slack(), "xapp-1-A1-2-abc", "not a Slack bot token"},
		{presets.Slack(), "xoxe.xoxb-1-abc", "token rotation off"},
		{presets.SlackUser(), "xoxb-1-2-abc", "not a Slack user token"},
		{presets.SlackUser(), "xoxc-1-2-abc", "not a Slack user token"},
	} {
		status, resp := put("slack-x", c.p, c.secret)
		wantError(t, c.secret, status, resp, 400, "bad_request")
		if msg, _ := resp["message"].(string); !strings.Contains(msg, c.want) || strings.Contains(msg, c.secret) {
			t.Errorf("%s as %s: message %q, want %q", c.secret, c.p.Name, msg, c.want)
		}
	}
	for id, c := range map[string]struct {
		p      presets.Preset
		secret string
	}{"slack-bot": {presets.Slack(), "xoxb-1-2-abc"}, "slack-me": {presets.SlackUser(), "xoxp-1-2-abc"}} {
		if status, resp := put(id, c.p, c.secret); status != 200 {
			t.Fatalf("%s: %d %v", id, status, resp)
		}
	}
	mint := tokenMint()
	mint["credentials"] = []string{"slack-bot", "slack-me"}
	e.mustAct(mint, first.cred, nil, nil)
}
