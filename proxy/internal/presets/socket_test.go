package presets

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/lifetimecap"
)

// upgrade matches a WebSocket upgrade against p's rules, as the proxy process
// does at the handshake (docs/design/websocket.md §4).
func upgrade(p Preset, host, path string) allowlist.Decision {
	return allowlist.MatchWithAsk(allowlist.Request{Method: "GET", Host: host, Path: path, WebSocket: true}, p.Allow, p.Ask, p.Deny)
}

// TestSocketRoutes pins every preset's socket routes (docs/design/websocket.md
// §9): each takes an upgrade, only a preset without a gate names the method
// WEBSOCKET, and no other route takes an upgrade.
func TestSocketRoutes(t *testing.T) {
	const live = "/ws/google.ai.generativelanguage.%s.GenerativeService.BidiGenerateContent"
	want := map[string][]string{
		"openai":    {"api.openai.com/v1/realtime", "api.openai.com/v1/realtime/translations", "api.openai.com/v1/responses"},
		"gemini":    {geminiAPI + fmt.Sprintf(live, "v1beta"), geminiAPI + fmt.Sprintf(live, "v1alpha")},
		"deepinfra": {"api.deepinfra.com/v1/realtime", "api.deepinfra.com/v1/openai/realtime"},
		"xai":       {"api.x.ai/v1/realtime", "us.api.x.ai/v1/realtime", "api.x.ai/v1/responses", "us.api.x.ai/v1/responses"},
		"elevenlabs": {"api.elevenlabs.io/v1/convai/realtime", "api.elevenlabs.io/v1/convai/conversation",
			"api.elevenlabs.io/v1/text-to-speech/*/stream-input", "api.elevenlabs.io/v1/text-to-speech/*/multi-stream-input",
			"api.elevenlabs.io/v1/speech-to-text/realtime"},
	}
	for _, tmpl := range All() {
		p := filled(tmpl)
		var got []string
		for _, r := range p.Allow {
			if !slices.Contains(r.Methods, allowlist.MethodWebSocket) {
				continue
			}
			got = append(got, r.Host+r.Path)
			if len(r.Methods) != 1 {
				t.Errorf("%s socket route %s%s names other methods: %v", p.Name, r.Host, r.Path, r.Methods)
			}
			if d := upgrade(p, r.Host, strings.ReplaceAll(r.Path, "*", "x")); !d.Allowed || d.AskRule {
				t.Errorf("%s socket route %s%s refuses an upgrade: %+v", p.Name, r.Host, r.Path, d)
			}
		}
		for _, r := range slices.Concat(p.Allow, p.Ask, p.Deny) {
			if p.Gate != "" && slices.Contains(r.Methods, allowlist.MethodWebSocket) {
				t.Errorf("%s has the gate %s and a rule %s", p.Name, p.Gate, allowlist.FormatRule(r))
			}
		}
		if !slices.Equal(got, want[p.Name]) {
			t.Errorf("%s socket routes = %q, want %q", p.Name, got, want[p.Name])
		}
	}
	for _, c := range []struct {
		p          Preset
		host, path string
	}{
		{OpenAI(), openaiAPI, "/v1/chat/completions"},
		{OpenAI(), openaiAPI, "/v1/realtime/client_secrets"},
		{OpenAI(), openaiAPI, "/v1/realtime/sessions"},
		{OpenAI(), openaiAPI, "/v1/realtime/calls"},
		{OpenAI(), openaiAPI, "/v1/live/sessions"},
		{XAI(), xaiAPI, "/v1/tts"},
		{DeepInfra(), deepinfraAPI, "/v1/realtime/token"},
		{Gemini(), geminiAPI, fmt.Sprintf(live, "v1")},
		{Gemini(), geminiAPI, "/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContentConstrained"},
		{ElevenLabs(), elevenAPI, "/v1/convai/conversation/token"},
		{ElevenLabs(), elevenAPI, "/v1/text-to-speech/voice_1/stream"},
		{Anthropic(), anthropicAPI, "/v1/messages"},
		{GitHub(), githubAPI, "/graphql"},
		{Railway(), "backboard.railway.com", "/graphql/v2"},
	} {
		if d := upgrade(c.p, c.host, c.path); d.Allowed {
			t.Errorf("%s takes an upgrade on %s%s: %s", c.p.Name, c.host, c.path, d.Reason)
		}
	}
}

// TestMintNotes pins every mint note and checks each against its preset's
// rules (docs/design/websocket.md §8): a capped note carries the lifetime cap
// and a fixed one its lifetime, and the preset allows both routes and a
// call's; it denies an unbounded note's route with a deny rule.
func TestMintNotes(t *testing.T) {
	want := map[string][]string{
		"polar-sandbox": {"fixed 3600 POST sandbox-api.polar.sh/v1/customer-sessions"},
		"openai": {
			"capped 600 POST api.openai.com/v1/realtime/client_secrets",
			"capped 600 POST api.openai.com/v1/realtime/translations/client_secrets",
			"unbounded 0 POST api.openai.com/v1/realtime/sessions",
			"unbounded 0 POST api.openai.com/v1/realtime/transcription_sessions",
			"call 0 POST api.openai.com/v1/realtime/calls",
			"call 0 POST api.openai.com/v1/live/sessions",
		},
		"gemini": {"unbounded 0 POST generativelanguage.googleapis.com/*/auth_tokens"},
		"deepinfra": {
			"unbounded 31536000 POST api.deepinfra.com/v1/scoped-jwt",
			"unbounded 0 POST api.deepinfra.com/v1/realtime/token",
		},
		"xai": {
			"capped 600 POST api.x.ai/v1/realtime/client_secrets",
			"capped 600 POST us.api.x.ai/v1/realtime/client_secrets",
		},
		"elevenlabs": {
			"capped 600 POST api.elevenlabs.io/v1/convai/realtime/client_secrets",
			"fixed 900 GET api.elevenlabs.io/v1/convai/conversation/get-signed-url",
			"fixed 900 GET api.elevenlabs.io/v1/convai/conversation/get_signed_url",
			"fixed 900 POST api.elevenlabs.io/v1/single-use-token/*",
			"unbounded 0 GET api.elevenlabs.io/v1/convai/conversation/token",
		},
	}
	for _, tmpl := range All() {
		p := filled(tmpl)
		var got []string
		for _, n := range p.MintNotes {
			name := fmt.Sprintf("%s %d %s %s%s", n.Kind, n.Seconds, n.Method, n.Host, n.Path)
			got = append(got, name)
			host, err := allowlist.CanonicalHost(n.Host)
			if err != nil || !slices.Contains(p.Hosts(), host) || n.Method == "*" || n.Method == allowlist.MethodWebSocket ||
				allowlist.Validate(allowlist.Rule{Host: n.Host, Methods: []string{n.Method}, Path: n.Path}) != nil {
				t.Errorf("%s mint note %s is no route of the preset", p.Name, name)
				continue
			}
			path := strings.ReplaceAll(strings.ReplaceAll(n.Path, "**", "x/y"), "*", "x")
			d := match(p, n.Method, n.Host, path)
			switch n.Kind {
			case MintCapped:
				if n.Seconds != lifetimecap.Cap || !d.Allowed {
					t.Errorf("%s mint note %s: %s", p.Name, name, d.Reason)
				}
			case MintFixed:
				if n.Seconds <= 0 || !d.Allowed {
					t.Errorf("%s mint note %s: %s", p.Name, name, d.Reason)
				}
			case MintCall:
				if n.Seconds < 0 || !d.Allowed || d.AskRule {
					t.Errorf("%s mint note %s: %s", p.Name, name, d.Reason)
				}
			case MintUnbounded:
				if n.Seconds < 0 || !d.DenyRule {
					t.Errorf("%s mint note %s: %s", p.Name, name, d.Reason)
				}
			default:
				t.Errorf("%s mint note %s has no kind", p.Name, name)
			}
		}
		if !slices.Equal(got, want[p.Name]) {
			t.Errorf("%s mint notes = %q, want %q", p.Name, got, want[p.Name])
		}
	}
}

// TestDenyRulesSpareSocketRoutes: no deny or ask rule of a preset covers one
// of its own socket routes, now that such a rule covers an upgrade on its
// host and path whatever its methods (docs/design/websocket.md §3).
func TestDenyRulesSpareSocketRoutes(t *testing.T) {
	for _, tmpl := range All() {
		p := filled(tmpl)
		for _, s := range p.Allow {
			if !slices.Contains(s.Methods, allowlist.MethodWebSocket) {
				continue
			}
			req := allowlist.Request{Method: "GET", Host: s.Host, Path: strings.ReplaceAll(s.Path, "*", "x"), WebSocket: true}
			for _, r := range slices.Concat(p.Deny, p.Ask) {
				if d := allowlist.MatchWithAsk(req, nil, []allowlist.Rule{r}, nil); d.AskRule {
					t.Errorf("%s: %s covers the socket route %s%s", p.Name, allowlist.FormatRule(r), s.Host, s.Path)
				}
			}
		}
	}
}

// TestDenyNotes: each deny note names one of its preset's deny rules, once,
// and makes a refusal of at most 300 bytes; the routes the presets deny for
// a secret or a phone call each have one.
func TestDenyNotes(t *testing.T) {
	want := map[string][]string{
		"aws": {"* bedrock-runtime.{r}.amazonaws.com/model/*/invoke-with-bidirectional-stream"},
		"openai": {
			"* api.openai.com/v1/realtime/sessions/**", "* api.openai.com/v1/realtime/transcription_sessions/**",
			"* api.openai.com/v1/realtime/calls/*/accept/**", "* api.openai.com/v1/realtime/calls/*/reject/**", "* api.openai.com/v1/realtime/calls/*/refer/**",
			"* api.openai.com/v1/realtime/calls/*", "* api.openai.com/v1/realtime/calls/*/*/*/**", "GET,PUT,PATCH,DELETE,OPTIONS api.openai.com/v1/realtime/calls/*/*",
			"* api.openai.com/v1/live/sessions/*/accept/**", "* api.openai.com/v1/live/sessions/*/reject/**", "* api.openai.com/v1/live/sessions/*/refer/**",
		},
		"anthropic":   {"* api.anthropic.com/v1/vaults/**", "* api.anthropic.com/v1/sessions/**"},
		"claude-code": {"* api.anthropic.com/v1/vaults/**", "* api.anthropic.com/v1/sessions/**"},
		"gemini":      {"* generativelanguage.googleapis.com/*/auth_tokens/**"},
		"deepinfra":   {"* api.deepinfra.com/v1/scoped-jwt/**", "* api.deepinfra.com/v1/realtime/token/**"},
		"xai":         {"* api.x.ai/v1/realtime/calls/**", "* us.api.x.ai/v1/realtime/calls/**"},
		"elevenlabs":  {"* api.elevenlabs.io/v1/convai/conversation/token"},
		"polar": {
			"* api.polar.sh/v1/organization-access-tokens/**",
			"* api.polar.sh/v1/personal_access_tokens/**",
			"* api.polar.sh/v1/oauth2/**",
			"POST api.polar.sh/v1/cli/identity-token",
			"POST,PUT,PATCH,DELETE api.polar.sh/v1/webhooks/endpoints/**",
			"POST,PUT,PATCH,DELETE api.polar.sh/v1/platforms/webhooks/endpoints/**",
			"POST api.polar.sh/v1/customer-sessions/**",
			"POST api.polar.sh/v1/organizations/*/customer-session",
			"POST,PUT,PATCH,DELETE api.polar.sh/v1/payouts/**",
			"POST,PUT,PATCH,DELETE api.polar.sh/v1/payout-accounts/**",
		},
		"slack": {
			"* slack.com/api/admin", "* slack.com/api/oauth", "* slack.com/api/openid", "* slack.com/api/tooling",
			"* slack.com/api/apps.manifest", "* slack.com/api/apps.auth", "* slack.com/api/apps.connections", "* slack.com/api/rtm",
		},
		"slack-user": {
			"* slack.com/api/admin", "* slack.com/api/oauth", "* slack.com/api/openid", "* slack.com/api/tooling",
			"* slack.com/api/apps.manifest", "* slack.com/api/apps.auth", "* slack.com/api/apps.connections", "* slack.com/api/rtm",
		},
		"vultr": {
			"* api.vultr.com/v2/users/**",
			"* api.vultr.com/v2/apikeys/**",
			"* api.vultr.com/v2/organizations/**",
			"* api.vultr.com/v2/invitation/**",
			"* api.vultr.com/v2/groups/**",
			"* api.vultr.com/v2/roles/**",
			"* api.vultr.com/v2/policies/**",
			"* api.vultr.com/v2/role-trusts/**",
			"* api.vultr.com/v2/assumed-roles/**",
			"* api.vultr.com/v2/oidc/**",
			"* api.vultr.com/v2/subaccounts/**",
			"* api.vultr.com/v2/object-storage/*/regenerate-keys",
			"* api.vultr.com/v2/registry/*/docker-credentials",
			"* api.vultr.com/v2/registry/*/robots",
			"* api.vultr.com/v2/registry/*/robot/**",
			"* api.vultr.com/v2/kubernetes/clusters/*/config",
			"* api.vultr.com/v2/databases/*/users/**",
			"* api.vultr.com/v2/inference/**",
			"* api.vultr.com/v2/vpns/*/endpoints/**",
			"* api.vultr.com/v2/bare-metals/*/vnc",
			"* api.vultr.com/v2/instances/*/reinstall",
			"* api.vultr.com/v2/bare-metals/*/reinstall",
		},
		"e2b": {
			"* api.e2b.app/api-keys/**",
			"* api.e2b.app/secrets/**",
			"* api.e2b.app/events/webhooks/**",
			"PATCH api.e2b.app/templates/*",
			"PATCH api.e2b.app/v2/templates/*",
			"PUT api.e2b.app/sandboxes/*/network",
			"* api.e2b.app/admin/**",
			"* api.e2b.app/nodes/**",
			"* api.e2b.app/clusters/**",
			"* api.e2b.app/unstable/admin/**",
			"* api.e2b.app/unstable/management/**",
		},
		"fal": {
			"* api.fal.ai/v1/keys/**",
			"* api.fal.ai/v1/auth/**",
			"* api.fal.ai/v1/secrets/**",
			"* api.fal.ai/v1/admin/**",
			"* api.fal.ai/v1/account/**",
			"* api.fal.ai/v1/billing/**",
		},
		"vercel": {
			"POST,PUT,PATCH,DELETE api.vercel.com/*/user/tokens/**",
			"* api.vercel.com/*/oauth/**",
			"GET api.vercel.com/*/projects/*/env/*",
			"GET api.vercel.com/*/env/*",
			"POST,PUT,PATCH,DELETE api.vercel.com/*/teams/*/members/**",
			"POST,PUT,PATCH,DELETE api.vercel.com/*/teams/*/invites/**",
			"POST,PUT,PATCH,DELETE api.vercel.com/*/access-groups/**",
			"DELETE api.vercel.com/*/teams/*",
			"POST api.vercel.com/*/registrar/domains/*/buy",
			"POST api.vercel.com/*/registrar/domains/*/transfer",
			"GET api.vercel.com/*/registrar/domains/*/auth-code",
			"DELETE api.vercel.com/*/projects/*",
			"DELETE api.vercel.com/*/domains/*",
		},
		"planetscale": {
			"POST api.planetscale.com/v1/organizations/*/databases/*/branches/*/passwords/**",
			"POST api.planetscale.com/v1/organizations/*/databases/*/branches/*/roles/**",
			"* api.planetscale.com/v1/organizations/*/service-tokens/**",
			"* api.planetscale.com/v1/organizations/*/oauth-applications/**",
			"* api.planetscale.com/v1/oauth/**",
			"POST,PUT,PATCH,DELETE api.planetscale.com/v1/organizations/*/members/**",
			"POST,PUT,PATCH,DELETE api.planetscale.com/v1/organizations/*/invitations/**",
			"POST,PUT,PATCH,DELETE api.planetscale.com/v1/organizations/*/teams/**",
			"POST,PUT,PATCH,DELETE api.planetscale.com/v1/organizations/*/databases/*/webhooks/**",
			"DELETE api.planetscale.com/v1/organizations/*/databases/*",
		},
		"agent37": {
			"* api.agent37.com/v1/keys/**",
			"* api.agent37.com/v1/api-keys/**",
			"* api.agent37.com/v1/workspace/**",
			"* api.agent37.com/v1/billing/**",
			"POST api.agent37.com/v1/instances/*/public-ports/**",
			"POST api.agent37.com/v1/instances/*/signed-urls/**",
		},
		"meta": {
			"* api.meta.ai/muse-code/key/**",
		},
		"fishaudio": {
			"* api.fish.audio/v1/auth/tokens/**",
			"* api.fish.audio/v1/api-keys/**",
			"* api.fish.audio/wallet/**",
			"* api.fish.audio/v1/audit-logs/**",
		},
		"scaleway": {
			"POST,PUT,PATCH,DELETE api.scaleway.com/iam/*/api-keys/**",
			"POST,PUT,PATCH,DELETE api.scaleway.com/iam/*/jwts/**",
			"POST,PUT,PATCH,DELETE api.scaleway.com/iam/*/policies/**",
			"POST,PUT,PATCH,DELETE api.scaleway.com/iam/*/rules/**",
			"POST,PUT,PATCH,DELETE api.scaleway.com/iam/*/groups/**",
			"POST,PUT,PATCH,DELETE api.scaleway.com/iam/*/users/**",
			"POST,PUT,PATCH,DELETE api.scaleway.com/iam/*/ssh-keys/**",
			"* api.scaleway.com/secret-manager/**",
			"* api.scaleway.com/k8s/*/regions/*/clusters/*/kubeconfig",
		},
		"npm": {
			"* registry.npmjs.org/-/npm/v1/tokens/**",
			"* registry.npmjs.org/-/npm/v1/oidc/**",
			"POST,PUT,PATCH,DELETE registry.npmjs.org/-/npm/v1/user/**",
			"* registry.npmjs.org/-/org/**",
			"* registry.npmjs.org/-/team/**",
			"* registry.npmjs.org/-/user/**",
			"POST registry.npmjs.org/-/v1/login",
			"PUT registry.npmjs.org/-/v1/login",
		},
		"testpypi": {"* test.pypi.org/_/oidc/**"},
		"crates-io": {
			"PUT crates.io/api/v1/crates/*/owners",
			"DELETE crates.io/api/v1/crates/*/owners",
			"* crates.io/api/v1/me/tokens/**",
			"* crates.io/api/v1/trusted_publishing/**",
		},
	}
	for _, p := range All() {
		var got []string
		for _, n := range p.DenyNotes {
			rule := allowlist.FormatRule(n.Rule)
			got = append(got, rule)
			if !slices.ContainsFunc(p.Deny, func(r allowlist.Rule) bool { return allowlist.FormatRule(r) == rule }) {
				t.Errorf("%s deny note %s names no deny rule of the preset", p.Name, rule)
			}
			if n.Why == "" || strings.Contains(n.Why+n.Instead, ";") || strings.HasSuffix(n.Why, ".") || strings.HasSuffix(n.Instead, ".") {
				t.Errorf("%s deny note %s: %q, %q", p.Name, rule, n.Why, n.Instead)
			}
			route := "POST " + strings.ReplaceAll(strings.ReplaceAll(n.Rule.Path, "**", "x/y"), "*", "a_long_identifier_0123456789")
			msg := "scro: no credential allows " + route + ": a deny rule matches: " + n.Why + "; " + n.Instead + ". The person can allow this route in Edit rules on the vault page."
			if len(msg) > 300 {
				t.Errorf("%s deny note %s makes a refusal of %d bytes", p.Name, rule, len(msg))
			}
		}
		if len(slices.Compact(slices.Sorted(slices.Values(got)))) != len(got) {
			t.Errorf("%s names a deny rule in two deny notes", p.Name)
		}
		if !slices.Equal(got, want[p.Name]) {
			t.Errorf("%s deny notes = %q, want %q", p.Name, got, want[p.Name])
		}
	}
}

// unnotedDenyRules counts, per preset, the deny rules without a deny note.
// Such a rule refuses with the plain deny-rule refusal, which tells the agent
// neither why nor what to do instead. A preset not named here notes every
// deny rule. Lower a count, or drop its preset, when you add notes; never
// raise one.
var unnotedDenyRules = map[string]int{
	"github":        35,
	"openai":        5,
	"anthropic":     4,
	"claude-code":   5,
	"gemini":        2,
	"mistral":       5,
	"openrouter":    13,
	"huggingface":   5,
	"fireworks":     23,
	"together":      5,
	"deepinfra":     4,
	"xai":           2,
	"refuseless":    1,
	"tavily":        2,
	"pinecone":      1,
	"elevenlabs":    14,
	"cloudflare":    47,
	"hetzner-cloud": 6,
	"tailscale":     25,
	"fly":           11,
}

// TestDenyNoteParity: every deny rule of every preset has a deny note, but for
// the ones unnotedDenyRules counts, so a new deny rule needs a note.
func TestDenyNoteParity(t *testing.T) {
	named := map[string]bool{}
	for _, p := range All() {
		named[p.Name] = true
		if got, want := len(p.Deny)-len(p.DenyNotes), unnotedDenyRules[p.Name]; got != want {
			t.Errorf("%s: %d deny notes for %d deny rules leave %d without a note, want %d", p.Name, len(p.DenyNotes), len(p.Deny), got, want)
		}
		for _, n := range p.DenyNotes {
			if strings.TrimSpace(n.Why) == "" {
				t.Errorf("%s: the deny note on %s gives no reason", p.Name, allowlist.FormatRule(n.Rule))
			}
		}
	}
	for name := range unnotedDenyRules {
		if !named[name] {
			t.Errorf("unnotedDenyRules names %s, which is no preset", name)
		}
	}
}

// TestDenyNoteFor: a preset with host templates finds its note by the rule a
// credential stores, whose host is a real one, and by no other rule.
func TestDenyNoteFor(t *testing.T) {
	stored := AWS().Fill(map[string][]string{RegionParam: {"us-east-1", "eu-west-1"}}, nil).Deny
	if len(stored) != 2 {
		t.Fatalf("aws in two regions stores %d deny rules, want 2", len(stored))
	}
	for _, r := range stored {
		if n, ok := AWS().DenyNoteFor(r); !ok || n.Why == "" {
			t.Errorf("no deny note for the stored rule %s", allowlist.FormatRule(r))
		}
	}
	r := stored[0]
	for _, other := range []allowlist.Rule{
		{Host: r.Host, Methods: []string{"POST"}, Path: r.Path},
		{Host: r.Host, Methods: r.Methods, Path: "/model/*/converse"},
		{Host: "bedrock.us-east-1.amazonaws.com", Methods: r.Methods, Path: r.Path},
	} {
		if _, ok := AWS().DenyNoteFor(other); ok {
			t.Errorf("a deny note for %s, which the preset does not name", allowlist.FormatRule(other))
		}
	}
}
