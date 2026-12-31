package presets

import (
	"encoding/json"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/sigv4"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

func match(p Preset, method, host, path string) allowlist.Decision {
	return allowlist.Match(allowlist.Request{Method: method, Host: host, Path: path}, p.Allow, p.Deny)
}

// sampleValues fill each host param of the preset aws with real values, two
// regions, us-east-1 among them, and one bucket.
var sampleValues = map[string][]string{RegionParam: {"eu-west-1", sigv4.GlobalRegion}, BucketParam: {"my-bucket"}}

// filled returns p with its host templates filled with sampleValues, as a
// credential from it holds them; a preset with no template as it is.
func filled(p Preset) Preset {
	if p.HostParams == nil {
		return p
	}
	return p.Fill(sampleValues, nil)
}

func TestPresetsValidate(t *testing.T) {
	names := map[string]bool{}
	for _, tmpl := range All() {
		p := filled(tmpl)
		if names[p.Name] {
			t.Errorf("two presets named %s", p.Name)
		}
		names[p.Name] = true
		// The title names the preset where the person reads it: the store
		// screen, a key notice, the vault page's choices.
		if strings.TrimSpace(p.Title) == "" || p.Title != strings.TrimSpace(p.Title) {
			t.Errorf("%s: title %q", p.Name, p.Title)
		}
		if err := allowlist.ValidateRules(p.Allow); err != nil {
			t.Fatalf("%s allow: %v", p.Name, err)
		}
		if err := allowlist.ValidateRules(p.Deny); err != nil {
			t.Fatalf("%s deny: %v", p.Name, err)
		}
		injected := map[string]bool{}
		for _, in := range p.Inject {
			if injected[in.Host] {
				t.Errorf("%s: two injections for %s", p.Name, in.Host)
			}
			injected[in.Host] = true
		}
		for _, r := range p.Allow {
			if !injected[r.Host] {
				t.Errorf("%s: allow rule host %s has no injection", p.Name, r.Host)
			}
		}
		for _, r := range p.Deny {
			if !injected[r.Host] {
				t.Errorf("%s: deny rule host %s is not a host of the preset", p.Name, r.Host)
			}
		}
		if len(p.Env) == 0 {
			t.Errorf("%s: no env names", p.Name)
		}
		if err := store.ValidateEnv(p.Env); err != nil {
			t.Errorf("%s env: %v", p.Name, err)
		}
		// The page prints these into lines a person pastes into a shell: each
		// must stay one plain word or one export.
		if !placeholderPattern.MatchString(p.PlaceholderValue()) {
			t.Errorf("%s placeholder %q is not a plain word", p.Name, p.PlaceholderValue())
		}
		// The .env import puts one host in place of every host of a preset
		// with HostEnv, so its hosts must share one injection (dotenv.js
		// rehost).
		for _, name := range p.HostEnv {
			if err := store.ValidateEnv([]string{name}); err != nil {
				t.Errorf("%s host env %s: %v", p.Name, name, err)
			}
		}
		for _, in := range p.Inject {
			if len(p.HostEnv) > 0 && (in.Scheme != p.Inject[0].Scheme || in.Name != p.Inject[0].Name) {
				t.Errorf("%s has host env and injections that differ per host", p.Name)
			}
		}
		for _, line := range p.SetupFor(map[string][]string{RegionParam: {"eu-west-1"}}) {
			if !setupLinePattern.MatchString(line) {
				t.Errorf("%s setup line %q is not one export", p.Name, line)
			}
		}
	}
}

// TestSecretPage pins GitHub's secret page to docs/testdata/github_token.json,
// which scro github token-url reads too: the new fine-grained token page with a
// name, a description and write on contents, pull requests and issues only,
// never workflows, within GitHub's bounds, and no target_name, which the vault
// page cannot know.
// AWS's is the IAM console, which prefills nothing. Cloudflare's is
// TestCloudflareSecretPage's. Railway's are its tokens page and, for a
// project token, whose page needs the project's id, its dashboard. Fly.io's
// is its dashboard's tokens page. No other preset has one.
func TestSecretPage(t *testing.T) {
	u, err := url.Parse(GitHub().SecretPage)
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "https" || u.Host != "github.com" || u.Path != "/settings/personal-access-tokens/new" || u.User != nil || u.Fragment != "" {
		t.Fatalf("GitHub secret page = %s", u)
	}
	if got := GitHubTokenEditPage(); got != "https://github.com/settings/personal-access-tokens" {
		t.Fatalf("GitHub token edit page = %q", got)
	}
	raw, err := os.ReadFile("../../docs/testdata/github_token.json")
	if err != nil {
		t.Fatal(err)
	}
	var page struct {
		Page, Name, Description string
		Write                   []string
	}
	if err := json.Unmarshal(raw, &page); err != nil {
		t.Fatal(err)
	}
	if base := (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String(); base != page.Page {
		t.Errorf("GitHub secret page = %s, want %s (github_token.json)", base, page.Page)
	}
	want := map[string]string{"name": page.Name, "description": page.Description}
	for _, p := range page.Write {
		want[p] = "write"
	}
	if !slices.Contains(page.Write, "contents") || slices.Contains(page.Write, "workflows") {
		t.Errorf("github_token.json write = %v, want contents and never workflows", page.Write)
	}
	q := u.Query()
	if len(q) != len(want) {
		t.Errorf("GitHub secret page parameters = %v, want %v", q, want)
	}
	for k, v := range want {
		if got := q[k]; len(got) != 1 || got[0] != v {
			t.Errorf("GitHub secret page %s = %q, want %q", k, got, v)
		}
	}
	if len([]rune(q.Get("name"))) > 40 || len([]rune(q.Get("description"))) > 1024 {
		t.Errorf("GitHub secret page name or description is past GitHub's bounds: %v", q)
	}
	if got := AWS().SecretPage; got != "https://console.aws.amazon.com/iam/" {
		t.Errorf("AWS secret page = %s", got)
	}
	if got := GCP().SecretPage; got != "https://console.cloud.google.com/iam-admin/serviceaccounts" {
		t.Errorf("Google Cloud secret page = %s", got)
	}
	if got := GoogleWorkspace().SecretPage; got != "https://console.cloud.google.com/auth/clients" {
		t.Errorf("Google Workspace secret page = %s", got)
	}
	if got := GoogleSearchConsole().SecretPage; got != "https://console.cloud.google.com/iam-admin/serviceaccounts" {
		t.Errorf("Google Search Console secret page = %s", got)
	}
	if got := FishAudio().SecretPage; got != "https://fish.audio/app/api-keys/" {
		t.Errorf("Fish Audio secret page = %s", got)
	}
	if got := Scaleway().SecretPage; got != "https://console.scaleway.com/iam/api-keys" {
		t.Errorf("Scaleway secret page = %s", got)
	}
	if got := Meta().SecretPage; got != "https://dev.meta.ai/docs/models" {
		t.Errorf("Meta secret page = %s", got)
	}
	if got := Azure().SecretPage; got != "https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade" {
		t.Errorf("Azure secret page = %s", got)
	}
	if got := Railway().SecretPage; got != "https://railway.com/account/tokens" {
		t.Errorf("Railway secret page = %s", got)
	}
	if got := RailwayProject().SecretPage; got != "https://railway.com/dashboard" {
		t.Errorf("Railway project secret page = %s", got)
	}
	if got := Fly().SecretPage; got != "https://fly.io/tokens" {
		t.Errorf("Fly.io secret page = %s", got)
	}
	if got := Polar().SecretPage; got != "https://polar.sh/to/dashboard/settings/access-tokens" {
		t.Errorf("Polar secret page = %s", got)
	}
	if got := PolarSandbox().SecretPage; got != "https://sandbox.polar.sh/to/dashboard/settings/access-tokens" {
		t.Errorf("Polar sandbox secret page = %s", got)
	}
	for _, p := range []Preset{Slack(), SlackUser()} {
		if p.SecretPage != "https://api.slack.com/apps" {
			t.Errorf("%s secret page = %s", p.Name, p.SecretPage)
		}
	}
	for _, p := range All() {
		if !slices.Contains([]string{"github", "aws", "gcp", "google-workspace", "google-search-console", "azure", "cloudflare", "cloudflare-r2", "railway", "railway-project", "fly", "polar", "polar-sandbox", "slack", "slack-user", "fishaudio", "scaleway", "meta", "npm", "pypi", "testpypi", "crates-io"}, p.Name) && p.SecretPage != "" {
			t.Errorf("%s has a secret page", p.Name)
		}
	}
}

// TestGates pins each preset's gate (C4): GitHub's is github, AWS's is aws,
// Google Cloud's is gcp, Google Workspace's is googleworkspace, Azure's is azure, both Cloudflare presets' is cloudflare, both Railway presets'
// is railway, Fly.io's is fly, both Slack presets' is slack, ss-broker's is ssbroker, no other preset has one, every gate is a gate id, and a host belongs to one
// gate at most but Google's token host, so a host never names a gate and no gate at once.
func TestGates(t *testing.T) {
	gateOf := map[string]string{}
	for _, p := range All() {
		if err := store.ValidateGate(p.Gate); err != nil {
			t.Errorf("%s gate %q: %v", p.Name, p.Gate, err)
		}
		want := map[string]string{"github": "github", "aws": "aws", "gcp": "gcp", "google-workspace": "googleworkspace", "azure": "azure", "cloudflare": "cloudflare", "cloudflare-r2": "cloudflare", "railway": "railway", "railway-project": "railway", "fly": "fly", "hetzner-cloud": "hetzner", "slack": "slack", "slack-user": "slack", "ss-broker": "ssbroker", "polar": "polar", "mcp": "mcp"}[p.Name]
		if p.Gate != want {
			t.Errorf("%s gate = %q, want %q", p.Name, p.Gate, want)
		}
		for _, h := range filled(p).Hosts() {
			// The gates gcp and googleworkspace share Google's token host.
			if g, ok := gateOf[h]; ok && g != p.Gate && h != "oauth2.googleapis.com:443" {
				t.Errorf("host %s is named by presets with gates %q and %q", h, g, p.Gate)
			}
			gateOf[h] = p.Gate
		}
	}
	if got := Gates(); strings.Join(got, ",") != "aws,azure,cloudflare,fly,gcp,github,googleworkspace,hetzner,mcp,polar,railway,slack,ssbroker" {
		t.Errorf("Gates() = %v, want [aws azure cloudflare fly gcp github googleworkspace hetzner mcp polar railway slack ssbroker]", got)
	}
	// A host template is not a host: the preset aws adds its two global
	// hosts, and the sigv4 host table gives every other AWS host its gate;
	// the preset gcp adds its seven hosts that are not a template, and the
	// preset azure its two.
	hosts := GatedHosts()
	for h, want := range map[string]string{
		"api.github.com:443": "github", "uploads.github.com:443": "github", "github.com:443": "github",
		"iam.amazonaws.com:443": "aws", "s3.amazonaws.com:443": "aws",
		"aiplatform.googleapis.com:443": "gcp", "storage.googleapis.com:443": "gcp", "iam.googleapis.com:443": "gcp",
		"cloudresourcemanager.googleapis.com:443": "gcp", "oauth2.googleapis.com:443": "gcp",
		"aiplatform.us.rep.googleapis.com:443": "gcp", "aiplatform.eu.rep.googleapis.com:443": "gcp",
		"speech.googleapis.com:443": "gcp", "us-speech.googleapis.com:443": "gcp", "eu-speech.googleapis.com:443": "gcp",
		"management.azure.com:443": "azure", "login.microsoftonline.com:443": "azure",
		"api.cloudflare.com:443": "cloudflare", "backboard.railway.com:443": "railway",
		"api.fly.io:443": "fly", "api.machines.dev:443": "fly", "registry.fly.io:443": "fly", "fly.io:443": "fly",
		"api.hetzner.cloud:443": "hetzner", "slack.com:443": "slack", "files.slack.com:443": "slack", "api.polar.sh:443": "polar",
		"gmail.googleapis.com:443": "googleworkspace", "www.googleapis.com:443": "googleworkspace",
	} {
		if hosts[h] != want {
			t.Errorf("GatedHosts()[%s] = %q, want %s", h, hosts[h], want)
		}
	}
	if len(hosts) != 29 {
		t.Errorf("GatedHosts() = %v, want 29 gated hosts", hosts)
	}
}

var (
	placeholderPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	setupLinePattern   = regexp.MustCompile(`^export [A-Z_][A-Z0-9_]*=("\$[A-Z_]+"|[A-Za-z0-9_.-]+)$`)
)

// TestPresetEnv pins the names each CLI or SDK reads its key from, and the
// placeholder value and setup lines a preset needs (D160, D163).
func TestPresetEnv(t *testing.T) {
	want := map[string]string{
		"github":                "GH_TOKEN",
		"aws":                   "AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY",
		"gcp":                   "CLOUDSDK_AUTH_ACCESS_TOKEN GOOGLE_OAUTH_ACCESS_TOKEN",
		"google-workspace":      "GOG_ACCESS_TOKEN GOOGLE_WORKSPACE_CLI_TOKEN",
		"google-search-console": "GOOGLE_SEARCH_CONSOLE_ACCESS_TOKEN",
		"azure":                 "AZURE_CLIENT_SECRET",
		"openai":                "OPENAI_API_KEY",
		"anthropic":             "ANTHROPIC_API_KEY",
		"claude-code":           "CLAUDE_CODE_OAUTH_TOKEN",
		"gemini":                "GEMINI_API_KEY GOOGLE_API_KEY",
		"groq":                  "GROQ_API_KEY",
		"mistral":               "MISTRAL_API_KEY",
		"cohere":                "COHERE_API_KEY CO_API_KEY",
		"openrouter":            "OPENROUTER_API_KEY",
		"huggingface":           "HF_TOKEN HUGGING_FACE_HUB_TOKEN",
		"deepseek":              "DEEPSEEK_API_KEY",
		"cerebras":              "CEREBRAS_API_KEY",
		"fireworks":             "FIREWORKS_API_KEY",
		"together":              "TOGETHER_API_KEY",
		"deepinfra":             "DEEPINFRA_API_KEY DEEPINFRA_API_TOKEN",
		"moonshotai":            "MOONSHOTAI_API_KEY MOONSHOT_API_KEY",
		"xai":                   "XAI_API_KEY",
		"zai":                   "ZAI_API_KEY",
		"minimax":               "MINIMAX_API_KEY",
		"typesafe":              "TYPESAFE_API_KEY",
		"logfire":               "LOGFIRE_TOKEN",
		"tavily":                "TAVILY_API_KEY",
		"tinify":                "TINIFY_KEY",
		"pinecone":              "PINECONE_API_KEY",

		"elevenlabs":    "ELEVENLABS_API_KEY",
		"cloudflare":    "CF_API_TOKEN CLOUDFLARE_API_TOKEN",
		"cloudflare-r2": "R2_ACCESS_KEY_ID R2_SECRET_ACCESS_KEY",
		"tailscale":     "TS_API_KEY",

		"hetzner-cloud": "HCLOUD_TOKEN",

		"railway":         "RAILWAY_API_TOKEN",
		"railway-project": "RAILWAY_TOKEN",

		"fly":   "FLY_ACCESS_TOKEN FLY_API_TOKEN",
		"vultr": "VULTR_API_KEY",

		"slack":      "SLACK_BOT_TOKEN",
		"slack-user": "SLACK_USER_TOKEN",

		"ss-broker": "SS_BROKER_ADMIN_TOKEN",

		"e2b": "E2B_API_KEY",
		"mcp": "MCP_API_KEY",

		"polar":          "POLAR_ACCESS_TOKEN",
		"polar-sandbox":  "POLAR_ACCESS_TOKEN",
		"fal":            "FAL_KEY",
		"vercel":         "VERCEL_TOKEN",
		"planetscale":    "PLANETSCALE_SERVICE_TOKEN PLANETSCALE_SERVICE_TOKEN_ID",
		"scrapecreators": "SCRAPECREATORS_API_KEY",
		"agent37":        "AGENT37_API_KEY",
		"fishaudio":      "FISH_API_KEY",
		"scaleway":       "SCW_SECRET_KEY",
		"meta":           "META_API_KEY",
		"npm":            "NODE_AUTH_TOKEN NPM_CONFIG_TOKEN NPM_TOKEN",
		"pypi":           "TWINE_PASSWORD UV_PUBLISH_TOKEN",
		"testpypi":       "TWINE_PASSWORD UV_PUBLISH_TOKEN",
		"crates-io":      "CARGO_REGISTRY_TOKEN",

		"pydantic-ai-gateway": "PYDANTIC_AI_GATEWAY_API_KEY",
		"refuseless":          "REFUSELESS_API_KEY",
		"orcarouter":          "ORCAROUTER_API_KEY",
		"logfire-read":        "LOGFIRE_READ_TOKEN",
		"zai-coding-plan":     "ZAI_CODING_PLAN_API_KEY Z_AI_API_KEY",
	}
	for _, p := range All() {
		if strings.Join(p.Env, " ") != want[p.Name] {
			t.Errorf("%s env = %v, want %s", p.Name, p.Env, want[p.Name])
		}
	}
	hf := HuggingFace()
	if hf.PlaceholderValue() != "hf_scro" || strings.Join(hf.Setup, "\n") != "export HF_HUB_DISABLE_XET=1" {
		t.Errorf("huggingface placeholder %q, setup %v", hf.PlaceholderValue(), hf.Setup)
	}
	// Shaped like a setup token, as docs/login-migration.md option C says.
	if cc := ClaudeCode(); cc.PlaceholderValue() != "sk-ant-oat01-scro" || len(cc.Setup) != 0 || cc.Gate != "" {
		t.Errorf("claude-code placeholder %q, setup %v, gate %q", cc.PlaceholderValue(), cc.Setup, cc.Gate)
	}
	if OpenAI().PlaceholderValue() != DefaultPlaceholder || len(GitHub().Setup) != 3 {
		t.Error("openai placeholder or GitHub setup lines changed")
	}
	// The CLI's telemetry off, and the sandbox preset points the CLI at it.
	if got := strings.Join(Polar().Setup, "\n"); got != "export POLAR_CLI_TELEMETRY_OPTOUT=1" {
		t.Errorf("polar setup %q", got)
	}
	if got := strings.Join(PolarSandbox().Setup, "\n"); got != "export POLAR_CLI_TELEMETRY_OPTOUT=1\nexport POLAR_ENVIRONMENT=sandbox" {
		t.Errorf("polar-sandbox setup %q", got)
	}
	// The CLI's telemetry off, and a timeout past the hold (docs/design/railway.md §7.1).
	for _, p := range []Preset{Railway(), RailwayProject()} {
		if strings.Join(p.Setup, "\n") != "export RAILWAY_NO_TELEMETRY=1\nexport RAILWAY_HTTP_TIMEOUT=300" {
			t.Errorf("%s setup %v", p.Name, p.Setup)
		}
	}
	// flyctl's metrics post carries the token to a host no credential
	// names, and its release check runs on every command (docs/design/fly.md §5.1).
	if f := Fly(); f.PlaceholderValue() != DefaultPlaceholder || strings.Join(f.Setup, "\n") != "export FLY_SEND_METRICS=0\nexport FLY_NO_UPDATE_CHECK=1" {
		t.Errorf("fly placeholder %q, setup %v", f.PlaceholderValue(), f.Setup)
	}
	if e := E2B(); e.PlaceholderValue() != "e2b_scro" || len(e.Setup) != 0 || e.Gate != "" {
		t.Errorf("e2b placeholder %q, setup %v, gate %q", e.PlaceholderValue(), e.Setup, e.Gate)
	}
	// gateway_provider infers its base URL from the key's region and raises
	// for a key without one (providers/gateway.py _infer_base_url).
	gw := PydanticAIGateway()
	if gw.PlaceholderValue() != "pylf_v1_us_scro" || strings.Join(gw.HostEnv, " ") != "PYDANTIC_AI_GATEWAY_BASE_URL PAIG_BASE_URL" {
		t.Errorf("pydantic-ai-gateway placeholder %q, host env %v", gw.PlaceholderValue(), gw.HostEnv)
	}
	// typesafe-sdk constants.py: TYPESAFE_BASE_URL; @orcarouter/mcp: ORCAROUTER_BASE_URL.
	hostEnv := map[string]string{
		gw.Name:      "PYDANTIC_AI_GATEWAY_BASE_URL PAIG_BASE_URL",
		"typesafe":   "TYPESAFE_BASE_URL",
		"orcarouter": "ORCAROUTER_BASE_URL",
	}
	for _, p := range All() {
		if strings.Join(p.HostEnv, " ") != hostEnv[p.Name] {
			t.Errorf("%s host env %v", p.Name, p.HostEnv)
		}
	}
}

func TestGitHubInjections(t *testing.T) {
	want := map[string]store.Injection{
		"api.github.com":     {Host: "api.github.com", Scheme: store.SchemeToken},
		"uploads.github.com": {Host: "uploads.github.com", Scheme: store.SchemeToken},
		"github.com":         {Host: "github.com", Scheme: store.SchemeBasic, Name: "x-access-token"},
	}
	p := GitHub()
	if len(p.Inject) != len(want) {
		t.Fatalf("injections: %+v", p.Inject)
	}
	for _, in := range p.Inject {
		if in.Host != want[in.Host].Host || !store.SameInjection(in, want[in.Host]) {
			t.Errorf("injection %+v, want %+v", in, want[in.Host])
		}
	}
}

func TestGitHubAllowsGhCalls(t *testing.T) {
	p := GitHub()
	tests := []struct{ method, host, path string }{
		{"GET", "api.github.com", "/repos/o/r/pulls"},
		{"GET", "api.github.com", "/repos/o/r/pulls?state=open&per_page=30"},
		{"POST", "api.github.com", "/graphql"},
		{"PUT", "api.github.com", "/repos/o/r/pulls/1/merge"},
		{"POST", "api.github.com", "/repos/o/r/issues/1/comments"},
		{"GET", "api.github.com", "/user"},
		{"GET", "api.github.com", "/user/keys"},
		{"GET", "api.github.com", "/repos/o/r/keys"},
		{"GET", "api.github.com", "/repos/o/r/actions/runners"},
		{"DELETE", "api.github.com", "/repos/o/r/git/refs/heads/feature"},
		{"POST", "uploads.github.com", "/repos/o/r/releases/1/assets?name=a.tar.gz"},
		// git clone, fetch and push
		{"GET", "github.com", "/o/r.git/info/refs?service=git-upload-pack"},
		{"POST", "github.com", "/o/r.git/git-upload-pack"},
		{"GET", "github.com", "/o/r/info/refs?service=git-receive-pack"},
		{"POST", "github.com", "/o/r.git/git-receive-pack"},
	}
	for _, tt := range tests {
		if d := match(p, tt.method, tt.host, tt.path); !d.Allowed {
			t.Errorf("%s %s%s denied: %s", tt.method, tt.host, tt.path, d.Reason)
		}
	}
}

func TestGitHubDeniesCredentialRoutes(t *testing.T) {
	p := GitHub()
	tests := []struct{ method, host, path string }{
		{"POST", "api.github.com", "/app/installations/123/access_tokens"},
		{"POST", "api.github.com", "/App/Installations/123/Access_Tokens/"},
		{"POST", "api.github.com", "/app/installations/123/access_tokens.json"},
		{"POST", "api.github.com", "/app-manifests/abc/conversions"},
		{"POST", "api.github.com", "/applications/Iv1.abc/token"},
		{"PATCH", "api.github.com", "/applications/Iv1.abc/token"},
		{"POST", "api.github.com", "/applications/Iv1.abc/token/scoped"},
		{"POST", "api.github.com", "/authorizations"},
		{"PUT", "api.github.com", "/authorizations/clients/abc"},
		{"POST", "api.github.com", "/repos/o/r/actions/runners/registration-token"},
		{"POST", "api.github.com", "/repos/o/r/actions/runners/remove-token"},
		{"POST", "api.github.com", "/repos/o/r/actions/runners/generate-jitconfig"},
		{"POST", "api.github.com", "/orgs/o/actions/runners/registration-token"},
		{"POST", "api.github.com", "/orgs/o/actions/runners/remove-token"},
		{"POST", "api.github.com", "/orgs/o/actions/runners/generate-jitconfig"},
		{"POST", "api.github.com", "/enterprises/e/actions/runners/registration-token"},
		{"POST", "api.github.com", "/enterprises/e/actions/runners/remove-token"},
		{"POST", "api.github.com", "/enterprises/e/actions/runners/generate-jitconfig"},
		{"GET", "api.github.com", "/user/codespaces/name?internal=true&refresh=true"},
		{"POST", "api.github.com", "/user/codespaces/name/start"},
		{"POST", "api.github.com", "/user/codespaces"},
		{"POST", "api.github.com", "/repos/o/r/codespaces"},
		{"GET", "api.github.com", "/orgs/o/codespaces"},
		{"POST", "api.github.com", "/orgs/o/members/u/codespaces/name/stop"},
		{"POST", "api.github.com", "/vscs_internal/user/u/codespaces/name/token"},
		{"GET", "api.github.com", "/copilot_internal/v2/token"},
		{"HEAD", "api.github.com", "/copilot_internal/v2/token"},
		{"POST", "api.github.com", "/user/keys"},
		{"POST", "api.github.com", "/repos/o/r/keys"},
		{"POST", "api.github.com", "/user/ssh_signing_keys"},
		{"POST", "api.github.com", "/user/gpg_keys"},
		{"PUT", "api.github.com", "/repos/o/r/collaborators/evil"},
		{"PATCH", "api.github.com", "/repos/o/r/invitations/1"},
		{"POST", "api.github.com", "/orgs/o/invitations"},
		{"PUT", "api.github.com", "/orgs/o/memberships/evil"},
		{"PUT", "api.github.com", "/orgs/o/teams/t/memberships/evil"},
		{"PUT", "api.github.com", "/orgs/o/teams/t/repos/o/r"},
		{"POST", "api.github.com", "/repos/o/r/hooks"},
		{"PATCH", "api.github.com", "/repos/o/r/hooks/1/config"},
		{"POST", "api.github.com", "/orgs/o/hooks"},
		{"POST", "api.github.com", "/repos/o/r/transfer"},
		{"PUT", "api.github.com", "/user/installations/1/repositories/2"},
		{"POST", "github.com", "/login/oauth/access_token"},
		{"GET", "github.com", "/login/oauth/authorize?client_id=x"},
		{"POST", "github.com", "/login/device/code"},
		{"POST", "github.com", "/o/r.git/info/lfs/objects/batch"},
		// Bypass attempts on a deny rule.
		{"POST", "api.github.com", "/repos/o/r/actions/runners/x/../registration-token"},
		{"POST", "api.github.com", "/repos/o/r/actions/runners/registration%2Dtoken%2f"},
		{"POST", "api.github.com", "/repos/o/r/actions/runners/%72egistration-token"},
		{"POST", "api.github.com", "//repos//o/r/actions/runners/registration-token/"},
		{"post", "api.github.com", "/repos/o/r/actions/runners/registration-token"},
	}
	for _, tt := range tests {
		if d := match(p, tt.method, tt.host, tt.path); d.Allowed {
			t.Errorf("%s %s%s allowed: %s", tt.method, tt.host, tt.path, d.Reason)
		}
	}
}

// TestEveryDenyRuleBites builds a concrete request for each deny rule and
// checks the preset denies it, so no deny rule is shadowed or malformed.
func TestEveryDenyRuleBites(t *testing.T) {
	for _, tmpl := range All() {
		p := filled(tmpl)
		for i, r := range p.Deny {
			path := strings.ReplaceAll(r.Path, "**", "x/y")
			path = strings.ReplaceAll(path, "*", "x")
			methods := r.Methods
			if methods[0] == "*" {
				methods = []string{"GET", "POST", "PUT", "PATCH", "DELETE"}
			}
			for _, m := range methods {
				d := match(p, m, r.Host, path)
				if d.Allowed || !strings.HasPrefix(d.Reason, "deny rule") {
					t.Errorf("%s deny rule %d (%s %s%s): %+v", p.Name, i, m, r.Host, path, d)
				}
			}
		}
	}
}

func TestPresetsReturnFreshSlices(t *testing.T) {
	a := All()
	for _, p := range a {
		if len(p.Allow) > 0 {
			p.Allow[0].Methods[0] = "MUTATED"
		}
		if len(p.Ask) > 0 {
			p.Ask[0].Methods[0] = "MUTATED"
		}
		if len(p.Deny) > 0 {
			p.Deny[0].Path = "/x"
		}
		if len(p.Inject) > 0 {
			p.Inject[0].Host = "x"
		}
		p.Env[0] = "X"
		if p.HostParams != nil {
			p.HostParams[RegionParam] = "x"
		}
	}
	for _, p := range All() {
		if len(p.Allow) > 0 && p.Allow[0].Methods[0] == "MUTATED" || len(p.Ask) > 0 && p.Ask[0].Methods[0] == "MUTATED" || len(p.Deny) > 0 && p.Deny[0].Path == "/x" || len(p.Inject) > 0 && p.Inject[0].Host == "x" || p.Env[0] == "X" || p.HostParams[RegionParam] == "x" {
			t.Fatalf("%s shares state between calls", p.Name)
		}
	}
}

// Naming finds the presets whose hosts an allow rule names, in All's order,
// with canonical host comparison, as the setup lines apply them (D163).
func TestNaming(t *testing.T) {
	names := func(allow ...allowlist.Rule) string {
		var out []string
		for _, p := range Naming(allow, nil) {
			out = append(out, p.Name)
		}
		return strings.Join(out, ",")
	}
	for want, allow := range map[string][]allowlist.Rule{
		"huggingface": {rule("router.huggingface.co", anyMethod, "/**")},
		"openai":      {rule("API.OpenAI.com:443", anyMethod, "/v1/**")},
		"logfire,logfire-read": {
			rule("logfire-eu.pydantic.dev", post, "/v1/traces"),
		},
		"": {rule("api.example.com", anyMethod, "/**")},
		// A filled host template, a global host, and a host of the sigv4
		// host table the preset never fills all name the preset aws.
		"aws":        {rule("bedrock-runtime.eu-west-1.amazonaws.com", anyMethod, "/**")},
		"aws,openai": {rule("api.openai.com", anyMethod, "/v1/**"), rule("IAM.amazonaws.com", post, "/")},
		"github,aws": {rule("sts.amazonaws.com", post, "/"), rule("github.com", get, "/*/*/info/refs")},
		// Both Railway presets name the one host.
		"railway,railway-project": {rule("backboard.railway.com", post, "/graphql/v2")},
		// So do both Slack presets.
		"slack,slack-user": {rule("slack.com", anyMethod, "/api/*")},
		// A region the pattern refuses fills no template and is no table host.
		"x": {rule("bedrock-runtime.us-gov-west-1.amazonaws.com", anyMethod, "/**")},
	} {
		if want == "x" {
			want = ""
		}
		if got := names(allow...); got != want {
			t.Errorf("Naming(%v) = %q, want %q", allow, got, want)
		}
	}
	// Two presets without a gate on one host are told apart by their
	// injection, and so are Railway's two, whose credentials one token may
	// hold side by side, so each is released, replaced and answered by its
	// own preset (docs/design/railway.md §7.1).
	for want, p := range map[string]Preset{"anthropic": Anthropic(), "claude-code": ClaudeCode(), "railway": Railway(), "railway-project": RailwayProject()} {
		var got []string
		for _, q := range Naming(p.Allow, p.Inject) {
			got = append(got, q.Name)
		}
		if strings.Join(got, ",") != want {
			t.Errorf("Naming(%s's rules and injections) = %v, want %s", p.Name, got, want)
		}
	}
	if PresetOf(store.Credential{Allow: ClaudeCode().Allow, Inject: ClaudeCode().Inject}) != "claude-code" {
		t.Error("a claude-code credential's preset is not claude-code")
	}
	if PresetOf(store.Credential{Allow: RailwayProject().Allow, Inject: RailwayProject().Inject}) != "railway-project" {
		t.Error("a railway-project credential's preset is not railway-project")
	}
	// Slack's two presets share their rules and injections, so the
	// placeholder tells a credential's preset; without one the bot's is first.
	for placeholder, want := range map[string]string{
		"xoxb-scro-slack-k3n9x2ab": "slack", "xoxp-scro-slack-user-k3n9x2ab": "slack-user", "": "slack", "scro-mine": "slack",
	} {
		p := SlackUser()
		c := store.Credential{ID: "slack-x", Allow: p.Allow, Inject: p.Inject, Placeholder: placeholder}
		if got := PresetOf(c); got != want {
			t.Errorf("PresetOf(a Slack credential with placeholder %q) = %s, want %s", placeholder, got, want)
		}
		tok := store.Token{Credentials: []string{"slack-x"}}
		if _, ok := TokenUses(tok, []store.Credential{c}, "slack-user"); ok != (want == "slack-user" || !strings.HasPrefix(placeholder, "xox")) {
			t.Errorf("a credential with placeholder %q answers a request for slack-user: %v", placeholder, ok)
		}
	}
	if PresetOf(store.Credential{ID: "e2b-k3n9x2ab", Allow: E2B().Allow, Inject: E2B().Inject}) != "e2b" {
		t.Error("an e2b credential's preset is not e2b")
	}
	if PresetOf(store.Credential{Allow: E2B().Allow, Inject: E2B().Inject}) != "e2b" {
		t.Error("an unnamed e2b credential's preset is not e2b")
	}
}

// presetNamesPath is docs/testdata/preset_names.json: every preset's name,
// sorted, which scro add-key offers as its preset picker; the CLI's
// test reads the same file.
const presetNamesPath = "../../docs/testdata/preset_names.json"

// TestPresetNamesPinned: the preset names the CLI offers are every preset's,
// so a preset added here is offered there. go test -run TestPresetNamesPinned
// -update rewrites the file.
func TestPresetNamesPinned(t *testing.T) {
	var names []string
	for _, p := range All() {
		names = append(names, p.Name)
	}
	slices.Sort(names)
	want := struct {
		Comment string   `json:"comment"`
		Names   []string `json:"names"`
	}{"Every preset's name, sorted: scro add-key's preset picker (gate/apps/cli/src/keys/preset-names.ts). Generated by internal/presets/presets_test.go TestPresetNamesPinned -update.", names}
	if *update {
		b, err := json.MarshalIndent(want, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(presetNamesPath, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(presetNamesPath)
	if err != nil {
		t.Fatal(err)
	}
	var pinned struct {
		Names []string `json:"names"`
	}
	if err := json.Unmarshal(raw, &pinned); err != nil || !slices.Equal(pinned.Names, names) {
		t.Fatalf("%s = %v, want %v (go test -run TestPresetNamesPinned -update rewrites it)", presetNamesPath, pinned.Names, names)
	}
}

// The vault page reads each list of GET /v1/presets as an array, and a nil
// slice is null in JSON.
func TestNoPresetListIsNil(t *testing.T) {
	for _, p := range All() {
		if p.Allow == nil || p.Deny == nil || p.Inject == nil || p.Env == nil {
			t.Errorf("%s: a nil list: allow %t, deny %t, inject %t, env %t", p.Name, p.Allow == nil, p.Deny == nil, p.Inject == nil, p.Env == nil)
		}
	}
}
