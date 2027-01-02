package presets

import (
	"encoding/json"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// TestRefusedEnvNames pins the names no placeholder may take to
// docs/testdata/refused_env_names.json, which the vault page's test pins too,
// in any case and by prefix; and checks that no preset names one.
func TestRefusedEnvNames(t *testing.T) {
	raw, err := os.ReadFile("../../docs/testdata/refused_env_names.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Names    []string `json:"names"`
		Prefixes []string `json:"prefixes"`
		Allowed  []string `json:"allowed"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if got := slices.Sorted(maps.Keys(refusedEnvNames)); !slices.Equal(got, v.Names) {
		t.Fatalf("refusedEnvNames = %q, want %q", got, v.Names)
	}
	if !slices.Equal(refusedEnvPrefixes, v.Prefixes) {
		t.Fatalf("refusedEnvPrefixes = %q, want %q", refusedEnvPrefixes, v.Prefixes)
	}
	for _, n := range v.Names {
		if !RefusedEnvName(n) || !RefusedEnvName(strings.ToLower(n)) {
			t.Errorf("%s is not refused in every case", n)
		}
	}
	for _, p := range v.Prefixes {
		if !RefusedEnvName(p+"X") || !RefusedEnvName(strings.ToLower(p)+"x") {
			t.Errorf("a name starting with %s is not refused", p)
		}
	}
	for _, n := range v.Allowed {
		if RefusedEnvName(n) {
			t.Errorf("%s is refused", n)
		}
	}
	for _, p := range All() {
		for _, n := range p.Env {
			if RefusedEnvName(n) {
				t.Errorf("preset %s names %s, which no placeholder may take", p.Name, n)
			}
		}
	}
}

// docs/testdata/setup_lines.json pins SetupLines for the vault page's
// setupLinesFor (assets/dotenv.js), which dotenv.test.mjs checks against the
// same cases with the presets as GET /v1/presets serves them. Regenerate
// with: go test ./internal/presets -run TestSetupLinesVectors -update
const setupLinesPath = "../../docs/testdata/setup_lines.json"

type setupLinesPreset struct {
	Name        string            `json:"name"`
	Title       string            `json:"title"`
	Allow       any               `json:"allow"`
	Ask         any               `json:"ask,omitempty"`
	Deny        any               `json:"deny"`
	Inject      any               `json:"inject"`
	Placeholder string            `json:"placeholder"`
	Setup       []string          `json:"setup"`
	HostParams  map[string]string `json:"host_params"`
	MintNotes   []MintNote        `json:"mint_notes,omitempty"`
}

type setupLinesCase struct {
	Name        string             `json:"name"`
	CAHash      string             `json:"ca_hash"`
	NoProxy     []string           `json:"no_proxy"`
	Credentials []store.Credential `json:"credentials"`
	Lines       []string           `json:"lines"`
}

type setupLinesFile struct {
	Comment string             `json:"comment"`
	Presets []setupLinesPreset `json:"presets"`
	Cases   []setupLinesCase   `json:"cases"`
}

// servedNoProxy is proxy.NoProxy's list, which presets cannot import.
var servedNoProxy = []string{"localhost", "::1", "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "161.26.0.0/16", "166.8.0.0/14", "168.63.129.16/32",
	"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
	ReleaseAssetsHost}

func cred(id string, p Preset, env []string, placeholder string) store.Credential {
	return store.Credential{ID: id, Allow: p.Allow, Ask: p.Ask, Deny: p.Deny, Inject: p.Inject, Gate: p.Gate, Env: env, Placeholder: placeholder}
}

func buildSetupLinesFile() setupLinesFile {
	var ps []setupLinesPreset
	for _, p := range All() {
		params := p.HostParams
		if params == nil {
			params = map[string]string{}
		}
		var ask any
		if len(p.Ask) > 0 {
			ask = p.Ask
		}
		ps = append(ps, setupLinesPreset{p.Name, p.Title, p.Allow, ask, p.Deny, p.Inject, p.PlaceholderValue(), append([]string{}, p.Setup...), params, p.MintNotes})
	}
	awsTwo := AWS().Fill(map[string][]string{RegionParam: {"us-east-1", "eu-west-1"}}, nil)
	awsOne := AWS().Fill(map[string][]string{RegionParam: {"eu-west-1"}}, []string{"bedrock-runtime", "sts"})
	r2 := CloudflareR2().ForRegions([]string{"023e105f4ecef8ad9ca31a8372d0c353"})
	custom := store.Credential{ID: "nas", Allow: []allowlist.Rule{rule("10.1.2.3:8443", anyMethod, "/**")}, Deny: []allowlist.Rule{},
		Inject: []store.Injection{{Host: "10.1.2.3:8443", Scheme: store.SchemeBearer}}}
	gatewayEU := store.Credential{ID: "pydantic-ai-gateway", Allow: []allowlist.Rule{rule(gatewayEU, anyMethod, "/proxy/**")}, Deny: []allowlist.Rule{},
		Inject: []store.Injection{{Host: gatewayEU, Scheme: store.SchemeBearer}}, Env: []string{"PYDANTIC_AI_GATEWAY_API_KEY"}}
	azureCred := func(id string, client string, vaults ...string) store.Credential {
		c := cred(id, Azure().ForRegions(vaults), []string{"AZURE_CLIENT_SECRET"}, "scro-"+id)
		c.Azure = &store.AzureIdentity{TenantID: "11111111-2222-3333-4444-555555555555", ClientID: client}
		return c
	}
	azureOne := azureCred("azure-k3n9x2ab", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "my-vault")
	azureTwo := azureCred("azure-x8k2m4pq", "ffffffff-bbbb-cccc-dddd-eeeeeeeeeeee")
	fields := store.Credential{ID: "custom-k3n9x2ab", Allow: []allowlist.Rule{rule("api.example.com", anyMethod, "/**")}, Deny: []allowlist.Rule{},
		Inject: []store.Injection{{Host: "api.example.com", Scheme: store.SchemeFields, Place: []store.Placement{
			{In: store.PlaceHeader, Name: "X-Client-Id", Value: "{client_id}"}, {In: store.PlaceHeader, Name: "X-App-Key", Value: "{app_key}"}}}},
		Fields: []store.Field{{Name: "client_id", Kind: store.FieldIdentifier, Value: "abc.access", Env: "EXAMPLE_CLIENT_ID"},
			{Name: "app_key", Kind: store.FieldSecret, Env: "EXAMPLE_APP_KEY"}},
		Env: []string{"EXAMPLE_APP_KEY", "EXAMPLE_CLIENT_ID"}, Placeholder: "scro-custom-k3n9x2ab"}
	cases := []setupLinesCase{
		{Name: "a credential with fields: an identifier's own value beside a placeholder", CAHash: "a1b2c3d4", NoProxy: servedNoProxy, Credentials: []store.Credential{fields}},
		{Name: "a credential with fields and no placeholder names", CAHash: "a1b2c3d4", NoProxy: servedNoProxy, Credentials: []store.Credential{{ID: "custom-x8k2m4pq", Allow: fields.Allow, Deny: fields.Deny,
			Inject: []store.Injection{{Host: "api.example.com", Scheme: store.SchemeFields, Place: []store.Placement{{In: store.PlaceHeader, Name: "X-App-Key", Value: "{app_key}"}}}},
			Fields: []store.Field{{Name: "app_key", Kind: store.FieldSecret}}, Placeholder: "scro-custom-x8k2m4pq"}}},
		{Name: "GitHub and OpenAI", CAHash: "a1b2c3d4", NoProxy: servedNoProxy, Credentials: []store.Credential{
			cred("github-k3n9x2ab", GitHub(), []string{"GH_TOKEN"}, "scro-github-k3n9x2ab"),
			cred("openai-x8k2m4pq", OpenAI(), []string{"OPENAI_API_KEY"}, "scro-openai-x8k2m4pq"),
		}},
		{Name: "TypeSafe for a token that had none, no CA hash", NoProxy: servedNoProxy, Credentials: []store.Credential{
			cred("typesafe-k3n9x2ab", TypeSafe(), []string{"TYPESAFE_API_KEY"}, "scro-typesafe-k3n9x2ab"),
		}},
		{Name: "AWS in two regions with S3, and one region", CAHash: "a1b2c3d4", NoProxy: servedNoProxy, Credentials: []store.Credential{
			cred("aws-k3n9x2ab", awsTwo, []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"}, "scro-aws-k3n9x2ab"),
			cred("aws-x8k2m4pq", awsOne, []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"}, "scro-aws-x8k2m4pq"),
		}},
		{Name: "AWS in one region", CAHash: "a1b2c3d4", NoProxy: servedNoProxy, Credentials: []store.Credential{
			cred("aws-x8k2m4pq", awsOne, []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"}, "scro-aws-x8k2m4pq"),
		}},
		{Name: "Cloudflare R2", CAHash: "a1b2c3d4", NoProxy: servedNoProxy, Credentials: []store.Credential{
			cred("cloudflare-r2-k3n9x2ab", r2, []string{"R2_ACCESS_KEY_ID", "R2_SECRET_ACCESS_KEY"}, "scro-cloudflare-r2-k3n9x2ab"),
		}},
		{Name: "an IPv4 host, no placeholder names, placeholders stored before placeholders", CAHash: "a1b2c3d4", NoProxy: servedNoProxy, Credentials: []store.Credential{
			custom,
			cred("huggingface", HuggingFace(), []string{"HF_TOKEN"}, ""),
			gatewayEU,
		}},
		{Name: "names the setup lines leave out, and a name twice", CAHash: "a1b2c3d4", NoProxy: servedNoProxy, Credentials: []store.Credential{
			cred("openai-x8k2m4pq", OpenAI(), []string{"OPENAI_API_KEY", "PATH", "https_proxy"}, "scro-openai-x8k2m4pq"),
			cred("openai-k3n9x2ab", OpenAI(), []string{"OPENAI_API_KEY", "git_ssl_no_verify"}, "scro-openai-k3n9x2ab"),
		}},
		// Both Railway presets name the one host, so a project token's lines
		// are the presets' shared lines once, then its own placeholder.
		{Name: "a Railway project token", CAHash: "a1b2c3d4", NoProxy: servedNoProxy, Credentials: []store.Credential{
			cred("railway-project-k3n9x2ab", RailwayProject(), []string{"RAILWAY_TOKEN"}, "scro-railway-project-k3n9x2ab"),
		}},
		{Name: "Azure", CAHash: "a1b2c3d4", NoProxy: servedNoProxy, Credentials: []store.Credential{azureOne}},
		{Name: "two Azure service principals of one tenant", CAHash: "a1b2c3d4", NoProxy: servedNoProxy, Credentials: []store.Credential{azureOne, azureTwo}},
		{Name: "PyPI ask-only preset", CAHash: "a1b2c3d4", NoProxy: servedNoProxy, Credentials: []store.Credential{
			cred("pypi-k3n9x2ab", PyPI(), []string{"TWINE_PASSWORD", "UV_PUBLISH_TOKEN"}, "scro-pypi-k3n9x2ab"),
		}},
		{Name: "no credentials", CAHash: "a1b2c3d4", NoProxy: servedNoProxy, Credentials: []store.Credential{}},
	}
	for i := range cases {
		cases[i].Lines = SetupLines(cases[i].Credentials, cases[i].CAHash, cases[i].NoProxy)
	}
	return setupLinesFile{
		Comment: "Test vectors for the setup lines after HTTPS_PROXY (presets.SetupLines, assets/dotenv.js setupLinesFor): per case, the token's credentials " +
			"as stored, in its list's order, the proxy CA's subject hash (\"\" for none) and GET /v1/status's no_proxy, with presets as GET /v1/presets serves " +
			"them. Generated by internal/presets/setuplines_test.go; the vault page must print the same lines.",
		Presets: ps,
		Cases:   cases,
	}
}

// TestSetupLinesVectors pins SetupLines to docs/testdata/setup_lines.json
// and checks what every case's lines are: each an exact CA line, the
// NO_PROXY pair, a comment, or one assignment in SetupLineShape.
func TestSetupLinesVectors(t *testing.T) {
	want := buildSetupLinesFile()
	wantRaw, err := json.MarshalIndent(want, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if *update {
		if err := os.WriteFile(setupLinesPath, append(wantRaw, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(setupLinesPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(raw)) != string(wantRaw) {
		t.Fatal("docs/testdata/setup_lines.json is stale; regenerate it with -update")
	}
	noProxy := regexp.MustCompile(`^export NO_PROXY=[0-9a-z.:/,-]+$`)
	for _, c := range want.Cases {
		ca := CALines(c.CAHash)
		for i, l := range c.Lines {
			switch {
			case i < len(ca):
				if l != ca[i] {
					t.Errorf("%s: line %d is %q, want the CA line %q", c.Name, i, l, ca[i])
				}
			case noProxy.MatchString(l), l == `export no_proxy="$NO_PROXY"`, strings.HasPrefix(l, "# "), SetupLineShape.MatchString(l):
			default:
				t.Errorf("%s: line %q is in no setup line shape", c.Name, l)
			}
		}
	}
	lines := func(name string) []string {
		i := slices.IndexFunc(want.Cases, func(c setupLinesCase) bool { return c.Name == name })
		return want.Cases[i].Lines
	}
	refused := lines("names the setup lines leave out, and a name twice")
	if n := slices.IndexFunc(refused, func(l string) bool {
		return strings.Contains(strings.ToUpper(l), "PATH=") || strings.Contains(strings.ToUpper(l), "HTTPS_PROXY=") || strings.Contains(strings.ToUpper(l), "NO_VERIFY")
	}); n >= 0 {
		t.Errorf("a refused or reserved name got a line: %q", refused[n])
	}
	if !slices.Contains(refused, "export OPENAI_API_KEY=scro-openai-x8k2m4pq") || slices.Contains(refused, "export OPENAI_API_KEY=scro-openai-k3n9x2ab") {
		t.Errorf("the first credential of a name does not win: %q", refused)
	}
	old := lines("an IPv4 host, no placeholder names, placeholders stored before placeholders")
	for _, want := range []string{"# nas has no placeholder names: add them with Edit placeholders under Credentials", "export HF_TOKEN=hf_scro", "export PYDANTIC_AI_GATEWAY_API_KEY=pylf_v1_eu_scro"} {
		if !slices.Contains(old, want) {
			t.Errorf("no line %q in %q", want, old)
		}
	}
	if slices.ContainsFunc(old, func(l string) bool {
		return strings.HasPrefix(l, "export NO_PROXY=") && strings.Contains(l, "10.0.0.0/8")
	}) {
		t.Errorf("NO_PROXY keeps the prefix of a credential's IPv4 host: %q", old)
	}
	if aws := lines("AWS in two regions with S3, and one region"); !slices.ContainsFunc(aws, func(l string) bool { return strings.HasPrefix(l, "# AWS: these credentials name several regions") }) ||
		slices.ContainsFunc(aws, func(l string) bool { return strings.HasPrefix(l, "export AWS_REGION=") }) {
		t.Errorf("two regions: %q", aws)
	}
	if aws := lines("AWS in one region"); !slices.Contains(aws, "export AWS_REGION=eu-west-1") {
		t.Errorf("one region: %q", aws)
	}
	if rw := lines("a Railway project token"); !slices.Equal(rw[len(rw)-3:], []string{"export RAILWAY_NO_TELEMETRY=1", "export RAILWAY_HTTP_TIMEOUT=300", "export RAILWAY_TOKEN=scro-railway-project-k3n9x2ab"}) ||
		slices.ContainsFunc(rw, func(l string) bool { return strings.HasPrefix(l, "export RAILWAY_API_TOKEN=") }) {
		t.Errorf("Railway: %q", rw)
	}
}

func TestNoProxyReleaseAssetsOverlap(t *testing.T) {
	t.Parallel()
	served := []string{"localhost", "::1", "10.0.0.0/8", ReleaseAssetsHost}
	for _, nonOverlapping := range []string{
		"github.com",
		"api.github.com",
		"uploads.github.com",
		"objects.githubusercontent.com",
		"githubusercontent.com",
		"evilrelease-assets.githubusercontent.com",
	} {
		if OverlapsReleaseAssetsHost(nonOverlapping) {
			t.Errorf("OverlapsReleaseAssetsHost(%q) = true, want false", nonOverlapping)
		}
		got := NoProxyEntries(served, []string{nonOverlapping})
		if !slices.Contains(got, ReleaseAssetsHost) {
			t.Errorf("NoProxyEntries(%q) = %v, want %s kept", nonOverlapping, got, ReleaseAssetsHost)
		}
	}
	for _, overlapping := range []string{
		ReleaseAssetsHost,
		ReleaseAssetsHost + ":443",
		ReleaseAssetsHost + ":8443",
		ReleaseAssetsHost + ".",
		strings.ToUpper(ReleaseAssetsHost),
		"sub." + ReleaseAssetsHost,
		"a.b." + ReleaseAssetsHost + ":8443",
	} {
		if !OverlapsReleaseAssetsHost(overlapping) {
			t.Errorf("OverlapsReleaseAssetsHost(%q) = false, want true", overlapping)
		}
		got := NoProxyEntries(served, []string{overlapping})
		if slices.Contains(got, ReleaseAssetsHost) {
			t.Errorf("NoProxyEntries(%q) = %v, want %s omitted", overlapping, got, ReleaseAssetsHost)
		}
	}
	for _, p := range All() {
		for _, r := range slices.Concat(p.Allow, p.Deny) {
			if OverlapsReleaseAssetsHost(r.Host) {
				t.Errorf("built-in preset %s rule host %q overlaps %s", p.Name, r.Host, ReleaseAssetsHost)
			}
		}
		for _, in := range p.Inject {
			if OverlapsReleaseAssetsHost(in.Host) {
				t.Errorf("built-in preset %s inject host %q overlaps %s", p.Name, in.Host, ReleaseAssetsHost)
			}
		}
	}
}

func TestGatePicksAllowlist(t *testing.T) {
	t.Parallel()
	for _, gate := range []string{"github", "aws"} {
		if !GatePicks(store.Credential{Gate: gate}, store.Credential{Gate: gate}) {
			t.Errorf("GatePicks(%q, %q) = false, want true", gate, gate)
		}
	}
	for _, gate := range []string{"", "cloudflare", "gcp", "googleworkspace", "azure", "railway", "fly", "slack", "hetzner", "polar", "llm", "mcp", "pg", "route", "future"} {
		if GatePicks(store.Credential{Gate: gate}, store.Credential{Gate: gate}) {
			t.Errorf("GatePicks(%q, %q) = true, want false", gate, gate)
		}
	}
	if GatePicks(store.Credential{Gate: "github"}, store.Credential{Gate: "aws"}) {
		t.Error("GatePicks(github, aws) = true, want false")
	}
}

func TestSupportsJWTPlaceholder(t *testing.T) {
	t.Parallel()
	for _, incompatible := range []string{"aws", "cloudflare-r2", "slack", "slack-user", "mcp", "mcp-oauth", "pydantic-ai-gateway", "", "no-such-preset"} {
		if SupportsJWTPlaceholder(incompatible) {
			t.Errorf("SupportsJWTPlaceholder(%q) = true, want false", incompatible)
		}
	}
	for _, compatible := range []string{"openai", "anthropic", "gemini", "github", "cloudflare", "gcp", "azure", "railway", "fly", "hetzner-cloud", Custom} {
		if !SupportsJWTPlaceholder(compatible) {
			t.Errorf("SupportsJWTPlaceholder(%q) = false, want true", compatible)
		}
	}
	for _, p := range All() {
		if p.PlaceholderFormat != "" {
			t.Errorf("built-in preset %q has non-empty default PlaceholderFormat %q", p.Name, p.PlaceholderFormat)
		}
	}
}

func TestSetupLinesJWTPlaceholder(t *testing.T) {
	t.Parallel()
	jwtPlaceholder, err := store.FormatJWTPlaceholder("scro-openai.prod")
	if err != nil {
		t.Fatalf("FormatJWTPlaceholder: %v", err)
	}
	c := cred("openai.prod", OpenAI(), []string{"OPENAI_API_KEY"}, jwtPlaceholder)
	lines := SetupLines([]store.Credential{c}, "", nil)
	want := "export OPENAI_API_KEY=" + jwtPlaceholder
	if !slices.Contains(lines, want) {
		t.Fatalf("setup lines %q missing %q", lines, want)
	}
}
