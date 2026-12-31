package admin

import (
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// TestGateRules checks the three refusals of C4 over two gates, which the
// built-in presets do not have yet.
// An account's R2 S3 hosts, of the default and the eu jurisdiction.
const (
	r2Host   = "023e105f4ecef8ad9ca31a8372d0c353.r2.cloudflarestorage.com"
	r2EUHost = "023e105f4ecef8ad9ca31a8372d0c353.eu.r2.cloudflarestorage.com"
)

func TestGateRules(t *testing.T) {
	t.Parallel()
	g := gateRules{
		hosts: map[string]string{"api.github.com:443": "github", "github.com:443": "github", "sts.amazonaws.com:443": "aws"},
		gates: []string{"aws", "github"},
	}
	allow := func(hosts ...string) []allowlist.Rule {
		var out []allowlist.Rule
		for _, h := range hosts {
			out = append(out, allowlist.Rule{Host: h, Methods: []string{"GET"}, Path: "/**"})
		}
		return out
	}
	for name, tc := range map[string]struct {
		allow []allowlist.Rule
		gate  string
		err   string
	}{
		"preset host, its gate":           {allow("api.github.com", "github.com"), "github", ""},
		"preset host, port spelled out":   {allow("api.github.com:443"), "", "must carry gate github"},
		"preset host, no gate":            {allow("example.com", "github.com"), "", "allow rules name github.com:443, a host of a preset with gate github, so the credential must carry gate github"},
		"preset host, another gate":       {allow("github.com"), "aws", "must carry gate github"},
		"other host, no gate":             {allow("api.example.com"), "", ""},
		"other host, a known gate":        {allow("ghe.example.com"), "github", ""},
		"unknown gate":                    {allow("api.example.com"), "gitlab", "gate gitlab is not a gate the proxy process knows; the gates are aws, github"},
		"gate not an id":                  {allow("api.example.com"), "Git-Hub", "gate must be empty or 1 to 32"},
		"hosts of two gates":              {allow("api.github.com", "sts.amazonaws.com"), "github", "allow rules name api.github.com:443, a host of a preset with gate github, and sts.amazonaws.com:443, one with gate aws"},
		"hosts of two gates, no gate":     {allow("sts.amazonaws.com", "github.com"), "", "and github.com:443, one with gate github"},
		"one gated host and an other one": {allow("api.github.com", "api.openai.com"), "github", ""},
		"table host, gate aws":            {allow("bedrock-runtime.us-east-1.amazonaws.com", "iam.amazonaws.com"), "aws", ""},
		"table host, no gate":             {allow("bedrock-runtime.us-east-1.amazonaws.com"), "", "allow rules name bedrock-runtime.us-east-1.amazonaws.com:443, a host of the sigv4 host table, whose credentials carry gate aws, so the credential must carry gate aws"},
		"table host, gate github":         {allow("my-bucket.s3.eu-west-1.amazonaws.com"), "github", "must carry gate aws"},
		"table host and a GitHub host":    {allow("ssm.us-east-1.amazonaws.com", "github.com"), "aws", "and github.com:443, one with gate github"},
		"FIPS host, no gate":              {allow("bedrock-runtime-fips.us-east-1.amazonaws.com"), "", ""},
	} {
		err := g.check(tc.allow, tc.gate)
		if tc.err == "" {
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.err) {
			t.Errorf("%s: err %v, want %q", name, err, tc.err)
		}
	}
}

// TestPresetGates pins the gate rules the built-in presets, the sigv4 host
// table, the Google and the Azure host table give: the GitHub preset's three hosts carry
// gate github, a sigv4 table host carries gate aws, a Google table host and
// Google's token host carry gate gcp, the two Google Workspace hosts carry
// gate googleworkspace, an Azure table host and Entra's token host carry gate
// azure, api.cloudflare.com carries gate
// cloudflare, backboard.railway.com carries gate railway, Fly.io's four
// hosts carry gate fly, Slack's two carry gate slack, api.polar.sh carries gate polar, and those are the gates. The preset aws's two global hosts are its only hosts that are not
// templates.
func TestPresetGates(t *testing.T) {
	t.Parallel()
	if strings.Join(presetGates.gates, ",") != "aws,azure,cloudflare,fly,gcp,github,googleworkspace,hetzner,llm,mcp,polar,railway,slack,ssbroker" || len(presetGates.hosts) != 29 {
		t.Fatalf("presetGates = %+v", presetGates)
	}
	for h, want := range map[string]string{
		"api.github.com:443": "github", "uploads.github.com:443": "github", "github.com:443": "github",
		"iam.amazonaws.com:443": "aws", "sts.eu-west-1.amazonaws.com:443": "aws", "bedrock-runtime.us-east-1.amazonaws.com:443": "aws",
		"aiplatform.googleapis.com:443": "gcp", "europe-west4-aiplatform.googleapis.com:443": "gcp", "oauth2.googleapis.com:443": "gcp",
		"speech.googleapis.com:443": "gcp", "us-speech.googleapis.com:443": "gcp", "eu-speech.googleapis.com:443": "gcp", "us-central1-speech.googleapis.com:443": "gcp",
		"gmail.googleapis.com:443": "googleworkspace", "www.googleapis.com:443": "googleworkspace",
		"management.azure.com:443": "azure", "my-vault.vault.azure.net:443": "azure", "login.microsoftonline.com:443": "azure", "graph.microsoft.com:443": "",
		"api.cloudflare.com:443": "cloudflare", "backboard.railway.com:443": "railway",
		"api.fly.io:443": "fly", "api.machines.dev:443": "fly", "registry.fly.io:443": "fly", "fly.io:443": "fly",
		"api.hetzner.cloud:443": "hetzner",
		"api.polar.sh:443":      "polar", "sandbox-api.polar.sh:443": "",
		"slack.com:443": "slack", "files.slack.com:443": "slack", "www.slack.com:443": "",
		"mcp.cloudflare.com:443": "", "mcp.railway.com:443": "", "mcp.fly.io:443": "", "api.githubcopilot.com:443": "",
		r2Host + ":443": "cloudflare", r2EUHost + ":443": "cloudflare",
		"my-bucket.s3.amazonaws.com:443": "aws", "iam.amazonaws.com:8443": "", "bedrock-runtime.us-east-1.api.aws:443": "", "api.openai.com:443": "",
	} {
		if gate, _ := presetGates.gateOf(h); gate != want {
			t.Errorf("%s gate = %q, want %q", h, gate, want)
		}
	}
}

// TestCheckAzure checks that azure_oauth, the Azure host table and the gate
// azure go together.
func TestCheckAzure(t *testing.T) {
	t.Parallel()
	inj := func(host string, scheme store.Scheme) store.Injection {
		return store.Injection{Host: host, Scheme: scheme}
	}
	arm := inj("management.azure.com", store.SchemeAzureOAuth)
	for name, tc := range map[string]struct {
		inject []store.Injection
		gate   string
		err    string
	}{
		"the preset's hosts":    {[]store.Injection{arm, inj("my-vault.vault.azure.net", store.SchemeAzureOAuth), inj("login.microsoftonline.com", store.SchemeAzureOAuth)}, "azure", ""},
		"another service":       {[]store.Injection{inj("api.example.com", store.SchemeBearer)}, "", ""},
		"bearer on a vault":     {[]store.Injection{inj("my-vault.vault.azure.net", store.SchemeBearer)}, "azure", "must be azure_oauth"},
		"on Microsoft Graph":    {[]store.Injection{arm, inj("graph.microsoft.com", store.SchemeAzureOAuth)}, "azure", "only on a host of the Azure host table"},
		"beside another scheme": {[]store.Injection{arm, inj("api.example.com", store.SchemeBearer)}, "azure", "must be azure_oauth"},
		"gate azure elsewhere":  {[]store.Injection{inj("api.example.com", store.SchemeBearer)}, "azure", "must attach with azure_oauth"},
	} {
		err := checkAzure(tc.inject, tc.gate)
		if tc.err == "" && err != nil || tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)) {
			t.Errorf("%s: err %v, want %q", name, err, tc.err)
		}
	}
}

// TestCheckSigV4 checks the injection rules of docs/design/aws-proxy.md §6.
func TestCheckSigV4(t *testing.T) {
	t.Parallel()
	inj := func(pairs ...string) []store.Injection {
		var out []store.Injection
		for i := 0; i < len(pairs); i += 2 {
			out = append(out, store.Injection{Host: pairs[i], Scheme: store.Scheme(pairs[i+1])})
		}
		return out
	}
	for name, tc := range map[string]struct {
		inject []store.Injection
		gate   string
		err    string
	}{
		"sigv4 on table hosts":       {inj("bedrock-runtime.us-east-1.amazonaws.com", "sigv4", "iam.amazonaws.com:443", "sigv4"), "aws", ""},
		"no sigv4, no table host":    {inj("api.openai.com", "bearer"), "", ""},
		"bearer on a table host":     {inj("bedrock-runtime.us-east-1.amazonaws.com", "bearer"), "aws", "its injection must be sigv4"},
		"header on an S3 host":       {inj("s3.amazonaws.com", "header"), "aws", "its injection must be sigv4"},
		"sigv4 on R2 hosts":          {inj(r2Host, "sigv4", r2EUHost, "sigv4"), "cloudflare", ""},
		"bearer on an R2 host":       {inj(r2Host, "bearer"), "cloudflare", "its injection must be sigv4"},
		"an R2 host with gate aws":   {inj(r2Host, "sigv4"), "aws", "an R2 S3 host takes gate cloudflare"},
		"an R2 host with no gate":    {inj(r2Host, "sigv4"), "", "an R2 S3 host takes gate cloudflare"},
		"R2 and api.cloudflare.com":  {inj(r2Host, "sigv4", "api.cloudflare.com", "bearer"), "cloudflare", "must be sigv4"},
		"an R2 bucket's own host":    {inj("uploads."+r2Host, "sigv4"), "cloudflare", "only on a host of the sigv4 host table"},
		"sigv4 off the table":        {inj("bedrock-runtime-fips.us-east-1.amazonaws.com", "sigv4"), "aws", "only on a host of the sigv4 host table"},
		"sigv4 on another port":      {inj("iam.amazonaws.com:8443", "sigv4"), "aws", "only on a host of the sigv4 host table"},
		"sigv4 on a gate's host":     {inj("api.github.com", "sigv4"), "github", "only on a host of the sigv4 host table"},
		"gate aws without sigv4":     {inj("api.example.com", "bearer"), "aws", "must sign with sigv4"},
		"gate aws without any":       {nil, "aws", "must sign with sigv4"},
		"sigv4 and bearer elsewhere": {inj("iam.amazonaws.com", "sigv4", "api.openai.com", "bearer"), "aws", "must be sigv4"},
	} {
		err := checkSigV4(tc.inject, tc.gate)
		if tc.err == "" {
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.err) {
			t.Errorf("%s: err %v, want %q", name, err, tc.err)
		}
	}
}

func TestCheckLlmGate(t *testing.T) {
	t.Parallel()
	allow := func(hosts ...string) []allowlist.Rule {
		var out []allowlist.Rule
		for _, h := range hosts {
			out = append(out, allowlist.Rule{Host: h, Methods: []string{"*"}, Path: "/**"})
		}
		return out
	}
	inj := func(host string, scheme store.Scheme, name string) []store.Injection {
		return []store.Injection{{Host: host, Scheme: scheme, Name: name}}
	}
	for name, tc := range map[string]struct {
		allow  []allowlist.Rule
		ask    []allowlist.Rule
		inject []store.Injection
		gate   string
		err    string
	}{
		"openai single host":          {allow: allow("api.openai.com"), inject: inj("api.openai.com", store.SchemeBearer, ""), gate: "llm"},
		"anthropic single host":       {allow: allow("api.anthropic.com"), inject: inj("api.anthropic.com", store.SchemeHeader, "x-api-key"), gate: "llm"},
		"gemini single host":          {allow: allow("generativelanguage.googleapis.com"), inject: inj("generativelanguage.googleapis.com", store.SchemeHeader, "x-goog-api-key"), gate: "llm"},
		"openrouter single host":      {allow: allow("openrouter.ai"), inject: inj("openrouter.ai", store.SchemeBearer, ""), gate: "llm"},
		"openai explicit port 443":    {allow: allow("api.openai.com:443"), inject: inj("api.openai.com", store.SchemeBearer, ""), gate: "llm"},
		"non-tier1 host rejected":     {allow: allow("api.groq.com"), inject: inj("api.groq.com", store.SchemeBearer, ""), gate: "llm", err: "Tier-1 hosts only"},
		"custom host rejected":        {allow: allow("llm.example.com"), inject: inj("llm.example.com", store.SchemeBearer, ""), gate: "llm", err: "Tier-1 hosts only"},
		"wrong port rejected":         {allow: allow("api.openai.com:8443"), inject: inj("api.openai.com:8443", store.SchemeBearer, ""), gate: "llm", err: "Tier-1 hosts only"},
		"mixing two tier1 providers":  {allow: allow("api.openai.com", "api.anthropic.com"), inject: []store.Injection{{Host: "api.openai.com", Scheme: store.SchemeBearer}, {Host: "api.anthropic.com", Scheme: store.SchemeHeader, Name: "x-api-key"}}, gate: "llm", err: "single Tier-1 provider"},
		"mixing tier1 with non-tier1": {allow: allow("api.openai.com", "api.groq.com"), inject: []store.Injection{{Host: "api.openai.com", Scheme: store.SchemeBearer}, {Host: "api.groq.com", Scheme: store.SchemeBearer}}, gate: "llm", err: "Tier-1 hosts only"},
		"ask rule mixing provider":    {allow: allow("api.openai.com"), ask: allow("openrouter.ai"), inject: []store.Injection{{Host: "api.openai.com", Scheme: store.SchemeBearer}, {Host: "openrouter.ai", Scheme: store.SchemeBearer}}, gate: "llm", err: "single Tier-1 provider"},
		"ungated openai unchanged":    {allow: allow("api.openai.com"), inject: inj("api.openai.com", store.SchemeBearer, ""), gate: ""},
	} {
		err := checkRules(tc.allow, tc.ask, []allowlist.Rule{}, tc.inject, tc.gate)
		if tc.err == "" {
			if err != nil {
				t.Errorf("%s: unexpected err: %v", name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.err) {
			t.Errorf("%s: err %v, want %q", name, err, tc.err)
		}
	}
}

func TestCheckMCPGateAndSchemes(t *testing.T) {
	t.Parallel()
	allow := func(host string) []allowlist.Rule {
		return []allowlist.Rule{{Host: host, Methods: []string{"*"}, Path: "/**"}}
	}
	for _, host := range []string{"mcp.example.com", "mcp.cloudflare.com", "mcp.railway.com", "mcp.fly.io", "api.githubcopilot.com"} {
		for _, scheme := range []store.Scheme{store.SchemeBearer, store.SchemeHeader, store.SchemeBasic, store.SchemeToken} {
			inj := store.Injection{Host: host, Scheme: scheme}
			if scheme == store.SchemeHeader {
				inj.Name = "X-API-Key"
			} else if scheme == store.SchemeBasic {
				inj.Name = "user"
			}
			if err := checkRules(allow(host), nil, []allowlist.Rule{}, []store.Injection{inj}, "mcp"); err != nil {
				t.Errorf("host=%s scheme=%s: unexpected err: %v", host, scheme, err)
			}
		}
	}
	if err := checkRules(allow("api.github.com"), nil, []allowlist.Rule{}, []store.Injection{{Host: "api.github.com", Scheme: store.SchemeBearer}}, "mcp"); err == nil {
		t.Fatal("expected refusal for presets.GatedHosts() host api.github.com with gate mcp")
	}
	if err := checkRules(allow("mcp.example.com"), nil, []allowlist.Rule{}, []store.Injection{{Host: "mcp.example.com", Scheme: store.SchemeFlyV1}}, "mcp"); err == nil {
		t.Fatal("expected refusal for flyv1 scheme with gate mcp")
	}
}

func TestCheckInjectionNameKeyScheme(t *testing.T) {
	t.Parallel()
	if err := checkInjectionName(store.Injection{Host: "fal.run", Scheme: store.SchemeKey}); err != nil {
		t.Fatalf("empty name for key scheme refused: %v", err)
	}
	if err := checkInjectionName(store.Injection{Host: "fal.run", Scheme: store.SchemeKey, Name: "extra"}); err == nil {
		t.Fatal("non-empty name for key scheme accepted")
	}
}

func TestCheckGoogleSearchConsoleRules(t *testing.T) {
	t.Parallel()
	scAllow := []allowlist.Rule{
		{Host: "searchconsole.googleapis.com", Methods: []string{"GET"}, Path: "/webmasters/v3/sites/**"},
		{Host: "oauth2.googleapis.com", Methods: []string{"POST"}, Path: "/token"},
	}
	scAsk := []allowlist.Rule{
		{Host: "searchconsole.googleapis.com", Methods: []string{"PUT", "DELETE"}, Path: "/webmasters/v3/sites/*"},
	}
	scInject := []store.Injection{
		{Host: "searchconsole.googleapis.com", Scheme: store.SchemeGoogleOAuth},
		{Host: "oauth2.googleapis.com", Scheme: store.SchemeGoogleOAuth},
	}
	if err := checkRules(scAllow, scAsk, []allowlist.Rule{}, scInject, ""); err != nil {
		t.Fatalf("valid google-search-console rules refused: %v", err)
	}
	// Mixing searchconsole.googleapis.com with gate gcp is refused.
	if err := checkRules(scAllow, nil, []allowlist.Rule{}, scInject, "gcp"); err == nil {
		t.Fatal("searchconsole.googleapis.com with gate gcp should be refused")
	}
	// Mixing searchconsole.googleapis.com with a GCP host is refused.
	mixedAllow := append(scAllow, allowlist.Rule{Host: "storage.googleapis.com", Methods: []string{"GET"}, Path: "/**"})
	mixedInject := append(scInject, store.Injection{Host: "storage.googleapis.com", Scheme: store.SchemeGoogleOAuth})
	if err := checkRules(mixedAllow, nil, []allowlist.Rule{}, mixedInject, "gcp"); err == nil {
		t.Fatal("mixing searchconsole.googleapis.com and storage.googleapis.com should be refused")
	}
	// Bearer on searchconsole.googleapis.com is refused.
	bearerInject := []store.Injection{
		{Host: "searchconsole.googleapis.com", Scheme: store.SchemeBearer},
		{Host: "oauth2.googleapis.com", Scheme: store.SchemeGoogleOAuth},
	}
	if err := checkRules(scAllow, nil, []allowlist.Rule{}, bearerInject, ""); err == nil {
		t.Fatal("bearer on searchconsole.googleapis.com should be refused")
	}
	// oauth2.googleapis.com alone without gate gcp is still refused.
	tokenOnlyAllow := []allowlist.Rule{{Host: "oauth2.googleapis.com", Methods: []string{"POST"}, Path: "/token"}}
	tokenOnlyInject := []store.Injection{{Host: "oauth2.googleapis.com", Scheme: store.SchemeGoogleOAuth}}
	if err := checkRules(tokenOnlyAllow, nil, []allowlist.Rule{}, tokenOnlyInject, ""); err == nil {
		t.Fatal("oauth2.googleapis.com alone without gate gcp should be refused")
	}
}

// TestCheckSSBroker checks that a credential with the gate ssbroker names one
// broker admin host, only admin routes and a bearer injection.
func TestCheckSSBroker(t *testing.T) {
	t.Parallel()
	const host = "broker-admin.example.com"
	get := func(host, path string) allowlist.Rule {
		return allowlist.Rule{Host: host, Methods: []string{"GET"}, Path: path}
	}
	bearer := func(host string) store.Injection { return store.Injection{Host: host, Scheme: store.SchemeBearer} }
	filled := presets.SSBroker().ForRegions([]string{host})
	for name, tc := range map[string]struct {
		allow  []allowlist.Rule
		deny   []allowlist.Rule
		inject []store.Injection
		err    string
	}{
		"the preset":       {filled.Allow, filled.Deny, filled.Inject, ""},
		"no host filled":   {[]allowlist.Rule{get("10.1.2.3", "/v1/admin/audit")}, []allowlist.Rule{}, []store.Injection{bearer("10.1.2.3")}, "lowercase DNS name"},
		"a port":           {[]allowlist.Rule{get(host+":8443", "/v1/admin/audit")}, []allowlist.Rule{}, []store.Injection{bearer(host + ":8443")}, "lowercase DNS name"},
		"two hosts":        {[]allowlist.Rule{get(host, "/v1/admin/audit"), get("b.example.com", "/v1/admin/audit")}, []allowlist.Rule{}, []store.Injection{bearer(host), bearer("b.example.com")}, "one host per credential"},
		"a data route":     {[]allowlist.Rule{get(host, "/v1/send")}, []allowlist.Rule{}, []store.Injection{bearer(host)}, "under /v1/admin/ only"},
		"another scheme":   {[]allowlist.Rule{get(host, "/v1/admin/audit")}, []allowlist.Rule{}, []store.Injection{{Host: host, Scheme: store.SchemeToken}}, "bearer injection only"},
		"another service":  {[]allowlist.Rule{get("api.github.com", "/v1/admin/audit")}, []allowlist.Rule{}, []store.Injection{bearer("api.github.com")}, "must carry gate github"},
		"a deny elsewhere": {[]allowlist.Rule{get(host, "/v1/admin/audit")}, []allowlist.Rule{get("b.example.com", "/v1/admin/x")}, []store.Injection{bearer(host)}, "one host per credential"},
	} {
		err := checkRules(tc.allow, nil, tc.deny, tc.inject, "ssbroker")
		if tc.err == "" && err != nil || tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)) {
			t.Errorf("%s: checkRules = %v, want %q", name, err, tc.err)
		}
	}
}
