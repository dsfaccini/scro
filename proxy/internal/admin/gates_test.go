package admin

import (
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// TestGateRules checks the three refusals of C4 over two gates, which the
// built-in presets do not have yet.
func TestGateRules(t *testing.T) {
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
// table and the Google host table give: the GitHub preset's three hosts carry
// gate github, a sigv4 table host carries gate aws, a Google table host and
// Google's token host carry gate gcp, api.cloudflare.com carries gate
// cloudflare, backboard.railway.com carries gate railway, Fly.io's four
// hosts carry gate fly, and those are the gates. The preset aws's two global hosts are its only hosts that are not
// templates.
func TestPresetGates(t *testing.T) {
	if strings.Join(presetGates.gates, ",") != "aws,cloudflare,fly,gcp,github,hetzner,mcp,railway" || len(presetGates.hosts) != 19 {
		t.Fatalf("presetGates = %+v", presetGates)
	}
	for h, want := range map[string]string{
		"api.github.com:443": "github", "uploads.github.com:443": "github", "github.com:443": "github",
		"iam.amazonaws.com:443": "aws", "sts.eu-west-1.amazonaws.com:443": "aws", "bedrock-runtime.us-east-1.amazonaws.com:443": "aws",
		"aiplatform.googleapis.com:443": "gcp", "europe-west4-aiplatform.googleapis.com:443": "gcp", "oauth2.googleapis.com:443": "gcp",
		"api.cloudflare.com:443": "cloudflare", "backboard.railway.com:443": "railway",
		"api.fly.io:443": "fly", "api.machines.dev:443": "fly", "registry.fly.io:443": "fly", "fly.io:443": "fly",
		"api.hetzner.cloud:443":  "hetzner",
		"mcp.cloudflare.com:443": "", "mcp.railway.com:443": "", "mcp.fly.io:443": "", "api.githubcopilot.com:443": "",
		"my-bucket.s3.amazonaws.com:443": "aws", "iam.amazonaws.com:8443": "", "bedrock-runtime.us-east-1.api.aws:443": "", "api.openai.com:443": "",
	} {
		if gate, _ := presetGates.gateOf(h); gate != want {
			t.Errorf("%s gate = %q, want %q", h, gate, want)
		}
	}
}

// TestCheckSigV4 checks the injection rules of docs/design/aws-proxy.md §6.
func TestCheckSigV4(t *testing.T) {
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

func TestCheckMCPGateAndSchemes(t *testing.T) {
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
