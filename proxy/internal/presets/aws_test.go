package presets

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/sigv4"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// Regenerate with: go test ./internal/presets -run TestHostTemplateVectors -update
var update = flag.Bool("update", false, "rewrite docs/testdata/host_templates.json")

const hostTemplatesPath = "../../docs/testdata/host_templates.json"

// awsServices are the preset aws's services, the service models of the sigv4
// host table, in the order the vault page lists them.
var awsServices = []string{"bedrock-runtime", "bedrock", "iam", "sts", "secretsmanager", "ssm", "ec2", "servicequotas", "s3"}

// TestAWSHostTemplates: every host template holds params only as whole
// labels the preset names, each param's pattern is the sigv4 host table's,
// and every host a fill gives, for regions across the partition and a
// bucket, is a table host of the template's service model that signs for
// the region filled in, or us-east-1 for a host without a region. The
// global forms come only with us-east-1.
func TestAWSHostTemplates(t *testing.T) {
	p := AWS()
	if p.Name != "aws" || p.Gate != sigv4.Gate || p.PlaceholderValue() != DefaultPlaceholder {
		t.Fatalf("aws preset %q gate %q placeholder %q", p.Name, p.Gate, p.PlaceholderValue())
	}
	if len(p.HostParams) != 2 || p.HostParams[RegionParam] != sigv4.RegionPattern || p.HostParams[BucketParam] != sigv4.BucketPattern {
		t.Fatalf("host params = %v", p.HostParams)
	}
	var services []string
	for _, h := range p.hostTemplates() {
		for _, l := range strings.Split(h, ".") {
			if param, suffix := paramOf(l); strings.ContainsAny(l, "{}") && (p.HostParams[param] == "" || suffix != "") {
				t.Errorf("%s: label %q is not one host param the preset names", h, l)
			}
		}
		if s := templateService(h); !slices.Contains(services, s) {
			services = append(services, s)
		}
	}
	if !slices.Equal(services, awsServices) {
		t.Errorf("services = %v, want %v", services, awsServices)
	}
	for _, regions := range [][]string{{"us-east-1"}, {"eu-west-1"}, {"us-west-2", "ap-southeast-2", "il-central-1", "mx-central-1", "us-east-1"}} {
		values := map[string][]string{RegionParam: regions, BucketParam: {"my-bucket", "logs-2026"}}
		global := slices.Contains(regions, sigv4.GlobalRegion)
		n := 0
		for _, in := range p.Inject {
			for _, h := range p.fillHost(in.Host, values) {
				n++
				row, ok := sigv4.Lookup(h)
				if !ok {
					t.Errorf("%v: %s is not a host of the sigv4 host table", regions, h)
					continue
				}
				region := sigv4.GlobalRegion
				for _, r := range regions {
					if strings.Contains(h, "."+r+".") {
						region = r
					}
				}
				if row.Region != region || row.ServiceModel != templateService(in.Host) {
					t.Errorf("%v: %s signs %s for %s", regions, h, row.ServiceModel, row.Region)
				}
				if sigv4.ReservedBucket(h, "/") {
					t.Errorf("%v: %s names a reserved bucket", regions, h)
				}
			}
		}
		f := p.Fill(values, nil)
		for _, h := range []string{"s3.amazonaws.com", "my-bucket.s3.amazonaws.com"} {
			if got := slices.ContainsFunc(f.Inject, func(i store.Injection) bool { return i.Host == h }); got != global {
				t.Errorf("%v: %s filled = %v, want %v", regions, h, got, global)
			}
		}
		for _, in := range f.Inject {
			if in.Scheme != store.SchemeSigV4 || in.Name != "" {
				t.Errorf("%v: %s injects %+v", regions, in.Host, in)
			}
		}
		if want := 1 + len(regions)*(8+2) + map[bool]int{true: 3}[global]; n != want || len(f.Inject) != want {
			t.Errorf("%v: %d hosts, want %d: %v", regions, n, want, f.Inject)
		}
	}
}

// TestAWSFill pins the hosts of one region with no bucket, and the services
// filter.
func TestAWSFill(t *testing.T) {
	hosts := func(f Preset) string {
		var out []string
		for _, i := range f.Inject {
			out = append(out, i.Host)
		}
		return strings.Join(out, " ")
	}
	p := AWS()
	for _, tt := range []struct {
		values   map[string][]string
		services []string
		want     string
	}{
		{map[string][]string{RegionParam: {"eu-west-1"}}, nil, "bedrock-runtime.eu-west-1.amazonaws.com bedrock.eu-west-1.amazonaws.com iam.amazonaws.com sts.eu-west-1.amazonaws.com secretsmanager.eu-west-1.amazonaws.com ssm.eu-west-1.amazonaws.com ec2.eu-west-1.amazonaws.com servicequotas.eu-west-1.amazonaws.com s3.eu-west-1.amazonaws.com"},
		{map[string][]string{RegionParam: {"us-east-1"}}, []string{"s3"}, "s3.us-east-1.amazonaws.com s3.amazonaws.com"},
		{map[string][]string{RegionParam: {"us-east-1"}, BucketParam: {"bk1"}}, []string{"s3"}, "s3.us-east-1.amazonaws.com s3.amazonaws.com bk1.s3.us-east-1.amazonaws.com bk1.s3.amazonaws.com"},
		{map[string][]string{RegionParam: {"eu-west-1", "eu-central-1"}}, []string{"bedrock-runtime", "iam"}, "bedrock-runtime.eu-west-1.amazonaws.com bedrock-runtime.eu-central-1.amazonaws.com iam.amazonaws.com"},
		{map[string][]string{}, nil, "iam.amazonaws.com"},
	} {
		if got := hosts(p.Fill(tt.values, tt.services)); got != tt.want {
			t.Errorf("Fill(%v, %v) = %s, want %s", tt.values, tt.services, got, tt.want)
		}
	}
	f := p.Fill(map[string][]string{RegionParam: {"eu-west-1"}}, nil)
	if len(f.Deny) != 1 || f.Deny[0].Host != "bedrock-runtime.eu-west-1.amazonaws.com" || len(f.Allow) != 9 {
		t.Errorf("filled rules: allow %v deny %v", f.Allow, f.Deny)
	}
	if err := allowlist.ValidateRules(f.Allow); err != nil {
		t.Fatal(err)
	}
}

// TestAWSRules: Bedrock and S3 take any call, IAM, STS, Secrets Manager and
// SSM only POST /, and the bidirectional stream is denied, by model id or
// by an inference profile ARN with its '/' encoded (C40). A host the
// preset does not fill gets nothing.
func TestAWSRules(t *testing.T) {
	p := filled(AWS())
	checkCalls(t, p, true, []call{
		{"POST", "bedrock-runtime.eu-west-1.amazonaws.com", "/model/anthropic.claude-v2/converse"},
		{"GET", "bedrock.eu-west-1.amazonaws.com", "/foundation-models"},
		{"POST", "iam.amazonaws.com", "/"},
		{"POST", "sts.us-east-1.amazonaws.com", "/"},
		{"POST", "secretsmanager.eu-west-1.amazonaws.com", "/"},
		{"POST", "ssm.eu-west-1.amazonaws.com", "/"},
		{"POST", "ec2.eu-west-1.amazonaws.com", "/"},
		{"POST", "servicequotas.eu-west-1.amazonaws.com", "/"},
		{"GET", "s3.amazonaws.com", "/"},
		{"PUT", "s3.eu-west-1.amazonaws.com", "/my-bucket/a/b%20c.txt"},
		{"GET", "my-bucket.s3.eu-west-1.amazonaws.com", "/?list-type=2"},
		{"DELETE", "my-bucket.s3.amazonaws.com", "/key"},
	})
	checkCalls(t, p, false, []call{
		{"POST", "bedrock-runtime.eu-west-1.amazonaws.com", "/model/anthropic.claude-v2/invoke-with-bidirectional-stream"},
		{"GET", "iam.amazonaws.com", "/"},
		{"POST", "sts.us-east-1.amazonaws.com", "/x"},
		{"POST", "sts.amazonaws.com", "/"},
		{"GET", "ec2.eu-west-1.amazonaws.com", "/"},
		{"POST", "ec2.amazonaws.com", "/"},
		{"GET", "servicequotas.eu-west-1.amazonaws.com", "/"},
		{"POST", "servicequotas.amazonaws.com", "/"},
		{"GET", "other-bucket.s3.eu-west-1.amazonaws.com", "/"},
		{"GET", "s3.us-west-2.amazonaws.com", "/"},
	})
	// The proxy process lets a %2F through on the rest-json rows only.
	arn := "/model/arn%3Aaws%3Abedrock%3Aus-east-1%3A111122223333%3Aapplication-inference-profile%2Fabc/"
	for path, want := range map[string]bool{arn + "converse-stream": true, arn + "invoke-with-bidirectional-stream": false} {
		d := allowlist.Match(allowlist.Request{Method: "POST", Host: "bedrock-runtime.us-east-1.amazonaws.com", Path: path, EncodedSlash: true}, p.Allow, p.Deny)
		if d.Allowed != want {
			t.Errorf("POST %s allowed = %v: %s", path, d.Allowed, d.Reason)
		}
	}
}

// TestAWSParamValues: the regions and buckets a credential's hosts fill the
// templates with, in rule order; a host of no template binds nothing.
func TestAWSParamValues(t *testing.T) {
	p := AWS()
	allow := []allowlist.Rule{
		rule("IAM.amazonaws.com", post, "/"),
		rule("s3.amazonaws.com", anyMethod, "/**"),
		rule("ssm.eu-west-1.amazonaws.com:443", post, "/"),
		rule("logs.s3.us-east-1.amazonaws.com", anyMethod, "/**"),
		rule("bedrock-runtime.eu-west-1.amazonaws.com", anyMethod, "/**"),
		rule("bedrock-runtime.us-gov-west-1.amazonaws.com", anyMethod, "/**"),
		rule("ssm.eu-west-1.amazonaws.com:8443", post, "/"),
		rule("api.example.com", anyMethod, "/**"),
	}
	got := p.ParamValues(allow)
	if len(got) != 2 || !slices.Equal(got[RegionParam], []string{"eu-west-1", "us-east-1"}) || !slices.Equal(got[BucketParam], []string{"logs"}) {
		t.Errorf("ParamValues = %v", got)
	}
	if got := p.ParamValues(allow[:2]); len(got) != 0 {
		t.Errorf("global hosts bind %v", got)
	}
}

// TestAWSSetup: the region lines are filled with one region and left out
// with none or several, since one line cannot set two regions.
func TestAWSSetup(t *testing.T) {
	p := AWS()
	fixed := "export AWS_CA_BUNDLE=\"$SSL_CERT_FILE\"\nexport AWS_REQUEST_CHECKSUM_CALCULATION=when_required\nexport AWS_STS_REGIONAL_ENDPOINTS=regional"
	one := "export AWS_CA_BUNDLE=\"$SSL_CERT_FILE\"\nexport AWS_DEFAULT_REGION=eu-west-1\nexport AWS_REGION=eu-west-1\nexport AWS_REQUEST_CHECKSUM_CALCULATION=when_required\nexport AWS_STS_REGIONAL_ENDPOINTS=regional"
	for _, tt := range []struct {
		regions []string
		want    string
	}{{[]string{"eu-west-1"}, one}, {nil, fixed}, {[]string{"eu-west-1", "us-east-1"}, fixed}} {
		if got := strings.Join(p.SetupFor(map[string][]string{RegionParam: tt.regions}), "\n"); got != tt.want {
			t.Errorf("SetupFor(%v) =\n%s\nwant\n%s", tt.regions, got, tt.want)
		}
	}
	// A preset with no host template keeps its lines as they are.
	if got := GitHub().SetupFor(nil); !slices.Equal(got, GitHub().Setup) {
		t.Errorf("GitHub setup = %v", got)
	}
}

// hostTemplateFile is docs/testdata/host_templates.json: the preset aws as GET
// /v1/presets serves it, the reserved bucket suffixes, and fills, param
// values and setup lines the vault page's fillPreset, paramValues and
// presetSetup must give alike (internal/admin/dotenv.test.mjs).
type hostTemplateFile struct {
	Note                   string           `json:"note"`
	Preset                 hostTemplateView `json:"preset"`
	ReservedBucketSuffixes []string         `json:"reserved_bucket_suffixes"`
	Fills                  []fillCase       `json:"fills"`
	ParamValues            []paramCase      `json:"param_values"`
	Setup                  []setupCase      `json:"setup"`
	// GCP is the preset gcp, whose {l} starts a label before "-aiplatform".
	GCP gcpTemplates `json:"gcp"`
	// Azure is the preset azure, whose {v} is a whole label.
	Azure gcpTemplates `json:"azure"`
}

type gcpTemplates struct {
	Preset      hostTemplateView `json:"preset"`
	Fills       []fillCase       `json:"fills"`
	ParamValues []paramCase      `json:"param_values"`
}

type hostTemplateView struct {
	Name       string            `json:"name"`
	Allow      []allowlist.Rule  `json:"allow"`
	Deny       []allowlist.Rule  `json:"deny"`
	Inject     []store.Injection `json:"inject"`
	Setup      []string          `json:"setup"`
	HostParams map[string]string `json:"host_params"`
}

type fillCase struct {
	Values   map[string][]string `json:"values"`
	Services []string            `json:"services"`
	Allow    []allowlist.Rule    `json:"allow"`
	Deny     []allowlist.Rule    `json:"deny"`
	Inject   []store.Injection   `json:"inject"`
}

type paramCase struct {
	Hosts  []string            `json:"hosts"`
	Values map[string][]string `json:"values"`
}

type setupCase struct {
	Values map[string][]string `json:"values"`
	Lines  []string            `json:"lines"`
}

func buildHostTemplates() hostTemplateFile {
	p := AWS()
	f := hostTemplateFile{
		Note:                   "Generated by go test ./internal/presets -run TestHostTemplateVectors -update. The vault page's fillPreset, paramValues and presetSetup (internal/admin/assets/dotenv.js) must give these.",
		Preset:                 hostTemplateView{p.Name, p.Allow, p.Deny, p.Inject, p.Setup, p.HostParams},
		ReservedBucketSuffixes: sigv4.ReservedBucketSuffixes(),
	}
	for _, c := range []struct {
		values   map[string][]string
		services []string
	}{
		{map[string][]string{RegionParam: {"us-east-1"}}, nil},
		{map[string][]string{RegionParam: {"eu-west-1"}}, nil},
		{map[string][]string{RegionParam: {"eu-west-1", "us-east-1"}, BucketParam: {"my-bucket", "logs-2026"}}, nil},
		{map[string][]string{RegionParam: {"us-east-1"}, BucketParam: {"my-bucket"}}, []string{"s3"}},
		{map[string][]string{RegionParam: {"ap-southeast-2"}}, []string{"bedrock-runtime", "bedrock"}},
		{map[string][]string{RegionParam: {"eu-west-1"}}, []string{"iam"}},
	} {
		g := p.Fill(c.values, c.services)
		f.Fills = append(f.Fills, fillCase{c.values, c.services, g.Allow, g.Deny, g.Inject})
	}
	for _, hosts := range [][]string{
		{"bedrock-runtime.eu-west-1.amazonaws.com", "IAM.amazonaws.com", "s3.amazonaws.com"},
		{"logs.s3.us-east-1.amazonaws.com:443", "logs.s3.amazonaws.com", "s3.eu-west-1.amazonaws.com", "bedrock-runtime.eu-west-1.amazonaws.com"},
		{"iam.amazonaws.com", "s3.amazonaws.com", "sts.amazonaws.com"},
		{"bedrock-runtime.us-gov-west-1.amazonaws.com", "ssm.eu-west-1.amazonaws.com:8443", "my.dotted.s3.amazonaws.com", "api.example.com"},
	} {
		var allow []allowlist.Rule
		for _, h := range hosts {
			allow = append(allow, rule(h, anyMethod, "/**"))
		}
		f.ParamValues = append(f.ParamValues, paramCase{hosts, p.ParamValues(allow)})
	}
	for _, regions := range [][]string{{"eu-west-1"}, {}, {"eu-west-1", "us-east-1"}} {
		values := map[string][]string{RegionParam: regions}
		f.Setup = append(f.Setup, setupCase{values, p.SetupFor(values)})
	}
	g := GCP()
	f.GCP.Preset = hostTemplateView{g.Name, g.Allow, g.Deny, g.Inject, g.Setup, g.HostParams}
	for _, c := range []struct {
		values   map[string][]string
		services []string
	}{
		{map[string][]string{LocationParam: {"us-central1"}}, nil},
		{map[string][]string{LocationParam: {"us-east5", "europe-west4"}}, nil},
		{map[string][]string{LocationParam: {"us-central1", "us", "eu"}}, nil},
		{map[string][]string{}, nil},
		{map[string][]string{LocationParam: {"us-central1"}}, []string{"aiplatform"}},
		{map[string][]string{LocationParam: {"us-central1"}}, []string{"speech"}},
	} {
		filled := g.Fill(c.values, c.services)
		f.GCP.Fills = append(f.GCP.Fills, fillCase{c.values, c.services, filled.Allow, filled.Deny, filled.Inject})
	}
	for _, hosts := range [][]string{
		{"us-east5-aiplatform.googleapis.com", "aiplatform.googleapis.com", "storage.googleapis.com"},
		{"northamerica-northeast1-aiplatform.googleapis.com:443", "europe-west4-aiplatform.googleapis.com", "us-east5-aiplatform.googleapis.com"},
		{"speech.googleapis.com", "us-speech.googleapis.com", "eu-speech.googleapis.com", "us-central1-speech.googleapis.com"},
		{"x-aiplatform.googleapis.com", "us-central1-aiplatform.mtls.googleapis.com", "aiplatform.example.com", "x-speech.googleapis.com"},
	} {
		var allow []allowlist.Rule
		for _, h := range hosts {
			allow = append(allow, rule(h, anyMethod, "/**"))
		}
		f.GCP.ParamValues = append(f.GCP.ParamValues, paramCase{hosts, g.ParamValues(allow)})
	}
	a := Azure()
	f.Azure.Preset = hostTemplateView{a.Name, a.Allow, a.Deny, a.Inject, a.Setup, a.HostParams}
	for _, values := range []map[string][]string{{VaultParam: {"my-vault", "team-kv1"}}, {}} {
		filled := a.Fill(values, nil)
		f.Azure.Fills = append(f.Azure.Fills, fillCase{values, nil, filled.Allow, filled.Deny, filled.Inject})
	}
	hosts := []string{"my-vault.vault.azure.net", "management.azure.com", "ab.vault.azure.net", "team-kv1.vault.azure.net:443", "my-vault.vault.azure.cn"}
	var allow []allowlist.Rule
	for _, h := range hosts {
		allow = append(allow, rule(h, anyMethod, "/**"))
	}
	f.Azure.ParamValues = []paramCase{{hosts, a.ParamValues(allow)}}
	return f
}

// TestHostTemplateVectors writes docs/testdata/host_templates.json, which the
// page's tests read, and checks it against the Go code.
func TestHostTemplateVectors(t *testing.T) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(buildHostTemplates()); err != nil {
		t.Fatal(err)
	}
	if *update {
		if err := os.WriteFile(hostTemplatesPath, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	onDisk, err := os.ReadFile(hostTemplatesPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(onDisk, buf.Bytes()) {
		t.Fatalf("%s differs from what the Go code produces; regenerate with -update and review the diff", hostTemplatesPath)
	}
	// Each pattern reads the same in JavaScript: no syntax only Go knows.
	for name, pattern := range GCP().HostParams {
		if !regexp.MustCompile(`^\^[a-z0-9()|\[\]{},+-]+\$$`).MatchString(pattern) {
			t.Errorf("gcp host param %s pattern %q uses syntax outside the shared subset", name, pattern)
		}
	}
	for name, pattern := range Azure().HostParams {
		if !regexp.MustCompile(`^\^[a-z0-9()|\[\]{},+-]+\$$`).MatchString(pattern) {
			t.Errorf("azure host param %s pattern %q uses syntax outside the shared subset", name, pattern)
		}
	}
	for name, pattern := range AWS().HostParams {
		if !regexp.MustCompile(`^\^[a-z0-9()|\[\]{},+-]+\$$`).MatchString(pattern) {
			t.Errorf("host param %s pattern %q uses syntax outside the shared subset", name, pattern)
		}
	}
}
