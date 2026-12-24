package fetch

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/audit"
	"github.com/dsfaccini/scro/proxy/internal/ca"
	"github.com/dsfaccini/scro/proxy/internal/proxy"
	"github.com/dsfaccini/scro/proxy/internal/sigv4"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/testing/sigv4check"
)

const (
	// awsKeyID and awsSecret are AWS's documentation key pair, the one
	// docs/testdata/sigv4.json signs with; never a real credential.
	awsKeyID  = "AKIAIOSFODNN7EXAMPLE"
	awsSecret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

	awsIAM     = "iam.amazonaws.com"
	awsSTS     = "sts.eu-west-1.amazonaws.com"
	awsSecrets = "secretsmanager.eu-west-1.amazonaws.com"
	awsSSM     = "ssm.us-east-1.amazonaws.com"
	awsBedrock = "bedrock.us-west-2.amazonaws.com"
	awsRuntime = "bedrock-runtime.us-east-1.amazonaws.com"
	awsBucket  = "my-bucket.s3.amazonaws.com"
	awsS3      = "s3.eu-west-1.amazonaws.com"

	getRole = "Action=GetRole&Version=2010-05-08&RoleName=cram-smoke-role"
)

// awsFetchEnv is the gate aws's fetch lists in every harness: the lookups of
// gate/docs/design/aws-gate.md §8 and the reads docs/testdata/sigv4.json signs.
var awsFetchEnv = []string{
	"SCRO_PROXY_GATE_AWS_FETCH_OPERATIONS=iam:GetRole,sts:GetCallerIdentity,secretsmanager:GetResourcePolicy,secretsmanager:DescribeSecret,ssm:DescribeParameters",
	"SCRO_PROXY_GATE_AWS_FETCH_PATHS=bedrock:/logging/modelinvocations",
	"SCRO_PROXY_GATE_AWS_FETCH_SUBRESOURCES=policy,acl,publicAccessBlock,ownershipControls",
}

// addAWSCredentials stores aws-main, the gate aws with sigv4 on the table
// hosts the tests and the vectors use, as the preset aws allows them, and two
// credentials that do not fit their host: aws-github (the gate github on IAM),
// aws-off-table (the gate aws on the GitHub host) and aws-mixed (the gate aws
// with sigv4 on IAM but a token on STS).
func addAWSCredentials(f *fakeState) {
	rule := func(host, method, path string) allowlist.Rule {
		return allowlist.Rule{Host: host, Methods: []string{method}, Path: path}
	}
	main := store.Credential{ID: "aws-main", Gate: "aws", Ciphertext: []byte("sealed aws-main"),
		Deny: []allowlist.Rule{rule(awsS3, "*", "/private-bucket/**")}}
	for _, host := range []string{awsIAM, awsSTS, awsSecrets, awsSSM} {
		main.Allow = append(main.Allow, rule(host, "POST", "/"))
		main.Inject = append(main.Inject, store.Injection{Host: host, Scheme: store.SchemeSigV4})
	}
	for _, host := range []string{awsBedrock, awsRuntime, "bedrock-runtime.us-west-2.amazonaws.com", awsBucket, awsS3, "s3.amazonaws.com"} {
		main.Allow = append(main.Allow, rule(host, "*", "/**"))
		main.Inject = append(main.Inject, store.Injection{Host: host, Scheme: store.SchemeSigV4})
	}
	f.creds = append(f.creds, main,
		store.Credential{ID: "aws-github", Gate: "github", Allow: []allowlist.Rule{rule(awsIAM, "POST", "/")}, Inject: []store.Injection{{Host: awsIAM, Scheme: store.SchemeToken}}},
		store.Credential{ID: "aws-off-table", Gate: "aws", Allow: []allowlist.Rule{rule(apiHost, "*", "/**")}, Inject: []store.Injection{{Host: apiHost, Scheme: store.SchemeSigV4}}},
		store.Credential{ID: "aws-mixed", Gate: "aws", Allow: []allowlist.Rule{rule(awsIAM, "POST", "/"), rule(awsSTS, "POST", "/")},
			Inject: []store.Injection{{Host: awsIAM, Scheme: store.SchemeSigV4}, {Host: awsSTS, Scheme: store.SchemeToken}}},
	)
	f.secrets["aws-main"] = awsKeyID + ":" + awsSecret
	f.secrets["aws-off-table"] = awsKeyID + ":" + awsSecret
	f.secrets["aws-mixed"] = awsKeyID + ":" + awsSecret
}

// awsHit is one request the fake AWS upstream received, with the verdict of
// its own signature check.
type awsHit struct {
	method, uri string
	header      http.Header
	body        string
	err         error
}

func (h awsHit) signature() string {
	_, sig, _ := strings.Cut(h.header.Get("Authorization"), ", Signature=")
	return sig
}

// awsUpstream fakes every host of the sigv4 host table. It checks each
// request's signature with sigv4check, apart from internal/sigv4, and unless
// answer is set, answers with the access key id, the secret access key and
// the signature it received, in the x-amzn-requestid header and the body.
type awsUpstream struct {
	mu     sync.Mutex
	hits   []awsHit
	answer func(w http.ResponseWriter)
}

func (up *awsUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	hit := awsHit{method: r.Method, uri: r.RequestURI, header: r.Header.Clone(), body: string(body), err: sigv4check.Check(r, body, awsKeyID, awsSecret)}
	up.mu.Lock()
	up.hits = append(up.hits, hit)
	answer := up.answer
	up.mu.Unlock()
	if answer != nil {
		answer(w)
		return
	}
	sig := hit.signature()
	w.Header().Set("X-Amzn-Requestid", "echo "+awsKeyID+" "+sig)
	w.Header().Set("Content-Type", "text/xml")
	fmt.Fprintf(w, "<Echo><AccessKeyId>%s</AccessKeyId><Key>%s</Key><SignatureProvided>%s</SignatureProvided><Pair>%s:%s</Pair></Echo>",
		awsKeyID, awsSecret, sig, awsKeyID, awsSecret)
}

func (up *awsUpstream) received() []awsHit {
	up.mu.Lock()
	defer up.mu.Unlock()
	return slices.Clone(up.hits)
}

func (up *awsUpstream) setAnswer(f func(w http.ResponseWriter)) {
	up.mu.Lock()
	up.answer = f
	up.mu.Unlock()
}

// startAWSUpstream serves up over TLS with a leaf per host name from a CA it
// adds to roots, and returns its address.
var (
	sharedAWSCAOnce sync.Once
	sharedAWSCA     *ca.CA
	sharedAWSCAErr  error
)

func startAWSUpstream(t *testing.T, up *awsUpstream, roots *x509.CertPool) string {
	t.Helper()
	sharedAWSCAOnce.Do(func() {
		dir, err := os.MkdirTemp("", "scro-fetch-test-awsca-*")
		if err != nil {
			sharedAWSCAErr = err
			return
		}
		sharedAWSCA, sharedAWSCAErr = ca.LoadOrCreate(dir, nil)
		_ = os.RemoveAll(dir)
	})
	if sharedAWSCAErr != nil {
		t.Fatal(sharedAWSCAErr)
	}
	awsCA := sharedAWSCA
	srv := httptest.NewUnstartedServer(up)
	srv.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) { return awsCA.Leaf(hello.ServerName) }}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	roots.AddCert(awsCA.Certificate())
	return srv.Listener.Addr().String()
}

// awsFetch is a fetch envelope for aws-main; xAmzTarget "" sends no
// x_amz_target.
func awsFetch(method, target, body, xAmzTarget string) string {
	m := map[string]string{"credential_id": "aws-main", "method": method, "url": target}
	if body != "" {
		m["body_b64"] = base64.RawURLEncoding.EncodeToString([]byte(body))
	}
	if xAmzTarget != "" {
		m["x_amz_target"] = xAmzTarget
	}
	b, _ := json.Marshal(m)
	return string(b)
}

// TestAWSFetchSignsVectors sends each request of docs/testdata/sigv4.json as a
// fetch at the vectors' time. One that fits a fetch shape reaches the fake
// upstream with botocore's Authorization, the vectors' x-amz-date and, on S3
// alone, their x-amz-content-sha256, with the content type and X-Amz-Target
// its row fixes, and the upstream's own check of the bytes it received
// passes. The answer echoes the access key id, the secret access key and the
// signature, which reach the gate redacted; none of them, no body, no
// operation and no subresource reaches the log, which names only the path.
// Each charged fetch wrote its record first. Every other vector is
// refused before anything goes upstream.
func TestAWSFetchSignsVectors(t *testing.T) {
	raw, err := os.ReadFile("../../docs/testdata/sigv4.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		AccessKeyID     string `json:"access_key_id"`
		SecretAccessKey string `json:"secret_access_key"`
		Time            string `json:"time"`
		Vectors         []struct {
			Name              string            `json:"name"`
			Method            string            `json:"method"`
			URL               string            `json:"url"`
			Headers           map[string]string `json:"headers"`
			Body              string            `json:"body"`
			Authorization     string            `json:"authorization"`
			XAmzContentSHA256 string            `json:"x_amz_content_sha256"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	now, err := time.Parse("20060102T150405Z", file.Time)
	if err != nil || file.AccessKeyID != awsKeyID || file.SecretAccessKey != awsSecret {
		t.Fatalf("vectors at %q with %s (%v)", file.Time, file.AccessKeyID, err)
	}
	// The vectors a fetch shape takes, with the audit action each writes.
	fetched := map[string]string{
		"IAM GetRole: query, global host":                                                   `{"credential_id":"aws-main","gate":"aws","host":"iam.amazonaws.com:443","kind":"fetch.call","operation":"iam:GetRole"}`,
		"STS GetCallerIdentity: query, regional host":                                       `{"credential_id":"aws-main","gate":"aws","host":"sts.eu-west-1.amazonaws.com:443","kind":"fetch.call","operation":"sts:GetCallerIdentity"}`,
		"Secrets Manager DescribeSecret: json, x-amz-target":                                `{"credential_id":"aws-main","gate":"aws","host":"secretsmanager.eu-west-1.amazonaws.com:443","kind":"fetch.call","operation":"secretsmanager:DescribeSecret"}`,
		"SSM DescribeParameters: json":                                                      `{"credential_id":"aws-main","gate":"aws","host":"ssm.us-east-1.amazonaws.com:443","kind":"fetch.call","operation":"ssm:DescribeParameters"}`,
		"GetModelInvocationLoggingConfiguration: control plane, empty body":                 `{"credential_id":"aws-main","gate":"aws","host":"bedrock.us-west-2.amazonaws.com:443","kind":"fetch.get","path":"/logging/modelinvocations"}`,
		"S3 GetBucketPolicy, virtual-hosted on the global host: ?policy, signed as policy=": `{"credential_id":"aws-main","gate":"aws","host":"my-bucket.s3.amazonaws.com:443","kind":"fetch.get","path":"/","subresource":"policy"}`,
	}
	hs := newHarness(t)
	hs.clock.mu.Lock()
	hs.clock.now = now
	hs.clock.mu.Unlock()
	var sigs []string
	for _, v := range file.Vectors {
		hits, recs := len(hs.aws.received()), len(hs.audit.records())
		w := hs.do(t, seamSecret, awsFetch(v.Method, v.URL, v.Body, v.Headers["x-amz-target"]))
		want, ok := fetched[v.Name]
		if !ok {
			if w.Code != http.StatusForbidden && w.Code != http.StatusBadRequest || len(hs.aws.received()) != hits || len(hs.audit.records()) != recs {
				t.Errorf("%s: no fetch shape, yet status %d %s, and it reached upstream or the audit log", v.Name, w.Code, w.Body)
			}
			continue
		}
		delete(fetched, v.Name)
		resp, body := decode(t, w)
		got := hs.aws.received()
		if len(got) != hits+1 {
			t.Fatalf("%s: upstream hits %d", v.Name, len(got)-hits)
		}
		hit := got[hits]
		if hit.err != nil {
			t.Errorf("%s: the fake upstream's check: %v", v.Name, hit.err)
		}
		if a := hit.header.Get("Authorization"); a != v.Authorization {
			t.Errorf("%s: Authorization\n%s\nwant\n%s", v.Name, a, v.Authorization)
		}
		if hit.method != v.Method || hit.uri != strings.TrimPrefix(v.URL, "https://"+hostOf(t, v.URL)) || hit.body != v.Body ||
			hit.header.Get("X-Amz-Date") != file.Time || hit.header.Get("X-Amz-Content-Sha256") != v.XAmzContentSHA256 ||
			hit.header.Get("Content-Type") != v.Headers["content-type"] || hit.header.Get("X-Amz-Target") != v.Headers["x-amz-target"] ||
			hit.header.Get("User-Agent") != userAgent {
			t.Errorf("%s: upstream got %s %s %v %q", v.Name, hit.method, hit.uri, hit.header, hit.body)
		}
		sig := hit.signature()
		sigs = append(sigs, sig)
		echo := resp.Headers["x-amzn-requestid"] + string(body)
		if resp.Status != 200 || strings.Count(echo, proxy.Redacted) != 7 {
			t.Errorf("%s: gate got %d %q", v.Name, resp.Status, echo)
		}
		for _, form := range []string{awsKeyID, awsSecret, sig} {
			if strings.Contains(echo, form) {
				t.Errorf("%s: %q reached the gate", v.Name, form)
			}
		}
		kind := audit.KindFetchGet
		if v.Method == http.MethodPost {
			kind = audit.KindFetchCall
		}
		recsNow := hs.audit.records()
		if len(recsNow) != recs+1 || string(recsNow[recs].Action) != want || recsNow[recs].Kind != kind {
			t.Errorf("%s: audit records %v, want one %s", v.Name, recsNow[recs:], want)
		}
	}
	if len(fetched) != 0 {
		t.Fatalf("vectors not found: %v", slices.Collect(maps.Keys(fetched)))
	}
	logs := hs.logs.String()
	for _, banned := range append(sigs, awsKeyID, awsSecret, "cram-smoke-role", "prod/db", "MaxResults",
		"operation=", "subresource=", "GetRole", "GetCallerIdentity", "DescribeSecret", "DescribeParameters", "policy") {
		if strings.Contains(logs, banned) {
			t.Errorf("the log holds %q", banned)
		}
	}
	for _, want := range []string{"host=iam.amazonaws.com:443 path=/ status=200", "host=my-bucket.s3.amazonaws.com:443 path=/ status=200", "path=/logging/modelinvocations"} {
		if !strings.Contains(logs, want) {
			t.Errorf("the log lacks %q:\n%s", want, logs)
		}
	}
}

func hostOf(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u.Host
}

// The AWS fetch shapes accept the lookups of gate/docs/design/aws-gate.md §8,
// path-style and virtual-hosted on S3, and each one is signed.
func TestAWSFetchShapesAccepted(t *testing.T) {
	cases := []struct{ name, body, upstreamURI string }{
		{"query, free parameters escaped", awsFetch("POST", "https://iam.amazonaws.com/", "Action=GetRole&Version=2010-05-08&RoleName=a%20b%2Bc~d", ""), "/"},
		{"json GetResourcePolicy", awsFetch("POST", "https://secretsmanager.eu-west-1.amazonaws.com/", `{"SecretId":"prod/db"}`, "secretsmanager.GetResourcePolicy"), "/"},
		{"s3 path-style bucket policy", awsFetch("GET", "https://s3.eu-west-1.amazonaws.com/my-bucket?policy", "", ""), "/my-bucket?policy"},
		{"s3 path-style object acl", awsFetch("GET", "https://s3.eu-west-1.amazonaws.com/my-bucket/dir/a%20b.txt?acl", "", ""), "/my-bucket/dir/a%20b.txt?acl"},
		{"s3 virtual-hosted object acl", awsFetch("GET", "https://my-bucket.s3.amazonaws.com/k?acl", "", ""), "/k?acl"},
		{"s3 public access block", awsFetch("GET", "https://my-bucket.s3.amazonaws.com/?publicAccessBlock", "", ""), "/?publicAccessBlock"},
		{"s3 ownership controls", awsFetch("GET", "https://s3.eu-west-1.amazonaws.com/my-bucket?ownershipControls", "", ""), "/my-bucket?ownershipControls"},
		{"s3 dotted bucket path-style", awsFetch("GET", "https://s3.amazonaws.com/my.dotted.bucket?acl", "", ""), "/my.dotted.bucket?acl"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			hs := newHarness(t)
			resp, _ := decode(t, hs.do(t, seamSecret, c.body))
			hits := hs.aws.received()
			if resp.Status != 200 || len(hits) != 1 || hits[0].err != nil || hits[0].uri != c.upstreamURI {
				t.Fatalf("status %d, hits %+v", resp.Status, hits)
			}
		})
	}
}

// Each shape refuses what it does not name, before the budget, the audit log
// or the secret.
func TestAWSFetchShapesRefused(t *testing.T) {
	const iam, sm, s3 = "https://iam.amazonaws.com/", "https://secretsmanager.eu-west-1.amazonaws.com/", "https://s3.eu-west-1.amazonaws.com/"
	envelope := func(fields string) string {
		return `{"credential_id":"aws-main",` + fields + `}`
	}
	cases := []struct {
		name, body string
		status     int
	}{
		// Credentials that do not fit the host.
		{"gate github on a table host", fetchBody("aws-github", "POST", iam, getRole), 403},
		{"gate aws off the table", fetchBody("aws-off-table", "GET", "https://api.example.com/repos/o/r", ""), 403},
		{"gate aws with a token injection on another table host", fetchBody("aws-mixed", "POST", iam, getRole), 403},
		// x_amz_target exactly on a json host.
		{"x_amz_target on iam", awsFetch("POST", iam, getRole, "iam.GetRole"), 400},
		{"x_amz_target on github", `{"credential_id":"github-ro","method":"GET","url":"https://api.example.com/repos/o/r","x_amz_target":"x"}`, 400},
		{"no x_amz_target on secrets manager", awsFetch("POST", sm, `{}`, ""), 400},
		{"empty x_amz_target", envelope(`"method":"POST","url":"` + sm + `","body_b64":"e30","x_amz_target":""`), 400},
		{"x_amz_target not a string", envelope(`"method":"POST","url":"` + sm + `","body_b64":"e30","x_amz_target":1`), 400},
		// The URL names the table's host.
		{"port 443", awsFetch("POST", "https://iam.amazonaws.com:443/", getRole, ""), 400},
		{"uppercase host", awsFetch("POST", "https://IAM.amazonaws.com/", getRole, ""), 400},
		// Query protocol.
		{"query GET", awsFetch("GET", iam, "", ""), 403},
		{"query path", awsFetch("POST", iam+"x", getRole, ""), 403},
		{"query in the URL", awsFetch("POST", iam+"?Action=GetRole", getRole, ""), 403},
		{"query bare question mark", awsFetch("POST", iam+"?", getRole, ""), 403},
		{"form empty", awsFetch("POST", iam, "", ""), 400},
		{"form raw plus", awsFetch("POST", iam, "Action=GetRole&Version=2010-05-08&RoleName=a+b", ""), 400},
		{"form raw colon", awsFetch("POST", iam, "Action=GetRole&Version=2010-05-08&PolicyArn=arn:aws:iam::1:policy/x", ""), 400},
		{"form bad escape", awsFetch("POST", iam, "Action=GetRole&Version=2010-05-08&RoleName=%zz", ""), 400},
		{"form short escape", awsFetch("POST", iam, "Action=GetRole&Version=2010-05-08&RoleName=%4", ""), 400},
		{"form pair without =", awsFetch("POST", iam, "Action=GetRole&Version=2010-05-08&RoleName", ""), 400},
		{"form empty pair", awsFetch("POST", iam, "Action=GetRole&&Version=2010-05-08", ""), 400},
		{"form empty name", awsFetch("POST", iam, "Action=GetRole&Version=2010-05-08&=x", ""), 400},
		{"form two actions", awsFetch("POST", iam, "Action=GetRole&Version=2010-05-08&Action=DeleteRole", ""), 400},
		{"form action in two cases", awsFetch("POST", iam, "action=DeleteRole&Action=GetRole&Version=2010-05-08", ""), 400},
		{"form action escaped twice", awsFetch("POST", iam, "Action=GetRole&Act%69on=DeleteRole&Version=2010-05-08", ""), 400},
		// A name takes no escape: each of these could fold to Action or Version.
		{"form name with a dotless i", awsFetch("POST", iam, "Action=GetRole&Version=2010-05-08&Act%C4%B1on=CreateAccessKey", ""), 400},
		{"form name with a long s", awsFetch("POST", iam, "Action=GetRole&Version=2010-05-08&Ver%C5%BFion=2011-06-15", ""), 400},
		{"form name with a NUL", awsFetch("POST", iam, "Action=GetRole&Version=2010-05-08&Action%00=CreateAccessKey", ""), 400},
		{"form name with a space", awsFetch("POST", iam, "Action=GetRole&Version=2010-05-08&Action%20=CreateAccessKey", ""), 400},
		{"form lowercase action alone", awsFetch("POST", iam, "action=GetRole&Version=2010-05-08", ""), 400},
		{"form no version", awsFetch("POST", iam, "Action=GetRole&RoleName=r", ""), 400},
		{"form other version", awsFetch("POST", iam, "Action=GetRole&Version=2011-06-15", ""), 400},
		{"form two versions", awsFetch("POST", iam, "Action=GetRole&Version=2010-05-08&Version=2010-05-08", ""), 400},
		{"form unlisted operation", awsFetch("POST", iam, "Action=ListUsers&Version=2010-05-08", ""), 403},
		{"form write", awsFetch("POST", iam, "Action=CreateAccessKey&Version=2010-05-08", ""), 403},
		{"form mint", awsFetch("POST", "https://sts.eu-west-1.amazonaws.com/", "Action=GetSessionToken&Version=2011-06-15", ""), 403},
		{"form listed elsewhere", awsFetch("POST", "https://sts.eu-west-1.amazonaws.com/", "Action=GetRole&Version=2011-06-15", ""), 403},
		// JSON protocol.
		{"json wrong prefix", awsFetch("POST", sm, `{}`, "AmazonSSM.DescribeParameters"), 400},
		{"json no operation", awsFetch("POST", sm, `{}`, "secretsmanager."), 400},
		{"json data read", awsFetch("POST", sm, `{"SecretId":"x"}`, "secretsmanager.GetSecretValue"), 403},
		{"json operation case", awsFetch("POST", sm, `{}`, "secretsmanager.describeSecret"), 403},
		{"json empty body", awsFetch("POST", sm, "", "secretsmanager.DescribeSecret"), 400},
		{"json array body", awsFetch("POST", sm, `[]`, "secretsmanager.DescribeSecret"), 400},
		{"json duplicate key", awsFetch("POST", sm, `{"SecretId":"a","SecretId":"b"}`, "secretsmanager.DescribeSecret"), 400},
		{"json GET", awsFetch("GET", sm, "", "secretsmanager.DescribeSecret"), 403},
		// rest-json.
		{"rest-json POST", awsFetch("POST", "https://bedrock.us-west-2.amazonaws.com/logging/modelinvocations", "{}", ""), 403},
		{"rest-json unlisted path", awsFetch("GET", "https://bedrock.us-west-2.amazonaws.com/foundation-models", "", ""), 403},
		{"rest-json query", awsFetch("GET", "https://bedrock.us-west-2.amazonaws.com/logging/modelinvocations?x=1", "", ""), 403},
		{"rest-json body", awsFetch("GET", "https://bedrock.us-west-2.amazonaws.com/logging/modelinvocations", "x", ""), 400},
		{"rest-json path of another service model", awsFetch("GET", "https://bedrock-runtime.us-east-1.amazonaws.com/logging/modelinvocations", "", ""), 403},
		// S3.
		{"s3 no query", awsFetch("GET", s3+"my-bucket", "", ""), 403},
		{"s3 bare question mark", awsFetch("GET", s3+"my-bucket?", "", ""), 403},
		{"s3 object data subresource", awsFetch("GET", s3+"my-bucket/k?torrent", "", ""), 403},
		{"s3 unlisted subresource", awsFetch("GET", s3+"my-bucket?policyStatus", "", ""), 403},
		{"s3 subresource with a value", awsFetch("GET", s3+"my-bucket?policy=1", "", ""), 403},
		{"s3 subresource with =", awsFetch("GET", s3+"my-bucket?policy=", "", ""), 403},
		{"s3 two keys", awsFetch("GET", s3+"my-bucket?policy&acl", "", ""), 403},
		{"s3 subresource case", awsFetch("GET", s3+"my-bucket?Policy", "", ""), 403},
		{"s3 subresource escaped", awsFetch("GET", s3+"my-bucket?polic%79", "", ""), 403},
		{"s3 list", awsFetch("GET", s3+"my-bucket?list-type=2", "", ""), 403},
		{"s3 bucket subresource on a key", awsFetch("GET", s3+"my-bucket/k?policy", "", ""), 403},
		{"s3 virtual-hosted bucket subresource on a key", awsFetch("GET", "https://my-bucket.s3.amazonaws.com/k?publicAccessBlock", "", ""), 403},
		{"s3 no bucket", awsFetch("GET", s3+"?policy", "", ""), 403},
		{"s3 reserved bucket", awsFetch("GET", s3+"ap-s3alias?policy", "", ""), 403},
		{"s3 non-canonical path", awsFetch("GET", s3+"my-bucket/a%7Eb?acl", "", ""), 400},
		{"s3 empty segment", awsFetch("GET", s3+"my-bucket//k?acl", "", ""), 400},
		{"s3 deny rule", awsFetch("GET", s3+"private-bucket?policy", "", ""), 403},
		{"s3 PUT", awsFetch("PUT", s3+"my-bucket?policy", "{}", ""), 403},
		{"s3 POST", awsFetch("POST", s3+"my-bucket?policy", "{}", ""), 403},
		{"s3 HEAD", awsFetch("HEAD", s3+"my-bucket?policy", "", ""), 403},
		{"s3 body", awsFetch("GET", s3+"my-bucket?policy", "x", ""), 400},
		{"s3 host outside the credential", awsFetch("GET", "https://other-bucket.s3.amazonaws.com/?policy", "", ""), 403},
		// expected_bucket_owner: 12 ASCII digits, on an S3 subresource GET alone.
		{"owner on iam", envelope(`"method":"POST","url":"` + iam + `","body_b64":"` + b64(getRole) + `","expected_bucket_owner":"123456789012"`), 400},
		{"owner on secrets manager", envelope(`"method":"POST","url":"` + sm + `","body_b64":"e30","x_amz_target":"secretsmanager.DescribeSecret","expected_bucket_owner":"123456789012"`), 400},
		{"owner on bedrock", envelope(`"method":"GET","url":"https://bedrock.us-west-2.amazonaws.com/logging/modelinvocations","expected_bucket_owner":"123456789012"`), 400},
		{"owner on github", `{"credential_id":"github-ro","method":"GET","url":"https://api.example.com/repos/o/r","expected_bucket_owner":"123456789012"}`, 400},
		{"owner 11 digits", ownerFetch(s3+"my-bucket?policy", `"12345678901"`), 400},
		{"owner 13 digits", ownerFetch(s3+"my-bucket?policy", `"1234567890123"`), 400},
		{"owner with a letter", ownerFetch(s3+"my-bucket?policy", `"12345678901a"`), 400},
		{"owner with a dash", ownerFetch(s3+"my-bucket?policy", `"1234-5678-9012"`), 400},
		{"owner with other digits", ownerFetch(s3+"my-bucket?policy", `"١٢٣٤٥٦٧٨٩٠١٢"`), 400},
		{"owner with a newline", ownerFetch(s3+"my-bucket?policy", `"123456789012\n"`), 400},
		{"owner empty", ownerFetch(s3+"my-bucket?policy", `""`), 400},
		{"owner a number", ownerFetch(s3+"my-bucket?policy", `123456789012`), 400},
		{"owner null", ownerFetch(s3+"my-bucket?policy", `null`), 400},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			hs := newHarness(t)
			w := hs.do(t, seamSecret, c.body)
			if w.Code != c.status {
				t.Fatalf("status %d, want %d, body %s", w.Code, c.status, w.Body)
			}
			if len(hs.aws.received()) != 0 || len(hs.upstreamHits()) != 0 || len(hs.audit.records()) != 0 || hs.state.openCount() != 0 {
				t.Fatal("a refused fetch reached upstream, wrote an audit record or opened the secret")
			}
		})
	}
}

// ownerFetch is an S3 GET of target for aws-main with expected_bucket_owner
// set to the JSON value owner.
func ownerFetch(target, owner string) string {
	return `{"credential_id":"aws-main","method":"GET","url":"` + target + `","expected_bucket_owner":` + owner + `}`
}

func b64(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

// expected_bucket_owner reaches S3 as X-Amz-Expected-Bucket-Owner, signed,
// path style and virtual-hosted, and its value reaches neither the log nor
// the audit record. The answer names the stamp of the record it signed with.
func TestAWSFetchExpectedBucketOwner(t *testing.T) {
	const owner = "210987654321"
	stamp := (store.Credential{Ciphertext: []byte("sealed aws-main")}).Stamp()
	for _, target := range []string{"https://s3.eu-west-1.amazonaws.com/my-bucket?policy", "https://my-bucket.s3.amazonaws.com/k?acl"} {
		hs := newHarness(t)
		resp, _ := decode(t, hs.do(t, seamSecret, ownerFetch(target, `"`+owner+`"`)))
		hits := hs.aws.received()
		if resp.Status != 200 || len(hits) != 1 || hits[0].err != nil {
			t.Fatalf("%s: status %d, hits %+v", target, resp.Status, hits)
		}
		if got := hits[0].header.Values("X-Amz-Expected-Bucket-Owner"); !slices.Equal(got, []string{owner}) {
			t.Fatalf("%s: upstream got X-Amz-Expected-Bucket-Owner %q", target, got)
		}
		a := hits[0].header.Get("Authorization")
		_, signed, _ := strings.Cut(a, "SignedHeaders=")
		signed, _, _ = strings.Cut(signed, ",")
		if !slices.Contains(strings.Split(signed, ";"), "x-amz-expected-bucket-owner") {
			t.Fatalf("%s: the header is not signed: %s", target, a)
		}
		if resp.CredentialStamp != stamp {
			t.Fatalf("%s: credential_stamp %q, want %q", target, resp.CredentialStamp, stamp)
		}
		recs := hs.audit.records()
		if len(recs) != 1 || strings.Contains(string(recs[0].Action), owner) || strings.Contains(hs.logs.String(), owner) {
			t.Fatalf("%s: the owner reached the audit records %v or the log %s", target, recs, hs.logs)
		}
	}
	// Without it, no header goes.
	hs := newHarness(t)
	decode(t, hs.do(t, seamSecret, awsFetch("GET", "https://s3.eu-west-1.amazonaws.com/my-bucket?policy", "", "")))
	if got := hs.aws.received()[0].header.Values("X-Amz-Expected-Bucket-Owner"); got != nil {
		t.Fatalf("upstream got X-Amz-Expected-Bucket-Owner %q without one in the envelope", got)
	}
}

// The floor holds whatever the configuration says: a handler whose AWS lists
// were built past config.Parse still refuses each never-fetch operation and a
// subresource outside the closed list.
func TestAWSFetchFloorAtRequestTime(t *testing.T) {
	hs := newHarness(t)
	cfg := hs.h.cfg
	cfg.Gates = maps.Clone(cfg.Gates)
	g := cfg.Gates["aws"]
	g.FetchOperations = map[string]struct{}{}
	for _, op := range append(slices.Clone(sigv4.NeverFetch), "iam:CreateAccessKey") {
		g.FetchOperations[op] = struct{}{}
	}
	g.FetchSubresources = []string{"torrent", "policy"}
	cfg.Gates["aws"] = g
	h, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	hs.h = h
	for _, body := range []string{
		awsFetch("POST", "https://sts.eu-west-1.amazonaws.com/", "Action=GetSessionToken&Version=2011-06-15", ""),
		awsFetch("POST", "https://sts.eu-west-1.amazonaws.com/", "Action=AssumeRole&Version=2011-06-15", ""),
		awsFetch("POST", "https://iam.amazonaws.com/", "Action=CreateAccessKey&Version=2010-05-08", ""),
		awsFetch("POST", "https://secretsmanager.eu-west-1.amazonaws.com/", `{"SecretId":"x"}`, "secretsmanager.GetSecretValue"),
		awsFetch("POST", "https://ssm.us-east-1.amazonaws.com/", `{"Name":"x"}`, "AmazonSSM.GetParameter"),
		awsFetch("POST", "https://ssm.us-east-1.amazonaws.com/", `{}`, "AmazonSSM.GetAccessToken"),
		awsFetch("GET", "https://my-bucket.s3.amazonaws.com/k?torrent", "", ""),
	} {
		if w := hs.do(t, seamSecret, body); w.Code != http.StatusForbidden {
			t.Errorf("%s: status %d %s, want 403", body, w.Code, w.Body)
		}
	}
	if len(hs.aws.received()) != 0 || len(hs.audit.records()) != 0 || hs.state.openCount() != 0 {
		t.Fatal("a fetch past the floor reached upstream, wrote an audit record or opened the secret")
	}
}

// Every AWS fetch spends the gate's fetch budget, POST included, and writes
// its record before the secret opens; a failed append sends nothing.
func TestAWSFetchBudgetAndAudit(t *testing.T) {
	hs := newHarness(t, "SCRO_PROXY_GATE_AWS_FETCH_GET_PER_MINUTE=2")
	post := awsFetch("POST", "https://iam.amazonaws.com/", getRole, "")
	for range 2 {
		decode(t, hs.do(t, seamSecret, post))
	}
	w := hs.do(t, seamSecret, post)
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "30" || len(hs.aws.received()) != 2 || hs.state.openCount() != 2 {
		t.Fatalf("third operation fetch: status %d retry-after %q, upstream hits %d", w.Code, w.Header().Get("Retry-After"), len(hs.aws.received()))
	}
	// The GitHub gate's bucket is its own, and its POST stays uncharged.
	decode(t, hs.do(t, seamSecret, fetchBody("github-ro", "POST", "https://api.example.com/graphql", graphQLBody(listedQuery))))
	recs := hs.audit.records()
	want := `{"credential_id":"aws-main","gate":"aws","host":"iam.amazonaws.com:443","kind":"fetch.call","operation":"iam:GetRole"}`
	if len(recs) != 2 || recs[0].Kind != audit.KindFetchCall || string(recs[1].Action) != want || recs[1].PasskeyID != nil || recs[1].Assertion != nil {
		t.Fatalf("audit records %+v", recs)
	}

	hs = newHarness(t)
	hs.audit.fail = true
	for _, body := range []string{post, awsFetch("GET", "https://my-bucket.s3.amazonaws.com/?policy", "", "")} {
		w := hs.do(t, seamSecret, body)
		if w.Code != http.StatusServiceUnavailable || w.Body.String() != `{"error":"audit log unavailable"}`+"\n" {
			t.Fatalf("status %d body %s", w.Code, w.Body)
		}
	}
	if len(hs.aws.received()) != 0 || hs.state.openCount() != 0 {
		t.Fatal("a fetch whose audit append failed reached upstream or opened the secret")
	}
}

// The mint guard applies to fetch answers: on the IAM, STS and SSM rows an
// answer that carries a marker, as an XML element or a JSON key, or that is
// partial, is a 502 with no byte of it. Secrets Manager answers are not
// checked, and a name inside an escaped JSON string is no marker.
func TestAWSFetchMintGuard(t *testing.T) {
	guarded := map[string]string{
		"iam": awsFetch("POST", "https://iam.amazonaws.com/", getRole, ""),
		"sts": awsFetch("POST", "https://sts.eu-west-1.amazonaws.com/", "Action=GetCallerIdentity&Version=2011-06-15", ""),
		"ssm": awsFetch("POST", "https://ssm.us-east-1.amazonaws.com/", `{}`, "AmazonSSM.DescribeParameters"),
	}
	answer := func(hs *harness, status int, ct, contentRange, body string) {
		hs.aws.setAnswer(func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", ct)
			if contentRange != "" {
				w.Header().Set("Content-Range", contentRange)
			}
			w.WriteHeader(status)
			io.WriteString(w, body)
		})
	}
	withheld := func(t *testing.T, hs *harness, what string) {
		t.Helper()
		w := hs.do(t, seamSecret, guarded[what])
		if w.Code != http.StatusBadGateway || w.Body.String() != `{"error":"upstream answer withheld"}`+"\n" {
			t.Fatalf("%s: status %d body %s", what, w.Code, w.Body)
		}
	}
	for _, m := range sigv4.MintMarkers {
		for form, body := range map[string]string{
			"xml":  "<Result><" + m + ">value-" + m + "</" + m + "></Result>",
			"json": `{"Result":{"` + m + `":"value-` + m + `"}}`,
		} {
			for _, ct := range []string{"text/xml", "application/x-amz-json-1.1"} {
				for what := range guarded {
					hs := newHarness(t)
					answer(hs, 200, ct, "", body)
					withheld(t, hs, what)
					if !strings.Contains(hs.logs.String(), "mint guard: marker "+m) || strings.Contains(hs.logs.String(), "value-"+m) {
						t.Fatalf("%s %s %s: log %s", m, form, what, hs.logs)
					}
				}
			}
		}
	}
	for what := range guarded {
		hs := newHarness(t)
		answer(hs, http.StatusPartialContent, "text/xml", "", "<R/>")
		withheld(t, hs, what)
		hs = newHarness(t)
		answer(hs, 200, "text/xml", "bytes 0-3/10", "<R/>")
		withheld(t, hs, what)
	}
	hs := newHarness(t)
	answer(hs, 200, "application/json", "", `{"Note":"\"SessionToken\" is a word"}`)
	if resp, body := decode(t, hs.do(t, seamSecret, guarded["iam"])); resp.Status != 200 || !strings.Contains(string(body), "is a word") {
		t.Fatalf("escaped name: %d %s", resp.Status, body)
	}
	answer(hs, 200, "application/x-amz-json-1.1", "", `{"ResourcePolicy":"{\"Statement\":[]}","SecretAccessKey":"stored"}`)
	resp, body := decode(t, hs.do(t, seamSecret, awsFetch("POST", "https://secretsmanager.eu-west-1.amazonaws.com/", `{"SecretId":"x"}`, "secretsmanager.GetResourcePolicy")))
	if resp.Status != 200 || !strings.Contains(string(body), `"SecretAccessKey"`) {
		t.Fatalf("secrets manager answer: %d %s", resp.Status, body)
	}
}

// A fetch returns AWS's request id and error type headers, scrubbed.
func TestAWSFetchResponseHeaders(t *testing.T) {
	hs := newHarness(t)
	hs.aws.setAnswer(func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Amzn-Requestid", "r-1 "+awsKeyID)
		w.Header().Set("X-Amz-Request-Id", "r-2")
		w.Header().Set("X-Amzn-Errortype", "ResourceNotFoundException:http://internal.amazon.com/")
		w.Header().Set("X-Amz-Id-2", "dropped")
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, `{"message":"none"}`)
	})
	resp, _ := decode(t, hs.do(t, seamSecret, awsFetch("GET", "https://bedrock.us-west-2.amazonaws.com/logging/modelinvocations", "", "")))
	want := map[string]string{
		"content-type":     "application/json",
		"x-amzn-requestid": "r-1 " + proxy.Redacted,
		"x-amz-request-id": "r-2",
		"x-amzn-errortype": "ResourceNotFoundException:http://internal.amazon.com/",
	}
	if resp.Status != http.StatusNotFound || !maps.Equal(resp.Headers, want) {
		t.Fatalf("status %d headers %v", resp.Status, resp.Headers)
	}
}
