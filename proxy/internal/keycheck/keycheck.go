// Package keycheck verifies a candidate credential against its service with a
// read-only call before the person signs the store tap.
// It never follows redirects and never logs or returns a secret or raw
// response body.
package keycheck

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/gcp"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/sigv4"
	"github.com/dsfaccini/scro/proxy/internal/slack"
)

const (
	defaultTimeout   = 10 * time.Second
	maxResponseBytes = 64 << 10
	userAgent        = "scro"
)

// Status is the outcome of a key check.
type Status string

const (
	StatusOK         Status = "ok"
	StatusFailed     Status = "failed"
	StatusNotChecked Status = "not_checked"
)

// Item is one sub-check of a key check, such as a requested Cloudflare
// permission group.
type Item struct {
	Name   string `json:"name"`
	Status Status `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// Result is the answer returned to the vault page before the store tap.
type Result struct {
	Status  Status `json:"status"`
	Summary string `json:"summary"`
	Checks  []Item `json:"checks,omitempty"`
}

// Input describes the candidate key to check. Secret is plaintext and is owned
// by the caller, which zeroes it after Check returns.
type Input struct {
	Preset string
	Secret []byte
	Env    []string
	// SecretPage is the credential request's secret page URL, if any (used to
	// read requested Cloudflare permission groups).
	SecretPage string
}

// Options wires a Checker. The zero value uses the system roots, net.Dialer,
// time.Now and defaultTimeout.
type Options struct {
	UpstreamRoots *x509.CertPool
	Dial          func(ctx context.Context, network, address string) (net.Conn, error)
	Now           func() time.Time
	Timeout       time.Duration
}

// Checker runs read-only key checks against upstream services.
type Checker struct {
	client *http.Client
	now    func() time.Time
}

// New returns a Checker whose HTTP client refuses redirects and enforces TLS
// 1.2+.
func New(o Options) *Checker {
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	dial := o.Dial
	if dial == nil {
		d := &net.Dialer{Timeout: timeout}
		dial = d.DialContext
	}
	now := o.Now
	if now == nil {
		now = time.Now
	}
	return &Checker{
		client: &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				DialContext:         dial,
				TLSClientConfig:     &tls.Config{RootCAs: o.UpstreamRoots, MinVersion: tls.VersionTLS12},
				TLSHandshakeTimeout: timeout,
				IdleConnTimeout:     30 * time.Second,
				MaxIdleConnsPerHost: 2,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		now: now,
	}
}

// Check verifies in against its preset's service. Presets without a check, and
// custom keys, return StatusNotChecked.
func (c *Checker) Check(ctx context.Context, in Input) Result {
	switch in.Preset {
	case "github":
		return c.checkGitHub(ctx, in.Secret)
	case "cloudflare":
		return c.checkCloudflare(ctx, in)
	case "aws":
		return c.checkAWS(ctx, in.Secret)
	case "slack":
		return c.checkSlack(ctx, in.Secret, slack.KindBot)
	case "slack-user":
		return c.checkSlack(ctx, in.Secret, slack.KindUser)
	case "google-search-console":
		return c.checkGoogleSearchConsole(ctx, in.Secret)
	}
	if spec, ok := simpleChecks[in.Preset]; ok {
		return c.checkSimple(ctx, spec, in.Secret)
	}
	return Result{Status: StatusNotChecked, Summary: "Not checked for this service."}
}

type simpleSpec struct {
	title   string
	url     string
	header  string
	prefix  string
	headers map[string]string
	// forbiddenIsValid: the service answers 403 to a valid key that lacks
	// the check's scope, and 401 to a bad one.
	forbiddenIsValid bool
}

var simpleChecks = map[string]simpleSpec{
	"openai":     {title: "OpenAI", url: "https://api.openai.com/v1/models", header: "Authorization", prefix: "Bearer "},
	"anthropic":  {title: "Anthropic", url: "https://api.anthropic.com/v1/models", header: "x-api-key", headers: map[string]string{"anthropic-version": "2023-06-01"}},
	"gemini":     {title: "Gemini", url: "https://generativelanguage.googleapis.com/v1beta/models?pageSize=1", header: "x-goog-api-key"},
	"groq":       {title: "Groq", url: "https://api.groq.com/openai/v1/models", header: "Authorization", prefix: "Bearer "},
	"mistral":    {title: "Mistral", url: "https://api.mistral.ai/v1/models", header: "Authorization", prefix: "Bearer "},
	"cohere":     {title: "Cohere", url: "https://api.cohere.com/v1/models?page_size=1", header: "Authorization", prefix: "Bearer "},
	"openrouter": {title: "OpenRouter", url: "https://openrouter.ai/api/v1/auth/key", header: "Authorization", prefix: "Bearer "},
	"deepseek":   {title: "DeepSeek", url: "https://api.deepseek.com/models", header: "Authorization", prefix: "Bearer "},
	"cerebras":   {title: "Cerebras", url: "https://api.cerebras.ai/v1/models", header: "Authorization", prefix: "Bearer "},
	"together":   {title: "Together", url: "https://api.together.xyz/v1/models", header: "Authorization", prefix: "Bearer "},
	"moonshotai": {title: "Moonshot AI", url: "https://api.moonshot.ai/v1/models", header: "Authorization", prefix: "Bearer "},
	"xai":        {title: "xAI", url: "https://api.x.ai/v1/models", header: "Authorization", prefix: "Bearer "},
	// /v1/credits is free, returns 200 even at zero balance, and rejects
	// missing, malformed and unknown abl_ keys with 401; /v1/models falls back
	// to the public catalog (200) for unknown well-formed abl_ keys.
	"refuseless":    {title: "Refuseless", url: "https://api.refuseless.com/v1/credits", header: "Authorization", prefix: "Bearer "},
	"orcarouter":    {title: "OrcaRouter", url: "https://api.orcarouter.ai/v1/models", header: "Authorization", prefix: "Bearer "},
	"huggingface":   {title: "Hugging Face", url: "https://huggingface.co/api/whoami-v2", header: "Authorization", prefix: "Bearer "},
	"hetzner-cloud": {title: "Hetzner Cloud", url: "https://api.hetzner.cloud/v1/servers?per_page=1", header: "Authorization", prefix: "Bearer "},
	"vultr":         {title: "Vultr", url: "https://api.vultr.com/v2/account", header: "Authorization", prefix: "Bearer "},
	"e2b":           {title: "E2B", url: "https://api.e2b.app/v2/sandboxes?limit=1", header: "X-API-Key"},
	"polar":         {title: "Polar", url: "https://api.polar.sh/v1/organizations/?limit=1", header: "Authorization", prefix: "Bearer ", forbiddenIsValid: true},
	"polar-sandbox": {title: "Polar sandbox", url: "https://sandbox-api.polar.sh/v1/organizations/?limit=1", header: "Authorization", prefix: "Bearer ", forbiddenIsValid: true},
	"fishaudio":     {title: "Fish Audio", url: "https://api.fish.audio/apikey/self", header: "Authorization", prefix: "Bearer "},
	"scaleway":      {title: "Scaleway", url: "https://api.scaleway.com/iam/v1alpha1/api-keys?page_size=1", header: "X-Auth-Token", forbiddenIsValid: true},
	"meta":          {title: "Meta", url: "https://api.meta.ai/v1/models", header: "Authorization", prefix: "Bearer "},
}

func (c *Checker) do(ctx context.Context, method, rawURL string, body []byte, headers map[string]string) (int, []byte, error) {
	var r io.Reader
	if len(body) > 0 {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, r)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, data, nil
}

func (c *Checker) checkSimple(ctx context.Context, spec simpleSpec, secret []byte) Result {
	headers := map[string]string{spec.header: spec.prefix + string(secret)}
	for k, v := range spec.headers {
		headers[k] = v
	}
	status, _, err := c.do(ctx, http.MethodGet, spec.url, nil, headers)
	if err != nil {
		return Result{Status: StatusFailed, Summary: fmt.Sprintf("Could not reach %s.", spec.title)}
	}
	if status >= 200 && status < 300 || status == http.StatusForbidden && spec.forbiddenIsValid {
		return Result{Status: StatusOK, Summary: fmt.Sprintf("Valid %s key.", spec.title)}
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return Result{Status: StatusFailed, Summary: fmt.Sprintf("%s refused the key (HTTP %d).", spec.title, status)}
	}
	return Result{Status: StatusFailed, Summary: fmt.Sprintf("%s answered HTTP %d.", spec.title, status)}
}

func (c *Checker) checkGitHub(ctx context.Context, secret []byte) Result {
	headers := map[string]string{
		"Authorization": "token " + string(secret),
		"Accept":        "application/vnd.github+json",
	}
	status, body, err := c.do(ctx, http.MethodGet, "https://api.github.com/user", nil, headers)
	if err != nil {
		return Result{Status: StatusFailed, Summary: "Could not reach GitHub."}
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return Result{Status: StatusFailed, Summary: fmt.Sprintf("GitHub refused the token (HTTP %d).", status)}
	}
	if status < 200 || status >= 300 {
		return Result{Status: StatusFailed, Summary: fmt.Sprintf("GitHub answered HTTP %d.", status)}
	}
	var user struct {
		Login string `json:"login"`
	}
	if json.Unmarshal(body, &user) == nil && validLabel(user.Login) {
		return Result{Status: StatusOK, Summary: fmt.Sprintf("Valid for GitHub user %s.", user.Login)}
	}
	return Result{Status: StatusOK, Summary: "Valid GitHub token."}
}

// slackError is an error code Slack answers, such as invalid_auth.
var slackError = regexp.MustCompile(`^[a-z_]{1,64}$`)

// checkSlack calls auth.test, which every token may call and which answers
// 200 with ok false for a token Slack refuses.
func (c *Checker) checkSlack(ctx context.Context, secret []byte, kind slack.Kind) Result {
	if err := slack.CheckToken(secret, kind); err != nil {
		return Result{Status: StatusFailed, Summary: fmt.Sprintf("Not %s: %s.", kind.Name(), err)}
	}
	status, body, err := c.do(ctx, http.MethodGet, "https://"+slack.APIHost+"/api/auth.test", nil, map[string]string{"Authorization": "Bearer " + string(secret)})
	if err != nil {
		return Result{Status: StatusFailed, Summary: "Could not reach Slack."}
	}
	var answer struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
		Team  string `json:"team"`
		User  string `json:"user"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &answer) != nil {
		return Result{Status: StatusFailed, Summary: fmt.Sprintf("Slack answered HTTP %d.", status)}
	}
	if !answer.OK {
		if slackError.MatchString(answer.Error) {
			return Result{Status: StatusFailed, Summary: fmt.Sprintf("Slack refused the token (%s).", answer.Error)}
		}
		return Result{Status: StatusFailed, Summary: "Slack refused the token."}
	}
	if validLabel(answer.User) && validLabel(answer.Team) {
		return Result{Status: StatusOK, Summary: fmt.Sprintf("Valid for %s in the Slack workspace %s.", answer.User, answer.Team)}
	}
	return Result{Status: StatusOK, Summary: "Valid Slack token."}
}

func (c *Checker) checkGoogleSearchConsole(ctx context.Context, secret []byte) Result {
	root, err := gcp.ParseRoot(secret)
	if err != nil {
		return Result{Status: StatusFailed, Summary: "Not a valid Google credential JSON file."}
	}
	var scopes []string
	if root.Kind == gcp.KindServiceAccount {
		scopes = []string{gcp.ScopeWebmastersReadOnly}
	}
	ex := gcp.NewExchanger(c.client, c.now)
	defer ex.Clear()
	token, err := ex.Token(ctx, "keycheck", root, scopes)
	if err != nil {
		if errors.Is(err, gcp.ErrRootRefused) {
			return Result{Status: StatusFailed, Summary: "Google refused the credential."}
		}
		return Result{Status: StatusFailed, Summary: "Could not get a Google access token."}
	}
	defer clear(token)
	status, _, err := c.do(ctx, http.MethodGet, "https://"+gcp.SearchConsoleHost+"/webmasters/v3/sites", nil, map[string]string{
		"Authorization": "Bearer " + string(token),
	})
	if err != nil {
		return Result{Status: StatusFailed, Summary: "Could not reach Google Search Console."}
	}
	if status >= 200 && status < 300 {
		if root.Kind == gcp.KindServiceAccount && validLabel(root.ClientEmail) {
			return Result{Status: StatusOK, Summary: fmt.Sprintf("Valid Google Search Console credential for %s.", root.ClientEmail)}
		}
		return Result{Status: StatusOK, Summary: "Valid Google Search Console credential."}
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return Result{Status: StatusFailed, Summary: fmt.Sprintf("Google Search Console refused the credential (HTTP %d).", status)}
	}
	return Result{Status: StatusFailed, Summary: fmt.Sprintf("Google Search Console answered HTTP %d.", status)}
}

func (c *Checker) checkAWS(ctx context.Context, secret []byte) Result {
	kp, err := sigv4.ParseSecret(secret)
	if err != nil {
		return Result{Status: StatusFailed, Summary: "Not a valid AWS access key pair."}
	}
	const endpoint = "https://sts.amazonaws.com/"
	body := []byte("Action=GetCallerIdentity&Version=2011-06-15")
	sum := sha256.Sum256(body)
	u, _ := url.Parse(endpoint)
	signed, err := sigv4.Sign(sigv4.Request{
		Method:     http.MethodPost,
		URL:        u,
		Header:     map[string]string{"content-type": "application/x-www-form-urlencoded"},
		BodySHA256: hex.EncodeToString(sum[:]),
	}, kp, c.now())
	if err != nil {
		return Result{Status: StatusFailed, Summary: "Could not sign AWS GetCallerIdentity."}
	}
	headers := map[string]string{
		"Content-Type":  "application/x-www-form-urlencoded",
		"X-Amz-Date":    signed.AmzDate,
		"Authorization": signed.Authorization,
	}
	status, data, err := c.do(ctx, http.MethodPost, endpoint, body, headers)
	if err != nil {
		return Result{Status: StatusFailed, Summary: "Could not reach AWS STS."}
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return Result{Status: StatusFailed, Summary: fmt.Sprintf("AWS refused the key pair (HTTP %d).", status)}
	}
	if status < 200 || status >= 300 {
		return Result{Status: StatusFailed, Summary: fmt.Sprintf("AWS STS answered HTTP %d.", status)}
	}
	var resp struct {
		Account string `xml:"GetCallerIdentityResult>Account"`
	}
	if xml.Unmarshal(data, &resp) == nil && validAccountID(resp.Account) {
		return Result{Status: StatusOK, Summary: fmt.Sprintf("Valid AWS key for account %s.", resp.Account)}
	}
	return Result{Status: StatusOK, Summary: "Valid AWS key."}
}

type cfEnvelope struct {
	Success bool `json:"success"`
	Errors  []struct {
		Code int `json:"code"`
	} `json:"errors"`
}

func cfFailDetail(status int, body []byte) string {
	var env cfEnvelope
	if json.Unmarshal(body, &env) == nil && len(env.Errors) > 0 && env.Errors[0].Code != 0 {
		return fmt.Sprintf("HTTP %d, code %d", status, env.Errors[0].Code)
	}
	return fmt.Sprintf("HTTP %d", status)
}

type cfPermCheck struct {
	name        string
	needsAcc    bool
	accountPath string // path under /client/v4/accounts/{id}
	zoneCheck   bool
	dnsCheck    bool
}

var cfPermissionChecks = map[string]cfPermCheck{
	"workers_ai":         {name: "Workers AI", needsAcc: true, accountPath: "/ai/models/search?per_page=1"},
	"ai":                 {name: "Workers AI", needsAcc: true, accountPath: "/ai/models/search?per_page=1"},
	"workers_scripts":    {name: "Workers Scripts", needsAcc: true, accountPath: "/workers/scripts"},
	"workers_kv_storage": {name: "Workers KV", needsAcc: true, accountPath: "/storage/kv/namespaces?per_page=1"},
	"workers_r2":         {name: "Workers R2", needsAcc: true, accountPath: "/r2/buckets"},
	"d1":                 {name: "D1", needsAcc: true, accountPath: "/d1/database?per_page=1"},
	"queues":             {name: "Queues", needsAcc: true, accountPath: "/queues?per_page=1"},
	"page":               {name: "Pages", needsAcc: true, accountPath: "/pages/projects?per_page=1"},
	"stream":             {name: "Stream", needsAcc: true, accountPath: "/stream?limit=1"},
	"images":             {name: "Images", needsAcc: true, accountPath: "/images/v1?per_page=1"},
	"account_api_tokens": {name: "Account API Tokens", needsAcc: true, accountPath: "/tokens?per_page=1"},
	"account_settings":   {name: "Account Settings", needsAcc: true, accountPath: ""},
	"zone":               {name: "Zones", zoneCheck: true},
	"dns":                {name: "DNS", dnsCheck: true},
}

func (c *Checker) checkCloudflare(ctx context.Context, in Input) Result {
	headers := map[string]string{"Authorization": "Bearer " + string(in.Secret)}
	// Account tokens answer /accounts and /accounts/{id}/tokens/verify, while
	// user tokens answer /user/tokens/verify (docs/design/cloudflare.md).
	accStatus, accBody, err := c.do(ctx, http.MethodGet, "https://api.cloudflare.com/client/v4/accounts?per_page=5", nil, headers)
	if err != nil {
		return Result{Status: StatusFailed, Summary: "Could not reach Cloudflare."}
	}
	var accID, accName string
	if accStatus >= 200 && accStatus < 300 {
		var accs struct {
			Success bool `json:"success"`
			Result  []struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"result"`
		}
		if json.Unmarshal(accBody, &accs) == nil && accs.Success && len(accs.Result) > 0 && validHexID(accs.Result[0].ID) {
			accID, accName = accs.Result[0].ID, accs.Result[0].Name
		}
	}
	verifyOK := false
	verifyDetail := ""
	if accID != "" {
		st, body, err := c.do(ctx, http.MethodGet, "https://api.cloudflare.com/client/v4/accounts/"+accID+"/tokens/verify", nil, headers)
		if err == nil {
			verifyOK, verifyDetail = checkCFVerify(st, body)
		}
	}
	if !verifyOK {
		st, body, err := c.do(ctx, http.MethodGet, "https://api.cloudflare.com/client/v4/user/tokens/verify", nil, headers)
		if err != nil {
			return Result{Status: StatusFailed, Summary: "Could not reach Cloudflare."}
		}
		ok, detail := checkCFVerify(st, body)
		if ok {
			verifyOK = true
		} else if verifyDetail == "" {
			verifyDetail = detail
		}
	}
	if !verifyOK {
		return Result{Status: StatusFailed, Summary: fmt.Sprintf("Cloudflare refused the token (%s).", verifyDetail)}
	}

	// Collect requested permission checks from SecretPage and env names.
	var checks []cfPermCheck
	addCheck := func(pc cfPermCheck) {
		if !slices.ContainsFunc(checks, func(x cfPermCheck) bool { return x.name == pc.name }) {
			checks = append(checks, pc)
		}
	}
	for _, p := range presets.CloudflarePermissionsOf(in.SecretPage) {
		if pc, ok := cfPermissionChecks[p.Key]; ok {
			addCheck(pc)
		}
	}
	for _, name := range in.Env {
		if strings.Contains(strings.ToUpper(name), "WORKERS_AI") {
			addCheck(cfPermissionChecks["workers_ai"])
		}
	}

	var items []Item
	var failed []string
	var passed []string
	for _, pc := range checks {
		item := c.runCFPermCheck(ctx, headers, accID, pc)
		items = append(items, item)
		if item.Status == StatusOK {
			passed = append(passed, pc.name)
		} else {
			failed = append(failed, fmt.Sprintf("%s (%s)", pc.name, item.Detail))
		}
	}
	if len(failed) > 0 {
		return Result{
			Status:  StatusFailed,
			Summary: fmt.Sprintf("Token is active, but Cloudflare refused %s.", strings.Join(failed, ", ")),
			Checks:  items,
		}
	}
	base := "Active Cloudflare token"
	if validLabel(accName) {
		base += " on " + accName
	}
	if len(passed) > 0 {
		return Result{Status: StatusOK, Summary: fmt.Sprintf("%s; checked %s.", base, strings.Join(passed, ", ")), Checks: items}
	}
	return Result{Status: StatusOK, Summary: base + "."}
}

func checkCFVerify(status int, body []byte) (bool, string) {
	if status < 200 || status >= 300 {
		return false, cfFailDetail(status, body)
	}
	var resp struct {
		cfEnvelope
		Result struct {
			Status string `json:"status"`
		} `json:"result"`
	}
	if json.Unmarshal(body, &resp) != nil || !resp.Success {
		return false, cfFailDetail(status, body)
	}
	if resp.Result.Status != "" && resp.Result.Status != "active" {
		return false, "status " + resp.Result.Status
	}
	return true, ""
}

func (c *Checker) runCFPermCheck(ctx context.Context, headers map[string]string, accID string, pc cfPermCheck) Item {
	if pc.needsAcc {
		if accID == "" {
			return Item{Name: pc.name, Status: StatusFailed, Detail: "no account visible"}
		}
		st, body, err := c.do(ctx, http.MethodGet, "https://api.cloudflare.com/client/v4/accounts/"+accID+pc.accountPath, nil, headers)
		if err != nil {
			return Item{Name: pc.name, Status: StatusFailed, Detail: "request failed"}
		}
		var env cfEnvelope
		if st >= 200 && st < 300 && json.Unmarshal(body, &env) == nil && env.Success {
			return Item{Name: pc.name, Status: StatusOK}
		}
		return Item{Name: pc.name, Status: StatusFailed, Detail: cfFailDetail(st, body)}
	}
	st, body, err := c.do(ctx, http.MethodGet, "https://api.cloudflare.com/client/v4/zones?per_page=1", nil, headers)
	if err != nil {
		return Item{Name: pc.name, Status: StatusFailed, Detail: "request failed"}
	}
	var zones struct {
		cfEnvelope
		Result []struct {
			ID string `json:"id"`
		} `json:"result"`
	}
	if st < 200 || st >= 300 || json.Unmarshal(body, &zones) != nil || !zones.Success {
		return Item{Name: pc.name, Status: StatusFailed, Detail: cfFailDetail(st, body)}
	}
	if pc.zoneCheck || len(zones.Result) == 0 || !validHexID(zones.Result[0].ID) {
		return Item{Name: pc.name, Status: StatusOK}
	}
	st, body, err = c.do(ctx, http.MethodGet, "https://api.cloudflare.com/client/v4/zones/"+zones.Result[0].ID+"/dns_records?per_page=1", nil, headers)
	if err != nil {
		return Item{Name: pc.name, Status: StatusFailed, Detail: "request failed"}
	}
	var env cfEnvelope
	if st >= 200 && st < 300 && json.Unmarshal(body, &env) == nil && env.Success {
		return Item{Name: pc.name, Status: StatusOK}
	}
	return Item{Name: pc.name, Status: StatusFailed, Detail: cfFailDetail(st, body)}
}

func validHexID(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

func validAccountID(s string) bool {
	if len(s) != 12 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func validLabel(s string) bool {
	if len(s) == 0 || len(s) > 80 {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}
