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
	defaultTimeout     = 10 * time.Second
	maxResponseBytes   = 64 << 10
	maxCFEnvelopeBytes = 4 << 20
	maxJSONSkipDepth   = 64
	userAgent          = "scro"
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

// CloudflareAccount is one account returned by GET /client/v4/accounts during
// a Cloudflare key check.
type CloudflareAccount struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
}

// CloudflarePolicyState reports whether the active Cloudflare gate policy
// already allows every store-choice action on the token's account.
type CloudflarePolicyState struct {
	AccountID     string `json:"account_id"`
	AccountName   string `json:"account_name,omitempty"`
	Allows        bool   `json:"allows"`
	PolicyVersion *int   `json:"policy_version"`
}

// Result is the answer returned to the vault page before the store tap.
type Result struct {
	Status           Status                 `json:"status"`
	Summary          string                 `json:"summary"`
	Checks           []Item                 `json:"checks,omitempty"`
	Accounts         []CloudflareAccount    `json:"accounts,omitempty"`
	CloudflarePolicy *CloudflarePolicyState `json:"cloudflare_policy,omitempty"`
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
				ForceAttemptHTTP2:   true,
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
	case "elevenlabs":
		return c.checkElevenLabs(ctx, in.Secret)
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
	// GET /-/whoami answers 401 to a bad token (npm lib/utils/get-identity.js).
	"npm":           {title: "npm", url: "https://registry.npmjs.org/-/whoami", header: "Authorization", prefix: "Bearer "},
	"vultr":         {title: "Vultr", url: "https://api.vultr.com/v2/account", header: "Authorization", prefix: "Bearer "},
	"e2b":           {title: "E2B", url: "https://api.e2b.app/v2/sandboxes?limit=1", header: "X-API-Key"},
	"polar":         {title: "Polar", url: "https://api.polar.sh/v1/organizations/?limit=1", header: "Authorization", prefix: "Bearer ", forbiddenIsValid: true},
	"polar-sandbox": {title: "Polar sandbox", url: "https://sandbox-api.polar.sh/v1/organizations/?limit=1", header: "Authorization", prefix: "Bearer ", forbiddenIsValid: true},
	"fishaudio":     {title: "Fish Audio", url: "https://api.fish.audio/apikey/self", header: "Authorization", prefix: "Bearer "},
	"scaleway":      {title: "Scaleway", url: "https://api.scaleway.com/iam/v1alpha1/api-keys?page_size=1", header: "X-Auth-Token", forbiddenIsValid: true},
	"meta":          {title: "Meta", url: "https://api.meta.ai/v1/models", header: "Authorization", prefix: "Bearer "},
}

func (c *Checker) do(ctx context.Context, method, rawURL string, body []byte, headers map[string]string) (int, []byte, bool, error) {
	var r io.Reader
	if len(body) > 0 {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, r)
	if err != nil {
		return 0, nil, false, err
	}
	req.Header.Set("User-Agent", userAgent)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return 0, nil, false, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return resp.StatusCode, nil, false, err
	}
	truncated := len(data) > maxResponseBytes
	if truncated {
		data = data[:maxResponseBytes]
	}
	return resp.StatusCode, data, truncated, nil
}

func (c *Checker) checkSimple(ctx context.Context, spec simpleSpec, secret []byte) Result {
	headers := map[string]string{spec.header: spec.prefix + string(secret)}
	for k, v := range spec.headers {
		headers[k] = v
	}
	status, _, _, err := c.do(ctx, http.MethodGet, spec.url, nil, headers)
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

var (
	elevenLabsStatusPattern = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
	elevenLabsPermPatterns  = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\bmissing the permission\s+([a-z][a-z0-9_]{1,63})\b`),
		regexp.MustCompile(`(?i)\bmissing permission:\s*([a-z][a-z0-9_]{1,63})\b`),
	}
)

// ParseElevenLabsError parses ElevenLabs' JSON error detail object and returns
// a validated status code (such as "missing_permissions" or "invalid_api_key")
// and, when status is "missing_permissions", any validated permission name
// named in detail.message (such as "models_read"). Never returns raw text.
func ParseElevenLabsError(body []byte) (status, missingPerm string) {
	var payload struct {
		Detail struct {
			Status  string `json:"status"`
			Message string `json:"message"`
		} `json:"detail"`
	}
	if json.Unmarshal(body, &payload) != nil {
		return "", ""
	}
	if !elevenLabsStatusPattern.MatchString(payload.Detail.Status) {
		return "", ""
	}
	status = payload.Detail.Status
	if status == "missing_permissions" {
		for _, re := range elevenLabsPermPatterns {
			if m := re.FindStringSubmatch(payload.Detail.Message); len(m) == 2 {
				missingPerm = m[1]
				break
			}
		}
	}
	return status, missingPerm
}

// checkElevenLabs verifies an ElevenLabs key against GET /v1/models.
// Restricted keys that lack models_read answer 401 with detail.status
// "missing_permissions", proving the key authenticated rather than being
// revoked or invalid.
func (c *Checker) checkElevenLabs(ctx context.Context, secret []byte) Result {
	status, body, _, err := c.do(ctx, http.MethodGet, "https://api.elevenlabs.io/v1/models", nil, map[string]string{"xi-api-key": string(secret)})
	if err != nil {
		return Result{Status: StatusFailed, Summary: "Could not reach ElevenLabs."}
	}
	if status >= 200 && status < 300 {
		return Result{Status: StatusOK, Summary: "Valid ElevenLabs key."}
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		elStatus, perm := ParseElevenLabsError(body)
		if elStatus == "missing_permissions" {
			if perm != "" {
				return Result{Status: StatusOK, Summary: fmt.Sprintf("Valid restricted ElevenLabs key (missing %s).", perm)}
			}
			return Result{Status: StatusOK, Summary: "Valid restricted ElevenLabs key (missing permission for /v1/models)."}
		}
		if elStatus != "" {
			return Result{Status: StatusFailed, Summary: fmt.Sprintf("ElevenLabs refused the key (HTTP %d, %s).", status, elStatus)}
		}
		return Result{Status: StatusFailed, Summary: fmt.Sprintf("ElevenLabs refused the key (HTTP %d).", status)}
	}
	return Result{Status: StatusFailed, Summary: fmt.Sprintf("ElevenLabs answered HTTP %d.", status)}
}

func (c *Checker) checkGitHub(ctx context.Context, secret []byte) Result {
	headers := map[string]string{
		"Authorization": "token " + string(secret),
		"Accept":        "application/vnd.github+json",
	}
	status, body, _, err := c.do(ctx, http.MethodGet, "https://api.github.com/user", nil, headers)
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
	status, body, _, err := c.do(ctx, http.MethodGet, "https://"+slack.APIHost+"/api/auth.test", nil, map[string]string{"Authorization": "Bearer " + string(secret)})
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
	status, _, _, err := c.do(ctx, http.MethodGet, "https://"+gcp.SearchConsoleHost+"/webmasters/v3/sites", nil, map[string]string{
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
	status, data, _, err := c.do(ctx, http.MethodPost, endpoint, body, headers)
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

type cfEnvelopeResult struct {
	success    bool
	hasSuccess bool
	errorCode  int
	truncated  bool
	parseErr   error
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func skipAfterToken(dec *json.Decoder, tok json.Token, depth int) error {
	if depth > maxJSONSkipDepth {
		return errors.New("json nesting too deep")
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return err
			}
			if _, ok := key.(string); !ok {
				return errors.New("expected object key")
			}
			if err := skipJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim('}') {
			return errors.New("expected closing brace")
		}
		return nil
	case '[':
		for dec.More() {
			if err := skipJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim(']') {
			return errors.New("expected closing bracket")
		}
		return nil
	default:
		return errors.New("unexpected json delimiter")
	}
}

func skipJSONValue(dec *json.Decoder, depth int) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	return skipAfterToken(dec, tok, depth)
}

func parseCFErrors(dec *json.Decoder) (int, error) {
	tok, err := dec.Token()
	if err != nil {
		return 0, err
	}
	if tok == nil {
		return 0, nil
	}
	if tok != json.Delim('[') {
		return 0, skipAfterToken(dec, tok, 1)
	}
	firstCode := 0
	for dec.More() {
		elem, err := dec.Token()
		if err != nil {
			return firstCode, err
		}
		if elem != json.Delim('{') {
			if err := skipAfterToken(dec, elem, 2); err != nil {
				return firstCode, err
			}
			continue
		}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return firstCode, err
			}
			key, ok := keyTok.(string)
			if !ok {
				return firstCode, errors.New("expected error object key")
			}
			if key == "code" && firstCode == 0 {
				val, err := dec.Token()
				if err != nil {
					return firstCode, err
				}
				if num, ok := val.(json.Number); ok {
					if v, err := num.Int64(); err == nil && v != 0 {
						firstCode = int(v)
					}
					continue
				}
				if err := skipAfterToken(dec, val, 3); err != nil {
					return firstCode, err
				}
				continue
			}
			if err := skipJSONValue(dec, 3); err != nil {
				return firstCode, err
			}
		}
		end, err := dec.Token()
		if err != nil {
			return firstCode, err
		}
		if end != json.Delim('}') {
			return firstCode, errors.New("expected closing brace")
		}
	}
	end, err := dec.Token()
	if err != nil {
		return firstCode, err
	}
	if end != json.Delim(']') {
		return firstCode, errors.New("expected closing bracket")
	}
	return firstCode, nil
}

// parseCFEnvelope streams a Cloudflare v4 JSON envelope within limit bytes,
// skipping large result arrays in O(1) memory so unpaginated endpoints such as
// /workers/scripts succeed on accounts whose payload exceeds maxResponseBytes.
func parseCFEnvelope(r io.Reader, limit int64) cfEnvelopeResult {
	cr := &countingReader{r: io.LimitReader(r, limit+1)}
	dec := json.NewDecoder(cr)
	dec.UseNumber()
	var res cfEnvelopeResult
	finishErr := func(err error) cfEnvelopeResult {
		if cr.n > limit {
			res.truncated = true
		}
		res.parseErr = err
		return res
	}
	tok, err := dec.Token()
	if err != nil {
		return finishErr(err)
	}
	if tok != json.Delim('{') {
		return finishErr(errors.New("expected json object"))
	}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return finishErr(err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return finishErr(errors.New("expected object key"))
		}
		switch key {
		case "success":
			val, err := dec.Token()
			if err != nil {
				return finishErr(err)
			}
			if b, ok := val.(bool); ok {
				res.success = b
				res.hasSuccess = true
			} else if err := skipAfterToken(dec, val, 1); err != nil {
				return finishErr(err)
			}
		case "errors":
			code, err := parseCFErrors(dec)
			if code != 0 && res.errorCode == 0 {
				res.errorCode = code
			}
			if err != nil {
				return finishErr(err)
			}
		default:
			if err := skipJSONValue(dec, 1); err != nil {
				return finishErr(err)
			}
		}
	}
	end, err := dec.Token()
	if err != nil {
		return finishErr(err)
	}
	if end != json.Delim('}') {
		return finishErr(errors.New("expected closing brace"))
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			err = errors.New("unexpected trailing json token")
		}
		return finishErr(err)
	}
	if cr.n > limit {
		res.truncated = true
	}
	return res
}

func (c *Checker) doCFEnvelope(ctx context.Context, method, rawURL string, headers map[string]string) (int, cfEnvelopeResult, error) {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, nil)
	if err != nil {
		return 0, cfEnvelopeResult{}, err
	}
	req.Header.Set("User-Agent", userAgent)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return 0, cfEnvelopeResult{}, err
	}
	defer resp.Body.Close()
	return resp.StatusCode, parseCFEnvelope(resp.Body, maxCFEnvelopeBytes), nil
}

func cfEnvelopeFailDetail(status int, res cfEnvelopeResult) string {
	if res.errorCode != 0 {
		return fmt.Sprintf("HTTP %d, code %d", status, res.errorCode)
	}
	if res.truncated {
		return fmt.Sprintf("HTTP %d, response exceeded size limit", status)
	}
	if status >= 200 && status < 300 {
		if res.parseErr != nil {
			if errors.Is(res.parseErr, io.ErrUnexpectedEOF) || errors.Is(res.parseErr, io.EOF) {
				return fmt.Sprintf("HTTP %d, truncated JSON response", status)
			}
			return fmt.Sprintf("HTTP %d, invalid JSON response", status)
		}
		if res.hasSuccess && !res.success {
			return fmt.Sprintf("HTTP %d, success=false", status)
		}
		return fmt.Sprintf("HTTP %d, unexpected response", status)
	}
	return fmt.Sprintf("HTTP %d", status)
}

func cfFailDetail(status int, body []byte, truncated bool) string {
	res := parseCFEnvelope(bytes.NewReader(body), int64(len(body)))
	if truncated {
		res.truncated = true
	}
	return cfEnvelopeFailDetail(status, res)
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
	"workers_r2":         {name: "Workers R2", needsAcc: true, accountPath: "/r2/buckets?per_page=1"},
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
	accStatus, accBody, _, err := c.do(ctx, http.MethodGet, "https://api.cloudflare.com/client/v4/accounts?per_page=1", nil, headers)
	if err != nil {
		return Result{Status: StatusFailed, Summary: "Could not reach Cloudflare."}
	}
	var accID, accName string
	var accounts []CloudflareAccount
	if accStatus >= 200 && accStatus < 300 {
		var accs struct {
			Success bool `json:"success"`
			Result  []struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"result"`
			ResultInfo struct {
				TotalCount int `json:"total_count"`
			} `json:"result_info"`
		}
		if json.Unmarshal(accBody, &accs) == nil && accs.Success && len(accs.Result) > 0 {
			if validHexID(accs.Result[0].ID) {
				accID, accName = accs.Result[0].ID, accs.Result[0].Name
			}
			for _, a := range accs.Result {
				id := strings.ToLower(a.ID)
				if len(id) != 32 || !validHexID(id) {
					continue
				}
				name := ""
				if validLabel(a.Name) {
					name = a.Name
				}
				accounts = append(accounts, CloudflareAccount{ID: id, Name: name})
			}
			// If Cloudflare returned multiple entries (even if some were malformed)
			// or reports more accounts than this page returned, do not misrepresent
			// a multi-account token as reaching only one account.
			if len(accounts) == 1 && (len(accs.Result) > 1 || accs.ResultInfo.TotalCount > 1) {
				accounts = nil
			}
		}
	}
	verifyOK := false
	verifyDetail := ""
	if accID != "" {
		st, body, trunc, err := c.do(ctx, http.MethodGet, "https://api.cloudflare.com/client/v4/accounts/"+accID+"/tokens/verify", nil, headers)
		if err == nil {
			verifyOK, verifyDetail = checkCFVerify(st, body, trunc)
		}
	}
	if !verifyOK {
		st, body, trunc, err := c.do(ctx, http.MethodGet, "https://api.cloudflare.com/client/v4/user/tokens/verify", nil, headers)
		if err != nil {
			return Result{Status: StatusFailed, Summary: "Could not reach Cloudflare."}
		}
		ok, detail := checkCFVerify(st, body, trunc)
		if ok {
			verifyOK = true
		} else if verifyDetail == "" {
			verifyDetail = detail
		}
	}
	// An account-owned zone-only token may receive no accounts from /accounts
	// and fail /user/tokens/verify; discover its owning account from /zones
	// and verify against /accounts/{id}/tokens/verify.
	if !verifyOK && accID == "" {
		zStatus, zBody, _, err := c.do(ctx, http.MethodGet, "https://api.cloudflare.com/client/v4/zones?per_page=1", nil, headers)
		if err == nil && zStatus >= 200 && zStatus < 300 {
			var zones struct {
				Success bool `json:"success"`
				Result  []struct {
					Account struct {
						ID   string `json:"id"`
						Name string `json:"name"`
					} `json:"account"`
				} `json:"result"`
			}
			if json.Unmarshal(zBody, &zones) == nil && zones.Success && len(zones.Result) > 0 && validHexID(zones.Result[0].Account.ID) {
				candID, candName := zones.Result[0].Account.ID, zones.Result[0].Account.Name
				st, body, trunc, err := c.do(ctx, http.MethodGet, "https://api.cloudflare.com/client/v4/accounts/"+candID+"/tokens/verify", nil, headers)
				if err == nil {
					if ok, _ := checkCFVerify(st, body, trunc); ok {
						verifyOK = true
						accID, accName = candID, candName
					}
				}
			}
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
			Status:   StatusFailed,
			Summary:  fmt.Sprintf("Token is active, but Cloudflare refused %s.", strings.Join(failed, ", ")),
			Checks:   items,
			Accounts: accounts,
		}
	}
	base := "Active Cloudflare token"
	if validLabel(accName) {
		base += " on " + accName
	}
	if len(passed) > 0 {
		return Result{Status: StatusOK, Summary: fmt.Sprintf("%s; checked %s.", base, strings.Join(passed, ", ")), Checks: items, Accounts: accounts}
	}
	return Result{Status: StatusOK, Summary: base + ".", Accounts: accounts}
}

func checkCFVerify(status int, body []byte, truncated bool) (bool, string) {
	if status < 200 || status >= 300 {
		return false, cfFailDetail(status, body, truncated)
	}
	var resp struct {
		cfEnvelope
		Result struct {
			Status string `json:"status"`
		} `json:"result"`
	}
	if truncated || json.Unmarshal(body, &resp) != nil || !resp.Success {
		return false, cfFailDetail(status, body, truncated)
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
		st, env, err := c.doCFEnvelope(ctx, http.MethodGet, "https://api.cloudflare.com/client/v4/accounts/"+accID+pc.accountPath, headers)
		if err != nil {
			return Item{Name: pc.name, Status: StatusFailed, Detail: "request failed"}
		}
		if st >= 200 && st < 300 && !env.truncated && env.parseErr == nil && env.hasSuccess && env.success {
			return Item{Name: pc.name, Status: StatusOK}
		}
		return Item{Name: pc.name, Status: StatusFailed, Detail: cfEnvelopeFailDetail(st, env)}
	}
	st, body, trunc, err := c.do(ctx, http.MethodGet, "https://api.cloudflare.com/client/v4/zones?per_page=1", nil, headers)
	if err != nil {
		return Item{Name: pc.name, Status: StatusFailed, Detail: "request failed"}
	}
	var zones struct {
		cfEnvelope
		Result []struct {
			ID string `json:"id"`
		} `json:"result"`
	}
	if st < 200 || st >= 300 || trunc || json.Unmarshal(body, &zones) != nil || !zones.Success {
		return Item{Name: pc.name, Status: StatusFailed, Detail: cfFailDetail(st, body, trunc)}
	}
	if pc.zoneCheck || len(zones.Result) == 0 || !validHexID(zones.Result[0].ID) {
		return Item{Name: pc.name, Status: StatusOK}
	}
	st, env, err := c.doCFEnvelope(ctx, http.MethodGet, "https://api.cloudflare.com/client/v4/zones/"+zones.Result[0].ID+"/dns_records?per_page=1", headers)
	if err != nil {
		return Item{Name: pc.name, Status: StatusFailed, Detail: "request failed"}
	}
	if st >= 200 && st < 300 && !env.truncated && env.parseErr == nil && env.hasSuccess && env.success {
		return Item{Name: pc.name, Status: StatusOK}
	}
	return Item{Name: pc.name, Status: StatusFailed, Detail: cfEnvelopeFailDetail(st, env)}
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
