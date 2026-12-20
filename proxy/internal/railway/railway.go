// Package railway is what the proxy process knows of Railway's API on
// backboard.railway.com (docs/design/railway.md §7, §8.3): its two routes,
// the error envelopes every refusal and every deny of the gate railway there
// takes, and the fetch budget and rate limit floor of the gate's lookups.
// Pure.
package railway

import (
	"bytes"
	"encoding/json"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Host is the one host of Railway's API.
const Host = "backboard.railway.com"

// Gate is the gate id of the gate railway, which both Railway presets carry.
const Gate = "railway"

// GraphQLPath is the path of Railway's public GraphQL API, which every
// Railway CLI call but railway up's upload posts to, and the gate's lookups
// too.
const GraphQLPath = "/graphql/v2"

// ProjectTokenHeader is the request header that carries a project token,
// where the preset railway-project injects it.
const ProjectTokenHeader = "project-access-token"

// upPath is the escaped path of railway up's upload,
// POST /project/{project id}/environment/{environment id}/up.
var upPath = regexp.MustCompile(`^/project/[^/]+/environment/[^/]+/up$`)

// UpRoute reports whether method and path, escaped and without query, are
// railway up's upload, whose body is a gzip tarball and whose refusals the
// CLI prints only as a 400 with a JSON message (src/controllers/upload.rs
// upload_deploy_tarball).
func UpRoute(method, path string) bool {
	return method == http.MethodPost && upPath.MatchString(path)
}

const (
	// CodeDenied is the extensions.code of every scro refusal and deny on
	// the GraphQL route but an ask refusal.
	CodeDenied = "SCRO_DENIED"
	// CodeApprovalPending is the extensions.code of an ask refusal, whose
	// extensions name the approval.
	CodeApprovalPending = "SCRO_APPROVAL_PENDING"
)

// Phrases are what the Railway CLI looks for, lowercased, in an error's
// message: "not authorized" turns it into a login prompt and "project token
// not found" into a bad RAILWAY_TOKEN (src/client.rs parse_graphql_response).
// No scro message on Host holds either, in any case.
var Phrases = []string{"not authorized", "project token not found"}

// Misread reports whether the Railway CLI would read msg as one of Phrases
// rather than print it. The CLI lowercases with Unicode's full mapping;
// strings.ToLower's simple mapping takes every rune that maps to an ASCII
// letter there, and the Kelvin sign besides.
func Misread(msg string) bool {
	lower := strings.ToLower(msg)
	for _, p := range Phrases {
		if strings.Contains(lower, p) {
			return true
		}
	}
	return false
}

// Extensions are a GraphQL error's extensions in a scro refusal: the code,
// and for an ask refusal the approval.
type Extensions struct {
	Code     string `json:"code"`
	Approval string `json:"approval,omitempty"`
}

// Entry is the one member of the envelope's errors.
type Entry struct {
	Message    string     `json:"message"`
	Extensions Extensions `json:"extensions"`
}

// ErrorBody is GraphQL's error envelope as Railway answers it (docs/formats.md
// "Deny shapes", Railway): data null and one error with message, its
// extensions code and, when approval is set, the approval. The CLI prints
// errors[0].message only. HTML characters stay raw.
func ErrorBody(code, message, approval string) []byte {
	v := struct {
		Data   *struct{} `json:"data"`
		Errors []Entry   `json:"errors"`
	}{nil, []Entry{{message, Extensions{code, approval}}}}
	return encode(v)
}

// UpErrorBody is the refusal on the up route, {"message": message}, the one
// shape whose message the CLI prints there.
func UpErrorBody(message string) []byte {
	return encode(struct {
		Message string `json:"message"`
	}{message})
}

func encode(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

const (
	// FetchPerMinute is the gate railway's fetch budget when
	// SCRO_PROXY_GATE_RAILWAY_FETCH_GET_PER_MINUTE is unset: every lookup is
	// a POST, and Railway allows 100 requests an hour on Free, 1,000 on
	// Hobby, which the person's own CLI and dashboard share
	// (docs/design/railway.md §8.3).
	FetchPerMinute = 20
	// RateLimitFloor is the X-RateLimit-Remaining under which the gate's
	// fetches stop until Railway's window resets.
	RateLimitFloor = 50
	// defaultPause is the stop when Railway names no reset the fetch reads.
	defaultPause = time.Minute
	// maxPause is Railway's window, RateLimit-Policy "default";q=1000;w=3600.
	maxPause = time.Hour
)

// Pause returns until when the gate's fetches stop after Railway answered
// one with status and headers h, lowercase names as the fetch returns them,
// and whether they stop: on a 429, or with x-ratelimit-remaining under
// RateLimitFloor. They stop for retry-after seconds, else until
// x-ratelimit-reset, else a minute, at most an hour.
func Pause(status int, h map[string]string, now time.Time) (time.Time, bool) {
	remaining, err := strconv.Atoi(strings.TrimSpace(h["x-ratelimit-remaining"]))
	if status != http.StatusTooManyRequests && (err != nil || remaining >= RateLimitFloor) {
		return time.Time{}, false
	}
	wait := defaultPause
	if s, err := strconv.ParseInt(strings.TrimSpace(h["retry-after"]), 10, 64); err == nil && s > 0 {
		wait = time.Duration(min(s, int64(maxPause/time.Second))) * time.Second
	} else if d, ok := resetIn(h["x-ratelimit-reset"], now); ok {
		wait = d
	}
	return now.Add(min(wait, maxPause)), true
}

// resetIn reads x-ratelimit-reset: Unix milliseconds, Unix seconds, seconds
// from now, an HTTP date or RFC 3339. Railway sends RFC 3339 with
// milliseconds on an authenticated answer, such as 2026-12-02T05:19:31.041Z
// (docs/design/railway.md §10). It returns the time left, which must be
// positive.
func resetIn(v string, now time.Time) (time.Duration, bool) {
	v = strings.TrimSpace(v)
	var at time.Time
	if n, err := strconv.ParseInt(v, 10, 64); err == nil {
		switch {
		case n >= 1e12:
			at = time.UnixMilli(n)
		case n >= 1e9:
			at = time.Unix(n, 0)
		default:
			at = now.Add(time.Duration(min(max(n, 0), int64(maxPause/time.Second))) * time.Second)
		}
	} else if t, err := http.ParseTime(v); err == nil {
		at = t
	} else if t, err := time.Parse(time.RFC3339, v); err == nil {
		at = t
	}
	if d := at.Sub(now); !at.IsZero() && d > 0 {
		return d, true
	}
	return 0, false
}
