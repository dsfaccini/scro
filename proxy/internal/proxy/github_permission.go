package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/dsfaccini/scro/proxy/internal/store"
)

const (
	githubErrorPeekBytes   = 64 << 10
	maxAcceptedPermissions = 16
)

type restoredBody struct {
	io.Reader
	io.Closer
}

// githubMissingPermission detects a GitHub 403 caused by the vaulted token
// lacking a fine-grained permission (or repository access). It inspects
// X-Accepted-GitHub-Permissions only when the response is not a rate-limit 403
// and the JSON error message confirms a token-permission refusal; any other 403
// has its peeked bytes restored to resp.Body unchanged.
func githubMissingPermission(req *http.Request, cred store.Credential, resp *http.Response) (string, bool) {
	if cred.Gate != "github" || resp.StatusCode != http.StatusForbidden || req.Method == http.MethodHead {
		return "", false
	}
	if resp.Header.Get("X-RateLimit-Remaining") == "0" || resp.Header.Get("Retry-After") != "" {
		return "", false
	}
	perms := parseAcceptedGitHubPermissions(resp.Header.Values("X-Accepted-GitHub-Permissions"))
	if perms == "" {
		return "", false
	}
	orig := resp.Body
	peek, err := io.ReadAll(io.LimitReader(orig, githubErrorPeekBytes+1))
	if err != nil || len(peek) > githubErrorPeekBytes {
		resp.Body = restoredBody{Reader: io.MultiReader(bytes.NewReader(peek), orig), Closer: orig}
		return "", false
	}
	var payload struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(peek, &payload) != nil || !isGitHubTokenPermissionError(payload.Message) {
		resp.Body = restoredBody{Reader: io.MultiReader(bytes.NewReader(peek), orig), Closer: orig}
		return "", false
	}
	return perms, true
}

func isGitHubTokenPermissionError(message string) bool {
	msg := strings.TrimSpace(message)
	return strings.EqualFold(msg, "Resource not accessible by personal access token") ||
		strings.EqualFold(msg, "Resource not accessible by integration")
}

// parseAcceptedGitHubPermissions extracts validated name=level pairs from
// GitHub's X-Accepted-GitHub-Permissions header, preserving comma (AND) and
// semicolon (OR) grouping while discarding non-permission tokens or malformed
// input.
func parseAcceptedGitHubPermissions(values []string) string {
	raw := strings.Join(values, ", ")
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	var groups []string
	total := 0
	for _, group := range strings.Split(raw, ";") {
		var items []string
		for _, item := range strings.Split(group, ",") {
			if total >= maxAcceptedPermissions {
				break
			}
			name, level, ok := strings.Cut(strings.TrimSpace(item), "=")
			if !ok {
				continue
			}
			name = strings.TrimSpace(name)
			level = strings.TrimSpace(level)
			if !validGitHubPermissionName(name) || !validGitHubPermissionLevel(level) {
				continue
			}
			pair := name + "=" + level
			if !slices.Contains(items, pair) {
				items = append(items, pair)
				total++
			}
		}
		if len(items) == 0 {
			continue
		}
		joined := strings.Join(items, ", ")
		if !slices.Contains(groups, joined) {
			groups = append(groups, joined)
		}
	}
	return strings.Join(groups, "; ")
}

func validGitHubPermissionName(name string) bool {
	if len(name) == 0 || len(name) > 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if i == 0 {
			if !isLower {
				return false
			}
			continue
		}
		if !isLower && !isDigit && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func validGitHubPermissionLevel(level string) bool {
	return level == "read" || level == "write" || level == "admin"
}
