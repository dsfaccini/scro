// Package llm holds the opt-in shared LLM gate id, Tier-1 host allowlist,
// provider mapping, and declared request headers.
package llm

import (
	"fmt"
	"strings"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
)

// Gate is the opt-in gate id for Tier-1 direct LLM credentials.
const Gate = "llm"

// Tier1HostProviders maps each canonical Tier-1 host:port to its provider name.
// Direct LLM presets keep Gate: "" so existing ungated credentials observe zero
// behavior change; a credential opts in explicitly by setting Gate: "llm".
var Tier1HostProviders = map[string]string{
	"api.openai.com:443":                    "openai",
	"api.anthropic.com:443":                 "anthropic",
	"generativelanguage.googleapis.com:443": "gemini",
	"openrouter.ai:443":                     "openrouter",
}

// ProviderOf returns the Tier-1 provider name for a canonical host:port, or ""
// if the host is not in the pinned Tier-1 set.
func ProviderOf(canonicalHost string) string {
	return Tier1HostProviders[canonicalHost]
}

// DeclaredNames are the lowercase non-credential request header names forwarded
// to upstream and the gate process for a credential carrying Gate: "llm".
var DeclaredNames = []string{
	"anthropic-version",
	"anthropic-beta",
	"anthropic-workspace-id",
	"anthropic-user-profile-id",
	"openai-organization",
	"openai-project",
	"openai-beta",
	"x-goog-upload-protocol",
	"x-goog-upload-command",
	"x-goog-upload-offset",
	"x-goog-upload-header-content-length",
	"x-goog-upload-header-content-type",
	"x-goog-upload-file-name",
	"http-referer",
	"x-title",
	"x-openrouter-title",
	"x-openrouter-categories",
}

// Tier1HostsList returns the sorted bare hostnames for error messages.
func Tier1HostsList() string {
	return strings.Join([]string{
		"api.anthropic.com",
		"api.openai.com",
		"generativelanguage.googleapis.com",
		"openrouter.ai",
	}, ", ")
}

// CheckAllow validates rules opting into gate "llm": every host must be in the
// pinned Tier-1 host set on port 443, and all rules of one credential must
// target a single Tier-1 provider.
func CheckAllow(allow []allowlist.Rule) error {
	var provider, firstHost string
	for i, r := range allow {
		h, err := allowlist.CanonicalHost(r.Host)
		if err != nil {
			return fmt.Errorf("allow %d: %w", i, err)
		}
		p := ProviderOf(h)
		if p == "" {
			return fmt.Errorf("allow %d: gate %s accepts Tier-1 hosts only (%s), not %s", i, Gate, Tier1HostsList(), h)
		}
		if provider == "" {
			provider = p
			firstHost = h
		} else if p != provider {
			return fmt.Errorf("allow %d: gate %s credentials must target a single Tier-1 provider; cannot mix %s (%s) and %s (%s)", i, Gate, firstHost, provider, h, p)
		}
	}
	return nil
}
