package proxy

import (
	"bufio"
	"context"
	"errors"
	"net/http"
	"slices"

	"github.com/dsfaccini/scro/proxy/internal/npm"
)

// registryHosts are the hosts of the package registry presets that also
// serve the public.
var registryHosts = []string{npm.Host, "test.pypi.org", "crates.io"}

// publicRegistryRead reports whether req is one a registry answers for
// anyone: a read, or a lookup of npm's audit, with no Authorization. A stored
// credential with ask rules terminates its host for every token, and such a
// request needs none of it: it goes as a blind tunnel would send it, from a
// token without the credential and while the vault is locked too
// (C-package-registry-presets).
func publicRegistryRead(req *http.Request, host string) bool {
	if !slices.Contains(registryHosts, host) || len(req.Header.Values("Authorization")) != 0 {
		return false
	}
	switch req.Method {
	case http.MethodGet, http.MethodHead:
		return true
	case http.MethodPost:
		return host == npm.Host && slices.Contains(npm.AuditPaths, pathOnly(req.RequestURI))
	}
	return false
}

// servePublicRegistryRead sends a publicRegistryRead upstream with no
// credential and no gate call. The token is checked as a CONNECT checks it,
// so the vault may be locked.
func (p *Proxy) servePublicRegistryRead(ctx context.Context, bw *bufio.Writer, req *http.Request, s *session, l requestLog) bool {
	tok, err := p.sessionToken(s, false)
	if expired, ok := errors.AsType[tokenExpiredError](err); ok {
		return p.rejectWith(bw, req, s, refTokenExpired, expiredMessage(expired.at), "", &l)
	}
	if err != nil {
		return p.reject(bw, req, s, refTokenInvalid, err.Error(), &l)
	}
	l.agent = tok.CanonicalAgentID()
	return p.forwardUncredentialed(ctx, bw, req, s, l, nil, "no credential")
}
