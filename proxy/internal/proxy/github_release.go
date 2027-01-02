package proxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/dsfaccini/scro/proxy/internal/presets"
)

const githubHost = "github.com:443"

// isPublicGitHubReleaseRequest reports whether req on s is a machine-authenticated
// HTTPS GET to github.com/<OWNER>/<REPO>/releases/download/<TAG>/<ASSET> with
// no query string, no upgrade, and a canonical 6-segment path.
func isPublicGitHubReleaseRequest(s *session, req *http.Request) bool {
	if s.route != routeCredentialed || s.host != githubHost || req.Method != http.MethodGet || isUpgrade(req) {
		return false
	}
	return isPublicGitHubReleasePath(req.RequestURI)
}

// isPublicGitHubReleasePath checks that raw is an origin-form path with no
// query string or fragment and exact segments
// /<OWNER>/<REPO>/releases/download/<TAG>/<ASSET>.
func isPublicGitHubReleasePath(raw string) bool {
	if !strings.HasPrefix(raw, "/") || strings.ContainsAny(raw, "?#") {
		return false
	}
	segs := strings.Split(raw[1:], "/")
	if len(segs) != 6 {
		return false
	}
	owner, repo, rel, dl, tag, asset := segs[0], segs[1], segs[2], segs[3], segs[4], segs[5]
	if rel != "releases" || dl != "download" {
		return false
	}
	if !isGitHubOwnerOrRepoSegment(owner) || !isGitHubOwnerOrRepoSegment(repo) {
		return false
	}
	return isPublicReleaseSegment(tag) && isPublicReleaseSegment(asset)
}

func isGitHubOwnerOrRepoSegment(s string) bool {
	if s == "" || s == "." || s == ".." {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func isPublicReleaseSegment(s string) bool {
	if s == "" || s == "." || s == ".." {
		return false
	}
	var decoded []byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '%' {
			if !isReleasePathChar(c) {
				return false
			}
			decoded = append(decoded, c)
			continue
		}
		if i+2 >= len(s) {
			return false
		}
		hi, ok1 := hexVal(s[i+1])
		lo, ok2 := hexVal(s[i+2])
		if !ok1 || !ok2 {
			return false
		}
		b := hi<<4 | lo
		if isUnreservedByte(b) || b == '/' || b == '\\' || b == '%' || b == ';' || b < 0x20 || b == 0x7f {
			return false
		}
		decoded = append(decoded, b)
		i += 2
	}
	return utf8.Valid(decoded) && string(decoded) != "." && string(decoded) != ".."
}

func isReleasePathChar(c byte) bool {
	if isUnreservedByte(c) {
		return true
	}
	switch c {
	case '!', '$', '&', '\'', '(', ')', '*', '+', ',', '=', ':', '@':
		return true
	}
	return false
}

func isUnreservedByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~'
}

func hexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

// validateGitHubReleaseRedirect validates that resp is an HTTP 302 or 307
// redirect whose single Location header is an HTTPS URL targeting the exact
// host presets.ReleaseAssetsHost (no port or :443, no userinfo, no fragment).
// detail never includes the raw Location header value, path, or query string.
func validateGitHubReleaseRedirect(resp *http.Response) (location, detail string, ok bool) {
	if resp.StatusCode != http.StatusFound && resp.StatusCode != http.StatusTemporaryRedirect {
		return "", "upstream returned status " + strconv.Itoa(resp.StatusCode), false
	}
	locs := resp.Header.Values("Location")
	if len(locs) != 1 {
		return "", "redirect response has " + strconv.Itoa(len(locs)) + " Location headers", false
	}
	loc := locs[0]
	if loc == "" {
		return "", "redirect Location is empty", false
	}
	for i := 0; i < len(loc); i++ {
		if loc[i] <= 0x20 || loc[i] >= 0x7f || loc[i] == '\\' {
			return "", "redirect Location contains invalid characters", false
		}
	}
	if strings.Contains(loc, "#") {
		return "", "redirect Location contains a fragment", false
	}
	if !strings.HasPrefix(loc, "https://") {
		return "", "redirect Location is not an https URL", false
	}
	u, err := url.Parse(loc)
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.Fragment != "" || !strings.HasPrefix(u.Path, "/") {
		return "", "redirect Location is malformed", false
	}
	lowerHost := strings.ToLower(u.Host)
	if lowerHost != presets.ReleaseAssetsHost && lowerHost != presets.ReleaseAssetsHost+":443" {
		return "", "redirect Location host is not " + presets.ReleaseAssetsHost, false
	}
	return loc, "", true
}

// servePublicGitHubRelease sends a machine-authenticated anonymous HTTPS GET
// for a public GitHub release asset without any vaulted credential, client
// Authorization, or Cookie, and returns only a validated HTTPS 302/307
// redirect to presets.ReleaseAssetsHost.
func (p *Proxy) servePublicGitHubRelease(ctx context.Context, bw *bufio.Writer, req *http.Request, s *session, l requestLog) bool {
	tok, err := p.sessionToken(s, false)
	if expired, ok := errors.AsType[tokenExpiredError](err); ok {
		return p.rejectWith(bw, req, s, refTokenExpired, expiredMessage(expired.at), "", &l)
	}
	if err != nil {
		return p.reject(bw, req, s, refTokenInvalid, err.Error(), &l)
	}
	l.agent = tok.CanonicalAgentID()
	if f := p.blockFault(s, tok); f != nil {
		return p.rejectFault(bw, req, s, *f, &l)
	}
	fwd, err := forwarded(req.Header, headerSet{})
	if err != nil {
		return p.reject(bw, req, s, headerRefusal(err), "", &l)
	}
	u, err := exactURL("https", s.urlHost, req.RequestURI)
	if err != nil {
		return p.reject(bw, req, s, refTargetNotExact, "", &l)
	}
	body, held, kind, err := p.readBody(bw, req)
	if err != nil {
		return p.reject(bw, req, s, kind, "", &l)
	}
	defer p.bodies.give(held)
	if len(body) > 0 {
		return p.reject(bw, req, s, refGitHubReleaseBody, "", &l)
	}
	keep := !req.Close && req.ProtoAtLeast(1, 1)
	ctx = s.watch.start(ctx)
	if p.isStopping() {
		return p.reject(bw, req, s, refRestarting, "", &l)
	}
	urlStr := "https://" + s.urlHost + req.RequestURI
	out, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, http.NoBody)
	if err != nil || out.URL.RequestURI() != u.RequestURI() {
		return p.reject(bw, req, s, refTargetNotExact, "", &l)
	}
	out.Header = headerFrom(fwd)
	// Never forward client credentials or cookies on anonymous release downloads.
	out.Header.Del("Authorization")
	out.Header.Del("Proxy-Authorization")
	out.Header.Del("Cookie")
	resp, err := p.upstream.Do(out)
	if clientGone(ctx) {
		if err == nil {
			resp.Body.Close()
		}
		p.logRequest(l, "abandoned", 0, errClientGone.Error())
		return false
	}
	if err != nil {
		return p.reject(bw, req, s, refUpstreamFailed, upstreamError(err, nil), &l)
	}
	defer resp.Body.Close()
	loc, detail, ok := validateGitHubReleaseRedirect(resp)
	if !ok {
		return p.reject(bw, req, s, refGitHubReleaseRedirect, detail, &l)
	}
	// Drain a bounded redirect body prefix so http.Transport can reuse the
	// upstream keep-alive TLS connection without buffering unbounded data.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	p.cfg.Counters.PublicGitHubReleaseRedirect()
	p.logRequest(l, "allow", resp.StatusCode, "public GitHub release redirect to https://"+presets.ReleaseAssetsHost)
	outResp := &http.Response{
		StatusCode:    resp.StatusCode,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Request:       req,
		Header:        http.Header{"Location": {loc}},
		Body:          http.NoBody,
		ContentLength: 0,
		Close:         !keep || p.isStopping(),
	}
	return outResp.Write(bw) == nil && keep && !p.isStopping()
}
