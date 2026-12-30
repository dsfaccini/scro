// Package allowlist matches requests against a credential's allow and deny rules.
//
// Matching is pure: no I/O, no clock. See docs/ARCHITECTURE.md, Allowlist, and
// DECISIONS.md D16.
package allowlist

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Rule selects requests by host, method and path. See docs/ARCHITECTURE.md, Allowlist.
type Rule struct {
	// Host is lowercase. Port 443 is implied; any other port is written as host:port.
	Host string `json:"host"`
	// Methods are uppercase HTTP methods and MethodWebSocket, or ["*"] for any
	// HTTP method.
	Methods []string `json:"methods"`
	// Path is a path glob: a "*" segment matches one segment, a "*" beside
	// other characters, as in "app-*", matches zero or more characters within
	// its segment, and a final "**" matches zero or more segments.
	Path string `json:"path"`
}

// Request is the part of a request the allowlist looks at.
type Request struct {
	Method string
	// Host is the host the proxy process will connect to, with an optional port (443 if absent).
	Host string
	// Path is the raw request path before percent-decoding. A query string is
	// allowed and ignored.
	Path string
	// EncodedSlash lets a %2F through inside one path segment, which then
	// matches as one segment, so a "*" still covers all of it. A deny rule
	// also matches the path with each %2F read as a "/", so it holds however
	// the server decodes one. The caller sets it for the rest-json rows of
	// the sigv4 host table, where an ARN in a path label encodes its "/"
	// (docs/design/aws-proxy.md §4), for Cloud Storage, for
	// api.cloudflare.com, for searchconsole.googleapis.com, and for
	// registry.npmjs.org; everywhere else an encoded "/" is refused (D16).
	EncodedSlash bool
	// EncodedURLSegment, when set alongside EncodedSlash, also permits a
	// percent-encoded http:// or https:// URL as one path segment (allowing
	// the "://" after the scheme and an optional single trailing "/", while
	// still refusing dot segments and any other empty segment). Used for
	// searchconsole.googleapis.com {siteUrl} and {feedpath} path segments.
	EncodedURLSegment bool
	// WebSocket marks a WebSocket upgrade, whose Method is GET. An allow rule
	// matches it only by MethodWebSocket; a deny or ask rule matches it on its
	// host and path whatever its methods, since the socket carries the
	// operations of every method there (docs/design/websocket.md §3).
	WebSocket bool
}

// MethodWebSocket is the rule method that names a WebSocket upgrade. A
// request that is not an upgrade never matches it.
const MethodWebSocket = "WEBSOCKET"

// Decision is the allowlist's answer for one request.
type Decision struct {
	Allowed bool
	// Reason names the matching rule or the refusal. It never contains request
	// data, so it is safe for a log line or a 403 body.
	Reason string
	// DenyRule reports that a deny rule matched.
	DenyRule bool
	// AskRule reports that an ask rule matched.
	// Allowed is true alongside AskRule: the proxy process holds the request
	// for the gate process instead of forwarding it directly.
	AskRule bool
	// MatchedRule is the matching deny rule when DenyRule is true, and the
	// matching ask rule when AskRule is true.
	MatchedRule *Rule
}

// FormatRule formats r in the vault page's rule form: "METHODS host/path".
func FormatRule(r Rule) string {
	return strings.Join(r.Methods, ",") + " " + r.Host + r.Path
}

const defaultPort = "443"

// Validate reports whether r is a well-formed rule: a lowercase host with an
// optional port, uppercase methods or ["*"], and a path glob whose "**" appears
// only as the whole final segment.
func Validate(r Rule) error {
	if r.Host != strings.ToLower(r.Host) {
		return errors.New("host must be lowercase")
	}
	if _, err := CanonicalHost(r.Host); err != nil {
		return err
	}
	if err := validateMethods(r.Methods); err != nil {
		return err
	}
	return validatePath(r.Path)
}

// ValidateRules validates every rule and names the first invalid one.
func ValidateRules(rules []Rule) error {
	for i, r := range rules {
		if err := Validate(r); err != nil {
			return fmt.Errorf("rule %d: %w", i, err)
		}
	}
	return nil
}

func validateMethods(methods []string) error {
	if len(methods) == 0 {
		return errors.New("methods must not be empty")
	}
	for _, m := range methods {
		if m == "*" {
			if len(methods) != 1 {
				return errors.New(`"*" must be the only method`)
			}
			continue
		}
		if m == "" {
			return errors.New("method must not be empty")
		}
		for i := 0; i < len(m); i++ {
			if m[i] < 'A' || m[i] > 'Z' {
				return errors.New(`methods must be uppercase letters or "*"`)
			}
		}
	}
	return nil
}

func validatePath(path string) error {
	if !strings.HasPrefix(path, "/") {
		return errors.New(`path must start with "/"`)
	}
	if path == "/" {
		return nil
	}
	segs := strings.Split(path[1:], "/")
	for i, s := range segs {
		switch {
		case s == "":
			return errors.New("path must not contain empty segments or a trailing slash")
		case s == "." || s == "..":
			return errors.New("path must not contain dot segments")
		case s == "**":
			if i != len(segs)-1 {
				return errors.New(`"**" is allowed only as the final segment`)
			}
		case strings.Contains(s, "**"):
			return errors.New(`"**" must be a whole segment`)
		}
		for j := 0; j < len(s); j++ {
			if c := s[j]; c <= ' ' || c >= 0x7f || strings.IndexByte(`%\?#;`, c) >= 0 {
				return fmt.Errorf("path contains a forbidden character %q", c)
			}
		}
	}
	return nil
}

// CanonicalHost returns host as "name:port", lowercase, with port 443 when
// absent. It accepts only a DNS name or IPv4 address with an optional decimal
// port.
func CanonicalHost(host string) (string, error) {
	name, port := host, defaultPort
	if i := strings.LastIndexByte(host, ':'); i >= 0 {
		name, port = host[:i], host[i+1:]
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return "", errors.New("host port must be a number from 1 to 65535")
		}
	}
	if name == "" || len(name) > 253 {
		return "", errors.New("host name must be 1 to 253 characters")
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("host name has an empty or malformed label")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return "", errors.New("host name may contain only letters, digits, '-' and '.'")
			}
		}
	}
	return strings.ToLower(name) + ":" + port, nil
}

// Match decides whether req may use a credential with the given allow and deny
// rules. Deny rules win over allow rules. An invalid rule, host or path yields
// a deny.
func Match(req Request, allow, deny []Rule) Decision {
	return MatchWithAsk(req, allow, nil, deny)
}

// MatchWithAsk decides whether req may use a credential with the given allow,
// ask and deny rules. Precedence is deny > ask >
// allow: a deny rule refuses, an ask rule holds for approval, and an allow
// rule forwards. Ask rules match with deny-rule strictness (suffix/colon
// matching and encoded-slash splitting) so a suffix cannot step around an ask.
func MatchWithAsk(req Request, allow, ask, deny []Rule) Decision {
	if err := ValidateRules(allow); err != nil {
		return Decision{Reason: "invalid allow " + err.Error()}
	}
	if err := ValidateRules(ask); err != nil {
		return Decision{Reason: "invalid ask " + err.Error()}
	}
	if err := ValidateRules(deny); err != nil {
		return Decision{Reason: "invalid deny " + err.Error()}
	}
	if req.Method == "" {
		return Decision{Reason: "request method is empty"}
	}
	if req.WebSocket && !strings.EqualFold(req.Method, "GET") {
		return Decision{Reason: "request method of a WebSocket upgrade is not GET"}
	}
	host, err := CanonicalHost(req.Host)
	if err != nil {
		return Decision{Reason: "request host refused: " + err.Error()}
	}
	segs, err := pathSegmentsWithURL(req.Path, req.EncodedSlash, req.EncodedURLSegment)
	if err != nil {
		return Decision{Reason: "request path refused: " + err.Error()}
	}
	var split []string
	if req.EncodedSlash {
		for _, s := range segs {
			for _, part := range strings.Split(s, "/") {
				if part != "" {
					split = append(split, part)
				}
			}
		}
	}
	for i, r := range deny {
		if ruleMatches(r, req, host, segs, true) || req.EncodedSlash && ruleMatches(r, req, host, split, true) {
			matched := r
			return Decision{DenyRule: true, MatchedRule: &matched, Reason: fmt.Sprintf("deny rule %d matched (%s %s %s)", i, strings.Join(r.Methods, ","), r.Host, r.Path)}
		}
	}
	for i, r := range ask {
		if ruleMatches(r, req, host, segs, true) || req.EncodedSlash && ruleMatches(r, req, host, split, true) {
			matched := r
			return Decision{Allowed: true, AskRule: true, MatchedRule: &matched, Reason: fmt.Sprintf("ask rule %d matched (%s %s %s)", i, strings.Join(r.Methods, ","), r.Host, r.Path)}
		}
	}
	for i, r := range allow {
		if ruleMatches(r, req, host, segs, false) {
			return Decision{Allowed: true, Reason: fmt.Sprintf("allow rule %d matched (%s %s %s)", i, strings.Join(r.Methods, ","), r.Host, r.Path)}
		}
	}
	return Decision{Reason: "no allow rule matched"}
}

// ruleMatches reports whether r matches. For a deny rule, a segment other than
// "*" also matches what it matches followed by ".suffix" or ":suffix", so
// neither a format suffix nor a Google custom method can step around it
// (DECISIONS.md D31, D146).
func ruleMatches(r Rule, req Request, host string, segs []string, isDeny bool) bool {
	ruleHost, err := CanonicalHost(r.Host)
	if err != nil || ruleHost != host || !methodMatches(r.Methods, req, isDeny) {
		return false
	}
	var pattern []string
	if r.Path != "/" {
		pattern = strings.Split(r.Path[1:], "/")
	}
	if n := len(pattern); n > 0 && pattern[n-1] == "**" {
		pattern = pattern[:n-1]
		if len(segs) < len(pattern) {
			return false
		}
		segs = segs[:len(pattern)]
	} else if len(segs) != len(pattern) {
		return false
	}
	for i, p := range pattern {
		if !segmentMatches(p, segs[i], isDeny) {
			return false
		}
	}
	return true
}

func segmentMatches(pattern, seg string, isDeny bool) bool {
	if pattern == "*" || strings.EqualFold(pattern, seg) {
		return true
	}
	if strings.Contains(pattern, "*") {
		// Request.EncodedSlash leaves a "/" in seg. The "*" of an allow rule
		// never matches it; that of a deny rule does, so an encoded "/" cannot
		// step around the rule.
		if !isDeny && strings.Contains(seg, "/") {
			return false
		}
		pattern, seg = strings.Map(foldRune, pattern), strings.Map(foldRune, seg)
		return globMatches(pattern, seg) || isDeny && (globMatches(pattern+".*", seg) || globMatches(pattern+":*", seg))
	}
	return isDeny && len(seg) > len(pattern) && (seg[len(pattern)] == '.' || seg[len(pattern)] == ':') && strings.EqualFold(pattern, seg[:len(pattern)])
}

// foldRune folds r as strings.EqualFold does against an ASCII pattern: besides
// the uppercase letters, U+017F folds to "s" and U+212A to "k".
func foldRune(r rune) rune {
	switch {
	case r >= 'A' && r <= 'Z':
		return r + 'a' - 'A'
	case r == '\u017f':
		return 's'
	case r == '\u212a':
		return 'k'
	}
	return r
}

// globMatches reports whether pattern, each "*" of which matches zero or more
// bytes, matches all of s. It takes the leftmost place of each literal part
// and never backtracks, so it runs in linear time.
func globMatches(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	last := len(parts) - 1
	if last == 0 {
		return pattern == s
	}
	s, ok := strings.CutPrefix(s, parts[0])
	if !ok {
		return false
	}
	s, ok = strings.CutSuffix(s, parts[last])
	if !ok {
		return false
	}
	for _, part := range parts[1:last] {
		i := strings.Index(s, part)
		if i < 0 {
			return false
		}
		s = s[i+len(part):]
	}
	return true
}

// methodMatches compares case-insensitively. HEAD also matches a rule that
// lists GET, because servers route HEAD to the GET handler (DECISIONS.md D31).
// MethodWebSocket matches only an upgrade, and an upgrade matches an allow
// rule only by it, and a deny or ask rule whatever its methods
// (docs/design/websocket.md §3).
func methodMatches(methods []string, req Request, isDeny bool) bool {
	if req.WebSocket && isDeny {
		return true
	}
	for _, m := range methods {
		if m == MethodWebSocket {
			if req.WebSocket {
				return true
			}
			continue
		}
		if req.WebSocket {
			continue
		}
		if m == "*" || strings.EqualFold(m, req.Method) || m == "GET" && strings.EqualFold(req.Method, "HEAD") {
			return true
		}
	}
	return false
}

// pathSegments splits a raw request path into decoded segments. It drops the
// query, collapses duplicate slashes, ignores a trailing slash, and refuses dot
// segments, percent-encoded "/", "\", "." or "%" (double encoding), a raw "\",
// ";" or "#", control characters, spaces and raw non-ASCII bytes. With
// encodedSlash a %2F decodes into its segment, between parts that are neither
// empty nor dot segments.
func pathSegments(raw string, encodedSlash bool) ([]string, error) {
	return pathSegmentsWithURL(raw, encodedSlash, false)
}

func pathSegmentsWithURL(raw string, encodedSlash, encodedURLSegment bool) ([]string, error) {
	if i := strings.IndexByte(raw, '?'); i >= 0 {
		raw = raw[:i]
	}
	if !strings.HasPrefix(raw, "/") {
		return nil, errors.New(`path does not start with "/"`)
	}
	var segs []string
	for _, s := range strings.Split(raw[1:], "/") {
		if s == "" {
			continue
		}
		d, err := decodeSegment(s, encodedSlash)
		if err != nil {
			return nil, err
		}
		if d == "." || d == ".." {
			return nil, errors.New("dot segment")
		}
		if err := checkDecodedSegmentParts(d, encodedSlash && encodedURLSegment); err != nil {
			return nil, err
		}
		segs = append(segs, d)
	}
	return segs, nil
}

// checkDecodedSegmentParts validates the slash-separated parts of a decoded
// segment. Ordinarily every empty or dot part is refused. When allowURL is
// true, a segment starting with "http://" or "https://" (case-insensitive) may
// contain the empty part of "://" and at most one trailing "/", while still
// refusing any other empty part or dot part ("." or "..").
func checkDecodedSegmentParts(d string, allowURL bool) error {
	parts := strings.Split(d, "/")
	urlStart := false
	if allowURL && len(parts) >= 3 && (strings.EqualFold(parts[0], "http:") || strings.EqualFold(parts[0], "https:")) && parts[1] == "" && parts[2] != "" {
		urlStart = true
	}
	for i, part := range parts {
		if part == "." || part == ".." {
			return errors.New(`percent-encoded "/" at a segment's edge, twice in a row or beside a dot part`)
		}
		if part == "" {
			if urlStart && (i == 1 || i == len(parts)-1 && len(parts) >= 4) {
				continue
			}
			return errors.New(`percent-encoded "/" at a segment's edge, twice in a row or beside a dot part`)
		}
	}
	return nil
}

func decodeSegment(s string, encodedSlash bool) (string, error) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '%' {
			if err := checkRawByte(c); err != nil {
				return "", err
			}
			b.WriteByte(c)
			continue
		}
		if i+2 >= len(s) {
			return "", errors.New("truncated percent-encoding")
		}
		hi, ok1 := unhex(s[i+1])
		lo, ok2 := unhex(s[i+2])
		if !ok1 || !ok2 {
			return "", errors.New("malformed percent-encoding")
		}
		switch v := hi<<4 | lo; {
		case v == '/' && encodedSlash:
			b.WriteByte(v)
		case v == '/' || v == '\\' || v == '.':
			return "", errors.New(`percent-encoded "/", "\" or "."`)
		case v == '%':
			return "", errors.New("double percent-encoding")
		case v < 0x20 || v == 0x7f:
			return "", errors.New("percent-encoded control character")
		default:
			b.WriteByte(v)
		}
		i += 2
	}
	return b.String(), nil
}

func checkRawByte(c byte) error {
	switch {
	case c <= ' ' || c >= 0x7f:
		return errors.New("control character, space or raw non-ASCII byte")
	case c == '\\':
		return errors.New(`raw "\"`)
	case c == ';':
		return errors.New(`raw ";"`)
	case c == '#':
		return errors.New(`raw "#"`)
	}
	return nil
}

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}
