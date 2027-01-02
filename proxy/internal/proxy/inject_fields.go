package proxy

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/redact"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

const (
	// maxInjectDerivedValueBytes skips generating extra language-specific
	// urlForms/base64Forms expansions for oversized field values; raw values,
	// exact Basic wire forms, and redact.New's own derived encodings still apply.
	maxInjectDerivedValueBytes = 512
	// maxInjectDerivedBytes bounds cumulative DerivedLiterals allocated inside
	// injectFields before handing the spec to redact.New.
	maxInjectDerivedBytes = 48 << 10
)

// attach puts c's secret on r per inj and returns the owned slices to clear on
// teardown and the redact.Spec to compile for response scrubbing. On an error
// r carries no credential and must not be sent.
func attach(r *http.Request, c store.Credential, inj store.Injection, secret []byte, now time.Time) ([][]byte, redact.Spec, error) {
	return attachWithOptions(r, c, inj, secret, now, false)
}

// attachWithOptions is attach with skipSpec to avoid constructing WireSpec
// and derived encoding forms when a cached static redactor already exists.
func attachWithOptions(r *http.Request, c store.Credential, inj store.Injection, secret []byte, now time.Time, skipSpec bool) ([][]byte, redact.Spec, error) {
	if inj.Scheme == store.SchemeFields {
		return injectFieldsWithOptions(r, c, inj, secret, skipSpec)
	}
	signature, err := Inject(r, inj, secret, now)
	if err != nil {
		return nil, redact.Spec{}, err
	}
	if skipSpec {
		return nil, redact.Spec{}, nil
	}
	forms, spec := WireSpec(inj, secret, signature)
	return forms, spec, nil
}

// injectFields attaches c's fields to r by inj's placements. Like Inject, it
// first removes every client credential: Authorization, Proxy-Authorization,
// Cookie, and each header and query parameter a placement fills.
func injectFields(r *http.Request, c store.Credential, inj store.Injection, secret []byte) ([][]byte, redact.Spec, error) {
	return injectFieldsWithOptions(r, c, inj, secret, false)
}

func injectFieldsWithOptions(r *http.Request, c store.Credential, inj store.Injection, secret []byte, skipSpec bool) ([][]byte, redact.Spec, error) {
	for _, name := range append([]string{"Authorization", "Proxy-Authorization", "Cookie"}, inj.Headers()...) {
		r.Header.Del(name)
	}
	if len(inj.Place) == 0 {
		return nil, redact.Spec{}, errors.New("fields injection needs a placement")
	}
	values, err := store.FieldValues(c, secret)
	if err != nil {
		return nil, redact.Spec{}, err
	}
	header := map[string]string{}
	query := r.URL.RawQuery
	var seeds [][]byte
	var literals [][]byte
	var derivedLiterals [][]byte
	derivedBytes := 0
	addDerived := func(forms [][]byte) {
		for _, f := range forms {
			if derivedBytes+len(f) > maxInjectDerivedBytes {
				clear(f)
				continue
			}
			derivedBytes += len(f)
			derivedLiterals = append(derivedLiterals, f)
		}
	}
	ok := false
	defer func() {
		if !ok {
			clearAll(seeds)
			clearAll(literals)
			clearAll(derivedLiterals)
		}
	}()
	for _, p := range inj.Place {
		value, err := p.Render(values)
		if err != nil {
			return nil, redact.Spec{}, err
		}
		if len(value) > store.MaxRenderedPlacementBytes {
			return nil, redact.Spec{}, errors.New("a placement's rendered value is too large")
		}
		if !validHeaderValue([]byte(value)) {
			return nil, redact.Spec{}, errors.New("a placement's value is not a valid header value")
		}
		secretPlaced := slices.ContainsFunc(c.Fields, func(f store.Field) bool {
			return f.Kind == store.FieldSecret && slices.Contains(p.Refs(), f.Name)
		})
		switch p.In {
		case store.PlaceHeader:
			if !validHeaderName(p.Name) {
				return nil, redact.Spec{}, errors.New("a header placement needs a valid header name")
			}
			header[p.Name] = value
		case store.PlaceBasic:
			basicB64 := base64.StdEncoding.EncodeToString([]byte(value))
			header["Authorization"] = "Basic " + basicB64
			if !skipSpec && secretPlaced {
				literals = append(literals, []byte(basicB64))
				if len(value) <= maxInjectDerivedValueBytes && derivedBytes < maxInjectDerivedBytes {
					addDerived(base64Forms(value))
				} else if derivedBytes < maxInjectDerivedBytes {
					addDerived(basicBase64Forms(value))
				}
			}
		case store.PlaceQuery:
			if query, err = setQuery(query, p.Name, value); err != nil {
				return nil, redact.Spec{}, err
			}
			if !skipSpec && secretPlaced {
				qv := queryValue(value)
				if qv != value {
					literals = append(literals, []byte(qv))
				}
			}
		default:
			return nil, redact.Spec{}, errors.New("unknown placement")
		}
		if !skipSpec && secretPlaced {
			seeds = append(seeds, []byte(value))
			if len(value) <= maxInjectDerivedValueBytes && derivedBytes < maxInjectDerivedBytes {
				addDerived(textForms(value))
			}
		}
	}
	if !skipSpec {
		for _, f := range c.Fields {
			if f.Kind == store.FieldSecret {
				v := values[f.Name]
				seeds = append(seeds, []byte(v))
				if len(v) <= maxInjectDerivedValueBytes && derivedBytes < maxInjectDerivedBytes {
					addDerived(textForms(v))
				}
			}
		}
	}
	for name, value := range header {
		r.Header.Set(name, value)
	}
	r.URL.RawQuery = query
	if skipSpec {
		ok = true
		return nil, redact.Spec{}, nil
	}
	all := make([][]byte, 0, len(seeds)+len(literals)+len(derivedLiterals))
	all = append(all, seeds...)
	all = append(all, literals...)
	all = append(all, derivedLiterals...)
	forms := longestFirst(all)
	ok = true
	return forms, redact.Spec{Seeds: seeds, Literals: literals, DerivedLiterals: derivedLiterals}, nil
}

// setQuery returns query without any parameter called name, in any case, and
// with name set to value at its end. Every other parameter stays as sent. A
// parameter whose name does not percent-decode is an error, since the service
// could read it as name.
func setQuery(query, name, value string) (string, error) {
	var kept []string
	for part := range strings.SplitSeq(query, "&") {
		if part == "" {
			continue
		}
		// Some servers split a query at ';' too.
		for sub := range strings.SplitSeq(part, ";") {
			key, _, _ := strings.Cut(sub, "=")
			decoded, err := url.QueryUnescape(key)
			if err != nil {
				return "", errors.New("a query parameter's name does not percent-decode")
			}
			if strings.EqualFold(decoded, name) {
				if sub != part {
					return "", errors.New("the query sets the credential's parameter beside a ';'")
				}
				part = ""
			}
		}
		if part != "" {
			kept = append(kept, part)
		}
	}
	return strings.Join(append(kept, name+"="+queryValue(value)), "&"), nil
}

// queryValue percent-encodes s for a query, a space as %20.
func queryValue(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }

// urlForms are the ways the common URL encoders write s, with upper- and
// lowercase hex. They differ in the characters they leave as they are.
func urlForms(s string) []string {
	out := []string{url.QueryEscape(s), queryValue(s), url.PathEscape(s)}
	for _, keep := range []string{
		"-._~/",                                    // Python's quote
		"-._~!*'()",                                // JavaScript's encodeURIComponent
		"-._~!*'();,/?:@&=+$#",                     // JavaScript's encodeURI
		"*-._",                                     // JavaScript's URLSearchParams, Java's URLEncoder
		"-._",                                      // PHP's urlencode
		"-._~!$&'()*+,;=:@", "-._~!$&'()*+,;=:@/?", // the characters a path segment and a query may hold
	} {
		e := percentEncode(s, keep)
		out = append(out, e, strings.ReplaceAll(e, "%20", "+"))
	}
	for _, e := range out {
		out = append(out, lowerHex(e))
	}
	return out
}

// percentEncode percent-encodes each byte of s but letters, digits and those
// in keep.
func percentEncode(s, keep string) string {
	var b strings.Builder
	for i := range len(s) {
		c := s[i]
		if 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte(keep, c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// textForms are the ways an answer can carry the value s back: as it is, as a
// URL encodes it, and as a JSON string escapes it.
func textForms(s string) [][]byte {
	encoded := append([]string{s}, urlForms(s)...)
	if b, err := json.Marshal(s); err == nil {
		escaped := string(b[1 : len(b)-1])
		clear(b)
		encoded = append(encoded, escaped, strings.ReplaceAll(s, "/", `\/`))
		plain := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s)
		encoded = append(encoded, plain, strings.ReplaceAll(plain, "/", `\/`))
	}
	return uniqueForms(encoded)
}

// base64Forms are the base64 encodings of s, in both alphabets, with and
// without padding, each with JSON-escaped slashes and as a URL encodes it.
func base64Forms(s string) [][]byte {
	var out []string
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
		e := enc.EncodeToString([]byte(s))
		out = append(append(out, e, strings.ReplaceAll(e, "/", `\/`)), urlForms(e)...)
	}
	return uniqueForms(out)
}

// basicBase64Forms returns only the four base64 encodings of s and slash-escaped
// standard forms without expanding urlForms.
func basicBase64Forms(s string) [][]byte {
	var out []string
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
		e := enc.EncodeToString([]byte(s))
		out = append(out, e, strings.ReplaceAll(e, "/", `\/`))
	}
	return uniqueForms(out)
}

func uniqueForms(in []string) [][]byte {
	slices.Sort(in)
	var out [][]byte
	for _, s := range slices.Compact(in) {
		out = append(out, []byte(s))
	}
	return out
}

// lowerHex lowercases the hex digits of s's percent escapes.
func lowerHex(s string) string {
	b := []byte(s)
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '%' {
			copy(b[i+1:i+3], strings.ToLower(string(b[i+1:i+3])))
			i += 2
		}
	}
	return string(b)
}

// carriesFields reports whether req carries c's placeholder in a header or a
// query parameter that inj fills. The placeholder is compared and never logged.
func carriesFields(req *http.Request, c store.Credential, inj store.Injection) bool {
	if c.Placeholder == "" {
		return false
	}
	for _, p := range inj.Place {
		switch p.In {
		case store.PlaceHeader:
			if slices.ContainsFunc(req.Header.Values(p.Name), func(v string) bool { return holdsWord(v, c.Placeholder) }) {
				return true
			}
		case store.PlaceBasic:
			vals := req.Header.Values("Authorization")
			if len(vals) != 1 {
				continue
			}
			word, rest, _ := strings.Cut(vals[0], " ")
			if !strings.EqualFold(word, "Basic") {
				continue
			}
			if user, password, ok := decodeBasicPair(rest); ok && (user == c.Placeholder || password == c.Placeholder) {
				return true
			}
		}
	}
	return slices.Contains(placedInQuery(req, inj), c.Placeholder)
}

// placedInQuery are the values req itself puts in the query parameters inj
// fills, splitting on both '&' and ';' as setQuery does.
func placedInQuery(req *http.Request, inj store.Injection) []string {
	var out []string
	_, query, _ := strings.Cut(req.RequestURI, "?")
	if query == "" && req.URL != nil {
		query = req.URL.RawQuery
	}
	for part := range strings.SplitSeq(query, "&") {
		for sub := range strings.SplitSeq(part, ";") {
			key, value, _ := strings.Cut(sub, "=")
			k, errK := url.QueryUnescape(key)
			v, errV := url.QueryUnescape(value)
			if errK == nil && errV == nil && slices.ContainsFunc(inj.Place, func(p store.Placement) bool {
				return p.In == store.PlaceQuery && strings.EqualFold(k, p.Name)
			}) {
				out = append(out, v)
			}
		}
	}
	return out
}

// identifierValues are the values c's identifier placements on inj's host
// send: the machine holds them too, so a request that carries one carries no
// login by it.
func identifierValues(c store.Credential, inj store.Injection) []string {
	values := map[string]string{}
	var out []string
	for _, f := range c.Fields {
		if f.Kind == store.FieldIdentifier {
			values[f.Name] = f.Value
			out = append(out, f.Value)
		}
	}
	for _, p := range inj.Place {
		if v, err := p.Render(values); err == nil {
			out = append(out, v)
		}
	}
	return out
}
