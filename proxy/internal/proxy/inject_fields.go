package proxy

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/store"
)

// attach puts c's secret on r per inj and returns what a response is scrubbed
// of, longest first, which the caller clears. On an error r carries no
// credential and must not be sent.
func attach(r *http.Request, c store.Credential, inj store.Injection, secret []byte, now time.Time) ([][]byte, error) {
	if inj.Scheme == store.SchemeFields {
		return injectFields(r, c, inj, secret)
	}
	signature, err := Inject(r, inj, secret, now)
	if err != nil {
		return nil, err
	}
	return longestFirst(WireForms(inj, secret, signature)), nil
}

// injectFields attaches c's fields to r by inj's placements. Like Inject, it
// first removes every client credential: Authorization, Proxy-Authorization,
// Cookie, and each header and query parameter a placement fills.
func injectFields(r *http.Request, c store.Credential, inj store.Injection, secret []byte) ([][]byte, error) {
	for _, name := range append([]string{"Authorization", "Proxy-Authorization", "Cookie"}, inj.Headers()...) {
		r.Header.Del(name)
	}
	if len(inj.Place) == 0 {
		return nil, errors.New("fields injection needs a placement")
	}
	values, err := store.FieldValues(c, secret)
	if err != nil {
		return nil, err
	}
	header := map[string]string{}
	query := r.URL.RawQuery
	var forms [][]byte
	for _, p := range inj.Place {
		value, err := p.Render(values)
		if err != nil {
			return nil, err
		}
		if !validHeaderValue([]byte(value)) {
			return nil, errors.New("a placement's value is not a valid header value")
		}
		secretPlaced := slices.ContainsFunc(c.Fields, func(f store.Field) bool {
			return f.Kind == store.FieldSecret && slices.Contains(p.Refs(), f.Name)
		})
		switch p.In {
		case store.PlaceHeader:
			if !validHeaderName(p.Name) {
				return nil, errors.New("a header placement needs a valid header name")
			}
			header[p.Name] = value
		case store.PlaceBasic:
			header["Authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte(value))
			if secretPlaced {
				forms = append(forms, base64Forms(value)...)
			}
		case store.PlaceQuery:
			if query, err = setQuery(query, p.Name, value); err != nil {
				return nil, err
			}
		default:
			return nil, errors.New("unknown placement")
		}
		if secretPlaced {
			forms = append(forms, textForms(value)...)
		}
	}
	for _, f := range c.Fields {
		if f.Kind == store.FieldSecret {
			forms = append(forms, textForms(values[f.Name])...)
		}
	}
	for name, value := range header {
		r.Header.Set(name, value)
	}
	r.URL.RawQuery = query
	return longestFirst(forms), nil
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

// textForms are the ways an answer can carry the value s back: as it is, as a
// query or path encodes it with upper- or lowercase hex, and as a JSON string
// escapes it.
func textForms(s string) [][]byte {
	encoded := []string{s, url.QueryEscape(s), queryValue(s), url.PathEscape(s)}
	for _, e := range encoded[1:] {
		encoded = append(encoded, lowerHex(e))
	}
	if b, err := json.Marshal(s); err == nil {
		escaped := string(b[1 : len(b)-1])
		encoded = append(encoded, escaped, strings.ReplaceAll(s, "/", `\/`))
		plain := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s)
		encoded = append(encoded, plain, strings.ReplaceAll(plain, "/", `\/`))
	}
	return uniqueForms(encoded)
}

// base64Forms are the base64 encodings of s, in both alphabets, with and
// without padding, and each as a query encodes it.
func base64Forms(s string) [][]byte {
	var out []string
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
		e := enc.EncodeToString([]byte(s))
		out = append(out, e, url.QueryEscape(e), lowerHex(url.QueryEscape(e)))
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
		case store.PlaceQuery:
			_, query, _ := strings.Cut(req.RequestURI, "?")
			for part := range strings.SplitSeq(query, "&") {
				key, value, _ := strings.Cut(part, "=")
				k, errK := url.QueryUnescape(key)
				v, errV := url.QueryUnescape(value)
				if errK == nil && errV == nil && strings.EqualFold(k, p.Name) && v == c.Placeholder {
					return true
				}
			}
		}
	}
	return false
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
