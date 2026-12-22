package workspace

import (
	"fmt"
	"mime"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// mediaType reads a Content-Type or Content-Disposition value and its
// parameters. mime.ParseMediaType lets the RFC 2231 form of a parameter
// (name*, name*0) override the plain one and drops one that does not decode;
// other readers know the plain form only. So a parameter in both forms, a
// boundary or charset in RFC 2231 form, and a value that does not decode are
// refused.
func mediaType(header, value string) (string, map[string]string, error) {
	mt, params, err := mime.ParseMediaType(value)
	if err != nil {
		return "", nil, refused("a %s in the message does not parse; send it with plain quoted parameters, each once", header)
	}
	extended := map[string]map[string]string{}
	seen := map[string]bool{}
	for _, p := range parameters(value) {
		if p.escaped {
			return "", nil, refused("the parameter %s of a %s holds a backslash readers read apart; send it without one", quoted(p.name), header)
		}
		if seen[p.name] {
			return "", nil, refused("a %s holds the parameter %s twice; send it once", header, quoted(p.name))
		}
		seen[p.name] = true
		if base, _, ok := strings.Cut(p.name, "*"); ok {
			if base == "boundary" || base == "charset" {
				return "", nil, refused("a %s holds the parameter %s, which readers read apart; send a plain %s", header, quoted(p.name), base)
			}
			if extended[base] == nil {
				extended[base] = map[string]string{}
			}
			extended[base][p.name[len(base):]] = p.value
		}
	}
	for base, sections := range extended {
		if seen[base] {
			return "", nil, refused("a %s holds the parameter %s both plain and with a *; send one of them", header, quoted(base))
		}
		if params[base], err = joinSections(sections); err != nil {
			return "", nil, refused("the parameter %s of a %s does not decode; send it as %s*=UTF-8''percent-encoded, or as a plain quoted value", quoted(base), header, base)
		}
	}
	if b, ok := params["boundary"]; ok && !boundaryShape.MatchString(b) {
		return "", nil, refused("a MIME boundary is not 1 to 70 of the characters RFC 2046 allows; build the message with another boundary")
	}
	return mt, params, nil
}

// boundaryShape is RFC 2046 §5.1.1's boundary, which ends in no space.
var boundaryShape = regexp.MustCompile(`^[0-9A-Za-z'()+_,\-./:=? ]{0,69}[0-9A-Za-z'()+_,\-./:=?]$`)

type parameter struct {
	name, value string
	// escaped: the value holds a backslash that some readers drop and others
	// keep.
	escaped bool
}

// parameters lists the parameters of value in order, as written.
// mime.ParseMediaType accepted value, so each is ;name=token or
// ;name="quoted".
func parameters(value string) []parameter {
	var out []parameter
	_, rest, _ := strings.Cut(value, ";")
	for {
		name, after, ok := strings.Cut(rest, "=")
		if !ok {
			return out
		}
		p := parameter{name: strings.ToLower(strings.TrimSpace(strings.TrimLeft(name, "; \t")))}
		after = strings.TrimSpace(after)
		if !strings.HasPrefix(after, `"`) {
			p.value, rest, _ = strings.Cut(after, ";")
			p.value = strings.TrimSpace(p.value)
			out = append(out, p)
			continue
		}
		i := 1
		for ; i < len(after) && after[i] != '"'; i++ {
			if after[i] == '\\' && i+1 < len(after) {
				i++
				p.escaped = p.escaped || after[i] != '"' && after[i] != '\\'
			}
			p.value += after[i : i+1]
		}
		rest = after[min(i+1, len(after)):]
		out = append(out, p)
	}
}

// joinSections decodes one parameter in RFC 2231 form: the section "*" alone,
// or "*0", "*1" and on, each with a "*" at its end where it is
// percent-encoded.
func joinSections(sections map[string]string) (string, error) {
	bad := fmt.Errorf("not an RFC 2231 value")
	var raw strings.Builder
	encoded := false
	if v, ok := sections["*"]; ok {
		if len(sections) > 1 {
			return "", bad
		}
		raw.WriteString(v)
		encoded = true
	} else {
		for n := range len(sections) {
			name := "*" + strconv.Itoa(n)
			v, plain := sections[name]
			e, ok := sections[name+"*"]
			if plain == ok {
				return "", bad
			}
			if n == 0 {
				encoded = ok
			}
			// A plain section among encoded ones is literal to some readers
			// and percent-encoded to others.
			if ok && !encoded || plain && encoded && strings.Contains(v, "%") {
				return "", bad
			}
			raw.WriteString(v + e)
		}
	}
	out := raw.String()
	if encoded {
		parts := strings.SplitN(out, "'", 3)
		if len(parts) != 3 || !slices.Contains([]string{"utf-8", "us-ascii"}, strings.ToLower(parts[0])) {
			return "", bad
		}
		var err error
		if out, err = url.PathUnescape(parts[2]); err != nil {
			return "", bad
		}
	}
	// An encoded word here is decoded again by some readers.
	if !utf8.ValidString(out) || strings.IndexFunc(out, unicode.IsControl) >= 0 || strings.Contains(out, "=?") {
		return "", bad
	}
	return out, nil
}

// fileName returns the one name a part's Content-Disposition and Content-Type
// give it, "" for none. Readers disagree on which of filename and name wins,
// so two different ones are refused, as is one that does not decode.
func fileName(headers ...map[string]string) (string, error) {
	name, given := "", false
	for _, params := range headers {
		for _, key := range []string{"filename", "name"} {
			v, ok := params[key]
			if !ok {
				continue
			}
			decoded, err := decodeWords(v)
			if err != nil || strings.Contains(decoded, "=?") {
				return "", refused("an attachment's name does not decode; send it as filename*=UTF-8''percent-encoded, or in plain ASCII")
			}
			if strings.IndexFunc(decoded, reorders) >= 0 {
				return "", refused("an attachment's name holds a character that reorders the text around it; remove it")
			}
			if given && decoded != name {
				return "", refused("an attachment has the two names %s and %s; give filename and name the same value", quoted(name), quoted(decoded))
			}
			name, given = decoded, true
		}
	}
	if given && strings.TrimSpace(name) == "" {
		return "", refused("an attachment's name is empty; give it a name, or leave the parameter out")
	}
	return name, nil
}

// reorders reports whether r is a bidirectional embedding, override or
// isolate, with which a name can show another extension than it has.
func reorders(r rune) bool { return r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 }
