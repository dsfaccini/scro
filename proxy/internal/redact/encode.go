// Package redact implements a pure-Go streaming, multi-encoding,
// leftmost-longest Aho-Corasick secret redactor with deterministic zeroing.
package redact

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"slices"
)

// MinEncodedLen is the minimum seed length in bytes for which derived encoded
// variants (percent-encoding, base64 alignments, JSON escapes) are generated.
// Shorter seeds are still matched verbatim.
const MinEncodedLen = 8

// Spec describes the secret patterns a Redactor matches.
//
// Seeds are matched verbatim regardless of length; seeds of at least
// MinEncodedLen bytes are also expanded into percent-encoded, 3-alignment
// base64 (standard and URL-safe), standalone padded/unpadded base64, and JSON
// escaped forms.
//
// Literals are matched verbatim without re-encoding.
type Spec struct {
	Seeds    [][]byte
	Literals [][]byte
}

const (
	hexUpper = "0123456789ABCDEF"
	hexLower = "0123456789abcdef"
)

func expandSpec(spec Spec) (patterns [][]byte, maxLen int, lineSafe bool) {
	lineSafe = true
	var raw [][]byte
	add := func(p []byte) {
		if len(p) == 0 {
			return
		}
		raw = append(raw, p)
	}

	for _, seed := range spec.Seeds {
		if len(seed) == 0 {
			continue
		}
		add(bytes.Clone(seed))
		if len(seed) < MinEncodedLen {
			continue
		}
		appendPercentVariants(seed, add)
		appendBase64Variants(seed, add)
		appendJSONVariants(seed, add)
	}
	for _, lit := range spec.Literals {
		if len(lit) == 0 {
			continue
		}
		add(bytes.Clone(lit))
	}

	if len(raw) == 0 {
		return nil, 0, true
	}

	slices.SortFunc(raw, bytes.Compare)
	out := raw[:0]
	for i, p := range raw {
		if i > 0 && bytes.Equal(p, out[len(out)-1]) {
			clear(p)
			continue
		}
		out = append(out, p)
		if len(p) > maxLen {
			maxLen = len(p)
		}
		if lineSafe && bytes.IndexByte(p, '\n') >= 0 {
			lineSafe = false
		}
	}
	clear(raw[len(out):])
	return out, maxLen, lineSafe
}

func appendPercentVariants(seed []byte, add func([]byte)) {
	// Strict RFC 3986 unreserved (space -> %20) == QueryEscape with %20 for space.
	rfc := percentEncode(seed, false, false)
	rfcLow := lowerPercentHex(rfc)
	add(rfc)
	if !bytes.Equal(rfcLow, rfc) {
		add(rfcLow)
	} else {
		clear(rfcLow)
	}

	// url.QueryEscape (space -> +) upper and lower hex.
	q := percentEncode(seed, true, false)
	if !bytes.Equal(q, rfc) {
		qLow := lowerPercentHex(q)
		add(q)
		if !bytes.Equal(qLow, q) {
			add(qLow)
		} else {
			clear(qLow)
		}
	} else {
		clear(q)
	}

	// url.PathEscape upper and lower hex.
	p := percentEncode(seed, false, true)
	if !bytes.Equal(p, rfc) {
		pLow := lowerPercentHex(p)
		add(p)
		if !bytes.Equal(pLow, p) {
			add(pLow)
		} else {
			clear(pLow)
		}
	} else {
		clear(p)
	}
}

func isUnreserved(c byte) bool {
	return 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' ||
		c == '-' || c == '.' || c == '_' || c == '~'
}

// isPathSegmentSafe matches Go's net/url.shouldEscape(c, encodePathSegment).
func isPathSegmentSafe(c byte) bool {
	if isUnreserved(c) {
		return true
	}
	switch c {
	case '$', '&', '+', ':', '=', '@':
		return true
	}
	return false
}

func percentEncode(src []byte, spacePlus, pathSegment bool) []byte {
	out := make([]byte, 0, len(src)+16)
	for _, c := range src {
		switch {
		case pathSegment && isPathSegmentSafe(c), !pathSegment && isUnreserved(c):
			out = append(out, c)
		case spacePlus && c == ' ':
			out = append(out, '+')
		default:
			out = append(out, '%', hexUpper[c>>4], hexUpper[c&0x0F])
		}
	}
	return out
}

func lowerPercentHex(src []byte) []byte {
	out := make([]byte, len(src))
	copy(out, src)
	for i := 0; i+2 < len(out); i++ {
		if out[i] == '%' {
			if 'A' <= out[i+1] && out[i+1] <= 'F' {
				out[i+1] += 'a' - 'A'
			}
			if 'A' <= out[i+2] && out[i+2] <= 'F' {
				out[i+2] += 'a' - 'A'
			}
			i += 2
		}
	}
	return out
}

var (
	b64LeadTrim = [3]int{0, 2, 3}
	b64StdEncs  = [2]*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding}
	b64URLEncs  = [2]*base64.Encoding{base64.URLEncoding, base64.RawURLEncoding}
)

func appendBase64Variants(seed []byte, add func([]byte)) {
	// Standalone offset-0 full forms (padded and unpadded, std and URL-safe),
	// plus \/ JSON-escaped slash variant for Std forms containing '/'.
	for _, enc := range b64StdEncs {
		buf := make([]byte, enc.EncodedLen(len(seed)))
		enc.Encode(buf, seed)
		if bytes.IndexByte(buf, '/') >= 0 {
			add(escapeSlash(buf))
		}
		add(buf)
	}
	for _, enc := range b64URLEncs {
		buf := make([]byte, enc.EncodedLen(len(seed)))
		enc.Encode(buf, seed)
		add(buf)
	}

	// Trimmed alignment-invariant cores across all 3 byte offsets (0, 1, 2)
	// for both RawStdEncoding and RawURLEncoding.
	padded := make([]byte, 2+len(seed))
	defer clear(padded)
	rawEncs := [2]*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding}
	for offset := range 3 {
		clear(padded[:offset])
		copy(padded[offset:], seed)
		in := padded[:offset+len(seed)]
		lead := b64LeadTrim[offset]
		trail := 1
		if len(in)%3 == 0 {
			trail = 0
		}
		for ei, enc := range rawEncs {
			tmp := make([]byte, enc.EncodedLen(len(in)))
			enc.Encode(tmp, in)
			end := len(tmp) - trail
			if end > lead {
				core := bytes.Clone(tmp[lead:end])
				if ei == 0 && bytes.IndexByte(core, '/') >= 0 {
					add(escapeSlash(core))
				}
				add(core)
			}
			clear(tmp)
		}
	}
}

func escapeSlash(src []byte) []byte {
	n := bytes.Count(src, []byte{'/'})
	out := make([]byte, 0, len(src)+n)
	for _, c := range src {
		if c == '/' {
			out = append(out, '\\', '/')
		} else {
			out = append(out, c)
		}
	}
	return out
}

func needsJSONEscape(seed []byte) bool {
	if bytes.IndexAny(seed, `/"\<>&`) >= 0 {
		return true
	}
	for _, c := range seed {
		if c < 0x20 {
			return true
		}
	}
	return false
}

func appendJSONVariants(seed []byte, add func([]byte)) {
	if !needsJSONEscape(seed) {
		return
	}
	hasSlash := bytes.IndexByte(seed, '/') >= 0
	if hasSlash {
		add(escapeSlash(seed))
	}
	// HTML-escaped JSON (encoding/json default: escapes <, >, &).
	if jb, err := json.Marshal(string(seed)); err == nil && len(jb) >= 2 {
		inner := bytes.Clone(jb[1 : len(jb)-1])
		clear(jb)
		if hasSlash && bytes.IndexByte(inner, '/') >= 0 {
			add(escapeSlash(inner))
		}
		add(inner)
	}
	// Non-HTML-escaped JSON (RFC 8259 / JSON.stringify: keeps <, >, & literal).
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(string(seed)); err == nil {
		b := buf.Bytes()
		if len(b) > 0 && b[len(b)-1] == '\n' {
			b = b[:len(b)-1]
		}
		if len(b) >= 2 {
			inner := bytes.Clone(b[1 : len(b)-1])
			if hasSlash && bytes.IndexByte(inner, '/') >= 0 {
				add(escapeSlash(inner))
			}
			add(inner)
		}
	}
	clear(buf.Bytes())
}
