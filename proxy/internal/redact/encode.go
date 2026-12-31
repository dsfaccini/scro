// Package redact implements a pure-Go streaming, multi-encoding,
// leftmost-longest Aho-Corasick secret redactor with deterministic zeroing.
//
// Memory-zeroing scope: owned automaton tables, intermediate pattern buffers,
// derived-encoding scratch slices, and streaming Reader buffers (including any
// retired backing array replaced during buffer growth) are deterministically
// cleared with Go's clear builtin before release or reuse. Values returned to
// callers or passed into Go's runtime/net/http/os layers outside this package
// remain governed by those layers and Go's garbage collector (which does not
// prevent the OS or runtime from copying heap pages across GC cycles).
package redact

import (
	"bytes"
	"encoding/base64"
	"slices"
	"unicode/utf8"
)

// MinEncodedLen is the minimum seed length in bytes for which derived encoded
// variants (percent-encoding, base64 alignments, JSON escapes) are generated.
// Shorter seeds are still matched verbatim.
const MinEncodedLen = 8

// Ceilings bounding compiled matcher memory and derived-variant expansion.
const (
	// DefaultMaxAutomatonBytes is the target ceiling on compiled automaton
	// table bytes (states + edges + replacement) for derived expansion and
	// conservative compile reservations.
	DefaultMaxAutomatonBytes = 2 << 20

	// DefaultMaxDerivedPatternBytes caps the total byte length of derived
	// variants (percent-encodings, base64 alignments, JSON escapes, and
	// DerivedLiterals) generated and admitted into a single Redactor.
	DefaultMaxDerivedPatternBytes = 64 << 10

	// DefaultMaxStates caps the number of Aho-Corasick states admitted from
	// derived patterns (~2.0 MiB at ~32 bytes per state+edge). Required
	// verbatim Seeds and Literals are always admitted regardless of this cap.
	DefaultMaxStates = 65536

	// DefaultMaxPatternBytes is the safety ceiling on total required verbatim
	// pattern bytes used when estimating compile reservations.
	DefaultMaxPatternBytes = 512 << 10
)

// Spec describes the secret patterns a Redactor matches.
//
// Seeds are matched verbatim regardless of length (required tier); seeds of at
// least MinEncodedLen bytes are also expanded into percent-encoded, 3-alignment
// base64 (standard and URL-safe), standalone padded/unpadded base64, and JSON
// escaped forms (derived tier, bounded by DefaultMaxDerivedPatternBytes and
// DefaultMaxStates).
//
// Literals are matched verbatim without re-encoding (required tier).
//
// DerivedLiterals are optional extra precomputed variants matched verbatim
// without re-encoding, admitted within the same derived-tier budget as
// generated seed encodings.
type Spec struct {
	Seeds           [][]byte
	Literals        [][]byte
	DerivedLiterals [][]byte
}

const (
	hexUpper = "0123456789ABCDEF"
	hexLower = "0123456789abcdef"
)

func expandSpec(spec Spec) (required [][]byte, derived [][]byte, maxLen int, lineSafe bool) {
	lineSafe = true

	// Priority 1 (required): exact verbatim Seeds and Literals.
	for _, seed := range spec.Seeds {
		if len(seed) == 0 {
			continue
		}
		required = append(required, bytes.Clone(seed))
	}
	for _, lit := range spec.Literals {
		if len(lit) == 0 {
			continue
		}
		required = append(required, bytes.Clone(lit))
	}
	required = dedupPatterns(required)

	// Priority 2 (derived): generated multi-encoding variants and DerivedLiterals,
	// bounded before expensive variant generation so compile allocations stay small.
	derivedBudget := DefaultMaxDerivedPatternBytes
	derivedUsed := 0
	addDerived := func(p []byte) {
		if len(p) == 0 {
			return
		}
		if derivedUsed+len(p) > derivedBudget {
			clear(p)
			return
		}
		derivedUsed += len(p)
		derived = append(derived, p)
	}

	for _, lit := range spec.DerivedLiterals {
		if len(lit) == 0 {
			continue
		}
		if derivedUsed+len(lit) > derivedBudget {
			continue
		}
		derivedUsed += len(lit)
		derived = append(derived, bytes.Clone(lit))
	}

	for _, seed := range spec.Seeds {
		if len(seed) < MinEncodedLen {
			continue
		}
		remaining := derivedBudget - derivedUsed
		// Skip generating derived variants once the remaining budget cannot even
		// fit a single copy of the seed.
		if remaining < len(seed) {
			continue
		}
		appendPercentVariants(seed, addDerived)
		if derivedBudget-derivedUsed >= len(seed) {
			appendBase64Variants(seed, addDerived)
		}
		if derivedBudget-derivedUsed >= len(seed) {
			appendJSONVariants(seed, addDerived)
		}
	}

	derived = dedupPatterns(derived)
	// Drop derived patterns that duplicate a required pattern so the trie does
	// not waste state-budget accounting on duplicates.
	if len(required) > 0 && len(derived) > 0 {
		filtered := derived[:0]
		ri := 0
		for _, d := range derived {
			for ri < len(required) && bytes.Compare(required[ri], d) < 0 {
				ri++
			}
			if ri < len(required) && bytes.Equal(required[ri], d) {
				clear(d)
				continue
			}
			filtered = append(filtered, d)
		}
		clear(derived[len(filtered):])
		derived = filtered
	}

	if len(required) == 0 && len(derived) == 0 {
		return nil, nil, 0, true
	}

	for _, p := range required {
		if len(p) > maxLen {
			maxLen = len(p)
		}
		if lineSafe && bytes.IndexByte(p, '\n') >= 0 {
			lineSafe = false
		}
	}
	return required, derived, maxLen, lineSafe
}

func dedupPatterns(raw [][]byte) [][]byte {
	if len(raw) == 0 {
		return nil
	}
	slices.SortFunc(raw, bytes.Compare)
	out := raw[:0]
	for i, p := range raw {
		if i > 0 && bytes.Equal(p, out[len(out)-1]) {
			clear(p)
			continue
		}
		out = append(out, p)
	}
	clear(raw[len(out):])
	return out
}

func appendPercentVariants(seed []byte, add func([]byte)) {
	// Strict RFC 3986 unreserved (space -> %20) == QueryEscape with %20 for space.
	rfc := percentEncode(seed, false, false)
	rfcLow := lowerPercentHex(rfc)
	rfcSame := bytes.Equal(rfcLow, rfc)
	add(rfc)
	if !rfcSame {
		add(rfcLow)
	} else {
		clear(rfcLow)
	}

	// url.QueryEscape (space -> +) upper and lower hex.
	q := percentEncode(seed, true, false)
	if !bytes.Equal(q, rfc) {
		qLow := lowerPercentHex(q)
		qSame := bytes.Equal(qLow, q)
		add(q)
		if !qSame {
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
		pSame := bytes.Equal(pLow, p)
		add(p)
		if !pSame {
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
	outLen := 0
	for _, c := range src {
		switch {
		case pathSegment && isPathSegmentSafe(c), !pathSegment && isUnreserved(c):
			outLen++
		case spacePlus && c == ' ':
			outLen++
		default:
			outLen += 3
		}
	}
	out := make([]byte, 0, outLen)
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
	for i := 0; i < len(seed); {
		c := seed[i]
		if c < 0x20 {
			return true
		}
		if c < utf8.RuneSelf {
			i++
			continue
		}
		r, size := utf8.DecodeRune(seed[i:])
		if (r == utf8.RuneError && size == 1) || r == '\u2028' || r == '\u2029' {
			return true
		}
		i += size
	}
	return false
}

// jsonEscapeBytes encodes src as the inner bytes of a JSON string matching Go's
// encoding/json semantics (RFC 8259 escapes including \b and \f, \u00XX for
// other control bytes < 0x20, \u2028/\u2029, UTF-8 U+FFFD for invalid UTF-8,
// and \u003c/\u003e/\u0026 when escapeHTML is true). It operates directly on
// []byte with a pre-sized output slice so no intermediate string copies, pooled
// buffers, or reallocations occur.
func jsonEscapeBytes(src []byte, escapeHTML bool) []byte {
	outLen := 0
	for i := 0; i < len(src); {
		c := src[i]
		if c < utf8.RuneSelf {
			switch c {
			case '\\', '"', '\b', '\f', '\n', '\r', '\t':
				outLen += 2
			case '<', '>', '&':
				if escapeHTML {
					outLen += 6
				} else {
					outLen++
				}
			default:
				if c < 0x20 {
					outLen += 6
				} else {
					outLen++
				}
			}
			i++
			continue
		}
		r, size := utf8.DecodeRune(src[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			outLen += len("\ufffd")
		case r == '\u2028' || r == '\u2029':
			outLen += 6
		default:
			outLen += size
		}
		i += size
	}

	out := make([]byte, 0, outLen)
	for i := 0; i < len(src); {
		c := src[i]
		if c < utf8.RuneSelf {
			switch c {
			case '\\':
				out = append(out, '\\', '\\')
			case '"':
				out = append(out, '\\', '"')
			case '\b':
				out = append(out, '\\', 'b')
			case '\f':
				out = append(out, '\\', 'f')
			case '\n':
				out = append(out, '\\', 'n')
			case '\r':
				out = append(out, '\\', 'r')
			case '\t':
				out = append(out, '\\', 't')
			case '<', '>', '&':
				if escapeHTML {
					out = append(out, '\\', 'u', '0', '0', hexLower[c>>4], hexLower[c&0x0F])
				} else {
					out = append(out, c)
				}
			default:
				if c < 0x20 {
					out = append(out, '\\', 'u', '0', '0', hexLower[c>>4], hexLower[c&0x0F])
				} else {
					out = append(out, c)
				}
			}
			i++
			continue
		}
		r, size := utf8.DecodeRune(src[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			out = append(out, "\ufffd"...)
		case r == '\u2028':
			out = append(out, `\u2028`...)
		case r == '\u2029':
			out = append(out, `\u2029`...)
		default:
			out = append(out, src[i:i+size]...)
		}
		i += size
	}
	return out
}

func appendJSONVariants(seed []byte, add func([]byte)) {
	if !needsJSONEscape(seed) {
		return
	}
	hasSlash := bytes.IndexByte(seed, '/') >= 0
	if hasSlash {
		add(escapeSlash(seed))
	}

	htmlEsc := jsonEscapeBytes(seed, true)
	plainEsc := jsonEscapeBytes(seed, false)
	htmlDiff := !bytes.Equal(htmlEsc, seed)
	plainDiff := !bytes.Equal(plainEsc, seed) && !bytes.Equal(plainEsc, htmlEsc)

	if htmlDiff {
		if hasSlash && bytes.IndexByte(htmlEsc, '/') >= 0 {
			add(escapeSlash(htmlEsc))
		}
		add(htmlEsc)
	} else {
		clear(htmlEsc)
	}

	if plainDiff {
		if hasSlash && bytes.IndexByte(plainEsc, '/') >= 0 {
			add(escapeSlash(plainEsc))
		}
		add(plainEsc)
	} else {
		clear(plainEsc)
	}
}
