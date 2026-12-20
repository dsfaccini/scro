package fetch

import (
	"bytes"
	"errors"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

// The strict decoder applies the canonical-action rules (docs/formats.md
// "Actions and challenges", DECISIONS.md D35, D40): keys are compared exactly
// and case-sensitively, a duplicate key at any depth, invalid UTF-8, a lone
// surrogate, a fraction, an exponent, -0, an integer outside ±(2^53−1) and
// nesting deeper than 32 levels are rejected. It mirrors the parser behind
// webauthn.CanonicalAction, which that package does not export.

const (
	maxDepth   = 32
	maxSafeInt = 1<<53 - 1
)

type jsonValue interface{ isJSON() }

type (
	jsonObject map[string]jsonValue
	jsonArray  []jsonValue
	jsonString string
	jsonNumber string
	jsonBool   bool
	jsonNull   struct{}
)

func (jsonObject) isJSON() {}
func (jsonArray) isJSON()  {}
func (jsonString) isJSON() {}
func (jsonNumber) isJSON() {}
func (jsonBool) isJSON()   {}
func (jsonNull) isJSON()   {}

var errStrictJSON = errors.New("body is not strict JSON")

// decodeStrict parses one JSON value that fills all of in.
func decodeStrict(in []byte) (jsonValue, error) {
	p := strictParser{in: in}
	p.skipSpace()
	v, err := p.value(0)
	if err != nil {
		return nil, err
	}
	p.skipSpace()
	if p.pos != len(p.in) {
		return nil, p.fail("trailing data")
	}
	return v, nil
}

type strictParser struct {
	in  []byte
	pos int
}

func (p *strictParser) fail(msg string) error {
	return errors.Join(errStrictJSON, errors.New(msg+" at offset "+strconv.Itoa(p.pos)))
}

func (p *strictParser) skipSpace() {
	for p.pos < len(p.in) {
		switch p.in[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *strictParser) value(depth int) (jsonValue, error) {
	if depth > maxDepth {
		return nil, p.fail("nesting too deep")
	}
	if p.pos >= len(p.in) {
		return nil, p.fail("unexpected end")
	}
	switch c := p.in[p.pos]; {
	case c == '{':
		return p.object(depth)
	case c == '[':
		return p.array(depth)
	case c == '"':
		s, err := p.string()
		return jsonString(s), err
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number()
	case bytes.HasPrefix(p.in[p.pos:], []byte("true")):
		p.pos += 4
		return jsonBool(true), nil
	case bytes.HasPrefix(p.in[p.pos:], []byte("false")):
		p.pos += 5
		return jsonBool(false), nil
	case bytes.HasPrefix(p.in[p.pos:], []byte("null")):
		p.pos += 4
		return jsonNull{}, nil
	}
	return nil, p.fail("unexpected character")
}

func (p *strictParser) object(depth int) (jsonValue, error) {
	p.pos++ // '{'
	obj := jsonObject{}
	p.skipSpace()
	if p.pos < len(p.in) && p.in[p.pos] == '}' {
		p.pos++
		return obj, nil
	}
	for {
		p.skipSpace()
		if p.pos >= len(p.in) || p.in[p.pos] != '"' {
			return nil, p.fail("expected object key")
		}
		key, err := p.string()
		if err != nil {
			return nil, err
		}
		if _, dup := obj[key]; dup {
			return nil, p.fail("duplicate key")
		}
		p.skipSpace()
		if p.pos >= len(p.in) || p.in[p.pos] != ':' {
			return nil, p.fail("expected ':'")
		}
		p.pos++
		p.skipSpace()
		v, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		obj[key] = v
		p.skipSpace()
		if p.pos >= len(p.in) {
			return nil, p.fail("unexpected end")
		}
		switch p.in[p.pos] {
		case ',':
			p.pos++
		case '}':
			p.pos++
			return obj, nil
		default:
			return nil, p.fail("expected ',' or '}'")
		}
	}
}

func (p *strictParser) array(depth int) (jsonValue, error) {
	p.pos++ // '['
	arr := jsonArray{}
	p.skipSpace()
	if p.pos < len(p.in) && p.in[p.pos] == ']' {
		p.pos++
		return arr, nil
	}
	for {
		p.skipSpace()
		v, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		arr = append(arr, v)
		p.skipSpace()
		if p.pos >= len(p.in) {
			return nil, p.fail("unexpected end")
		}
		switch p.in[p.pos] {
		case ',':
			p.pos++
		case ']':
			p.pos++
			return arr, nil
		default:
			return nil, p.fail("expected ',' or ']'")
		}
	}
}

func (p *strictParser) number() (jsonValue, error) {
	start := p.pos
	if p.in[p.pos] == '-' {
		p.pos++
	}
	digits := p.pos
	for p.pos < len(p.in) && p.in[p.pos] >= '0' && p.in[p.pos] <= '9' {
		p.pos++
	}
	if p.pos < len(p.in) {
		switch p.in[p.pos] {
		case '.', 'e', 'E':
			return nil, p.fail("only integers are allowed")
		}
	}
	lit := string(p.in[start:p.pos])
	switch {
	case p.pos == digits:
		return nil, p.fail("expected digit")
	case p.in[digits] == '0' && p.pos-digits > 1:
		return nil, p.fail("leading zero")
	case lit == "-0":
		return nil, p.fail("negative zero")
	}
	n, err := strconv.ParseInt(lit, 10, 64)
	if err != nil || n > maxSafeInt || n < -maxSafeInt {
		return nil, p.fail("integer outside ±(2^53-1)")
	}
	return jsonNumber(lit), nil
}

func (p *strictParser) string() (string, error) {
	p.pos++ // opening quote
	var out []byte
	for {
		if p.pos >= len(p.in) {
			return "", p.fail("unterminated string")
		}
		c := p.in[p.pos]
		switch {
		case c == '"':
			p.pos++
			return string(out), nil
		case c < 0x20:
			return "", p.fail("control character in string")
		case c == '\\':
			r, err := p.escape()
			if err != nil {
				return "", err
			}
			out = utf8.AppendRune(out, r)
		case c < utf8.RuneSelf:
			out = append(out, c)
			p.pos++
		default:
			r, size := utf8.DecodeRune(p.in[p.pos:])
			if r == utf8.RuneError && size <= 1 {
				return "", p.fail("invalid UTF-8")
			}
			out = append(out, p.in[p.pos:p.pos+size]...)
			p.pos += size
		}
	}
}

func (p *strictParser) escape() (rune, error) {
	p.pos++ // backslash
	if p.pos >= len(p.in) {
		return 0, p.fail("unterminated escape")
	}
	c := p.in[p.pos]
	p.pos++
	switch c {
	case '"', '\\', '/':
		return rune(c), nil
	case 'b':
		return '\b', nil
	case 'f':
		return '\f', nil
	case 'n':
		return '\n', nil
	case 'r':
		return '\r', nil
	case 't':
		return '\t', nil
	case 'u':
		r, err := p.hex4()
		if err != nil {
			return 0, err
		}
		if !utf16.IsSurrogate(r) {
			return r, nil
		}
		if r >= 0xdc00 || !bytes.HasPrefix(p.in[p.pos:], []byte(`\u`)) {
			return 0, p.fail("lone surrogate")
		}
		p.pos += 2
		lo, err := p.hex4()
		if err != nil {
			return 0, err
		}
		pair := utf16.DecodeRune(r, lo)
		if pair == utf8.RuneError {
			return 0, p.fail("lone surrogate")
		}
		return pair, nil
	}
	return 0, p.fail("invalid escape")
}

func (p *strictParser) hex4() (rune, error) {
	if p.pos+4 > len(p.in) {
		return 0, p.fail("short \\u escape")
	}
	n, err := strconv.ParseUint(string(p.in[p.pos:p.pos+4]), 16, 16)
	if err != nil {
		return 0, p.fail("invalid \\u escape")
	}
	p.pos += 4
	return rune(n), nil
}
