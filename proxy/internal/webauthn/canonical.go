package webauthn

import (
	"bytes"
	"errors"
	"slices"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

// ErrNotCanonicalizable means an action is not JSON this package can encode canonically.
var ErrNotCanonicalizable = errors.New("action cannot be canonicalized")

const (
	maxDepth   = 32
	maxSafeInt = 1<<53 - 1
)

// CanonicalAction returns the canonical encoding of an action (docs/formats.md,
// "Actions and challenges"). raw must be a JSON object with a string "kind".
//
// The encoding is RFC 8785 restricted to integers: object keys sorted by UTF-16
// code units, no insignificant whitespace, arrays in given order, strings escaped
// exactly as JavaScript's JSON.stringify escapes them. Numbers must be integers in
// ±(2^53-1) without fraction or exponent. Duplicate keys, invalid UTF-8 and lone
// surrogates are rejected.
func CanonicalAction(raw []byte) ([]byte, error) {
	obj, err := parseObject(raw)
	if err != nil {
		return nil, err
	}
	kind, ok := obj.get("kind")
	if _, isString := kind.(str); !ok || !isString {
		return nil, errors.Join(ErrNotCanonicalizable, errors.New(`action has no string "kind"`))
	}
	return obj.appendTo(nil), nil
}

// CanonicalObject returns the canonical encoding of any JSON object under the
// same rules as CanonicalAction, without requiring "kind". Record MACs use it
// (docs/formats.md, "Record MAC").
func CanonicalObject(raw []byte) ([]byte, error) {
	obj, err := parseObject(raw)
	if err != nil {
		return nil, err
	}
	return obj.appendTo(nil), nil
}

func parseObject(raw []byte) (object, error) {
	p := parser{in: raw}
	p.skipSpace()
	v, err := p.value(0)
	if err != nil {
		return nil, err
	}
	p.skipSpace()
	if p.pos != len(p.in) {
		return nil, p.fail("trailing data")
	}
	obj, ok := v.(object)
	if !ok {
		return nil, errors.Join(ErrNotCanonicalizable, errors.New("not a JSON object"))
	}
	return obj, nil
}

type node interface {
	appendTo(b []byte) []byte
}

type (
	str     string
	number  string
	literal string
	array   []node
	member  struct {
		key   string
		value node
	}
	object []member
)

func (s str) appendTo(b []byte) []byte     { return appendString(b, string(s)) }
func (n number) appendTo(b []byte) []byte  { return append(b, n...) }
func (l literal) appendTo(b []byte) []byte { return append(b, l...) }

func (a array) appendTo(b []byte) []byte {
	b = append(b, '[')
	for i, v := range a {
		if i > 0 {
			b = append(b, ',')
		}
		b = v.appendTo(b)
	}
	return append(b, ']')
}

func (o object) appendTo(b []byte) []byte {
	b = append(b, '{')
	for i, m := range o {
		if i > 0 {
			b = append(b, ',')
		}
		b = appendString(b, m.key)
		b = append(b, ':')
		b = m.value.appendTo(b)
	}
	return append(b, '}')
}

func (o object) get(key string) (node, bool) {
	for _, m := range o {
		if m.key == key {
			return m.value, true
		}
	}
	return nil, false
}

const hexDigits = "0123456789abcdef"

// appendString escapes as JSON.stringify does: '"', '\\' and U+0000–U+001F only.
func appendString(b []byte, s string) []byte {
	b = append(b, '"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"':
			b = append(b, '\\', '"')
		case c == '\\':
			b = append(b, '\\', '\\')
		case c == '\b':
			b = append(b, '\\', 'b')
		case c == '\f':
			b = append(b, '\\', 'f')
		case c == '\n':
			b = append(b, '\\', 'n')
		case c == '\r':
			b = append(b, '\\', 'r')
		case c == '\t':
			b = append(b, '\\', 't')
		case c < 0x20:
			b = append(b, '\\', 'u', '0', '0', hexDigits[c>>4], hexDigits[c&0xf])
		default:
			b = append(b, c)
		}
	}
	return append(b, '"')
}

func compareUTF16(a, b string) int {
	return slices.Compare(utf16.Encode([]rune(a)), utf16.Encode([]rune(b)))
}

type parser struct {
	in  []byte
	pos int
}

func (p *parser) fail(msg string) error {
	return errors.Join(ErrNotCanonicalizable, errors.New(msg+" at offset "+strconv.Itoa(p.pos)))
}

func (p *parser) skipSpace() {
	for p.pos < len(p.in) {
		switch p.in[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *parser) value(depth int) (node, error) {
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
		return str(s), err
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number()
	default:
		for _, lit := range []string{"true", "false", "null"} {
			if bytes.HasPrefix(p.in[p.pos:], []byte(lit)) {
				p.pos += len(lit)
				return literal(lit), nil
			}
		}
		return nil, p.fail("unexpected character")
	}
}

func (p *parser) object(depth int) (node, error) {
	p.pos++ // '{'
	obj := object{}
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
		if _, dup := obj.get(key); dup {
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
		obj = append(obj, member{key, v})
		p.skipSpace()
		if p.pos >= len(p.in) {
			return nil, p.fail("unexpected end")
		}
		switch p.in[p.pos] {
		case ',':
			p.pos++
		case '}':
			p.pos++
			slices.SortFunc(obj, func(a, b member) int { return compareUTF16(a.key, b.key) })
			return obj, nil
		default:
			return nil, p.fail("expected ',' or '}'")
		}
	}
}

func (p *parser) array(depth int) (node, error) {
	p.pos++ // '['
	arr := array{}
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

func (p *parser) number() (node, error) {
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
	return number(lit), nil
}

func (p *parser) string() (string, error) {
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

func (p *parser) escape() (rune, error) {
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
	default:
		return 0, p.fail("invalid escape")
	}
}

func (p *parser) hex4() (rune, error) {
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
