// Package bodyfield finds the routes whose request body names a value the
// proxy process checks before it sends the request, and reads that one value
// from the body strictly. The lifetime cap (internal/lifetimecap) and the SIP
// call check (internal/sipcall) read their fields through it. Pure.
//
// Route.On finds a route as an allowlist deny rule matches a path, and more
// broadly, so that no spelling of the path a server may route to steps around
// the check.
//
// Read fails closed. It refuses:
//   - a body that is not exactly one JSON object in UTF-8, or that nests
//     arrays and objects deeper than MaxDepth;
//   - a key twice in an object on the field's path, or a key there that spells
//     the path's key another way, such as Expires_After, expiresAfter or
//     SECONDS, which a lenient parser may read as that key.
//
// An empty body holds no field.
package bodyfield

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxDepth is the deepest nesting of arrays and objects Read reads; the
// body's object is at depth 1.
const MaxDepth = 64

// Route is a route whose request body names a value the proxy process checks.
type Route struct {
	// Host is lowercase, without a port.
	Host   string
	Method string
	// Path holds no ".", ":" or ";".
	Path string
}

// On reports whether method and u are on r. It matches the host in any case,
// with or without the port 443 and a final dot, and the method in any case.
// It matches the escaped path with its percent-encodings decoded, again where
// decoding forms one, split at "/" and "\" both before and after decoding,
// with empty and "." segments dropped and ".." applied, each segment in any
// case and with anything after a ".", ":" or ";" in it ignored.
func (r Route) On(method string, u *url.URL) bool {
	host := strings.TrimSuffix(strings.TrimSuffix(strings.ToLower(u.Host), ":443"), ".")
	if host != r.Host || !strings.EqualFold(r.Method, method) {
		return false
	}
	plain, split := segments(u.EscapedPath())
	return matches(r.Path, plain) || matches(r.Path, split)
}

// segments returns the segments of escaped split before decoding, and split
// after.
func segments(escaped string) (plain, split []string) {
	slash := func(r rune) bool { return r == '/' || r == '\\' }
	for _, s := range strings.FieldsFunc(escaped, slash) {
		plain = push(plain, decode(s))
	}
	for _, s := range strings.FieldsFunc(decode(escaped), slash) {
		split = push(split, s)
	}
	return plain, split
}

func push(segs []string, s string) []string {
	switch s {
	case ".":
		return segs
	case "..":
		return segs[:max(len(segs)-1, 0)]
	}
	return append(segs, s)
}

// decode replaces each percent-encoding in s with its byte, and again each
// one a replacement forms, as a server that decodes twice reads a double
// encoding. Each byte is appended once and each replacement drops two, so it
// runs in linear time.
func decode(s string) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		b = append(b, s[i])
		for n := len(b); n >= 3 && b[n-3] == '%'; n = len(b) {
			hi, ok1 := unhex(b[n-2])
			lo, ok2 := unhex(b[n-1])
			if !ok1 || !ok2 {
				break
			}
			b = append(b[:n-3], hi<<4|lo)
		}
	}
	return string(b)
}

func unhex(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// matches reports whether segs are path's segments.
func matches(path string, segs []string) bool {
	want := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(segs) != len(want) {
		return false
	}
	for i, w := range want {
		s := segs[i]
		if j := strings.IndexAny(s, ".:;"); j >= 0 {
			s = s[:j]
		}
		if !strings.EqualFold(w, s) {
			return false
		}
	}
	return true
}

// Refusal is the rule of Read a body fails.
type Refusal int

const (
	// RefNotObject: the body is not exactly one JSON object in UTF-8.
	RefNotObject Refusal = iota + 1
	// RefTooDeep: the body nests arrays and objects deeper than MaxDepth.
	RefTooDeep
	// RefDuplicateKey: an object on the field's path holds a key twice.
	RefDuplicateKey
	// RefKeySpelling: an object on the field's path holds a key that spells
	// the path's key another way.
	RefKeySpelling
)

var reasons = map[Refusal]string{
	RefNotObject:    "the body is not exactly one JSON object in UTF-8",
	RefTooDeep:      "the body nests deeper than " + strconv.Itoa(MaxDepth) + " levels",
	RefDuplicateKey: "an object on the field's path holds a key twice",
	RefKeySpelling:  "an object on the field's path holds another spelling of its key",
}

// Error is a body Read refuses.
type Error struct {
	Refusal Refusal
}

func (e *Error) Error() string { return "bodyfield: " + reasons[e.Refusal] }

// Field is what Read finds at a path.
type Field struct {
	// Found: the body holds every key of the path, each but the last on an
	// object.
	Found bool
	// Value is the first token of the value at the path when Found: a
	// json.Number, a string, a bool, nil, or json.Delim('{') or '[' for an
	// object or an array.
	Value json.Token
	// NotObject: a member on the path before its last key is not an object.
	NotObject bool
}

// Read reads body, empty or one JSON object, and returns what it holds at
// path, one key or more: the key in the body's object, then the key in that
// member's object, and so on. It reads every token of the body and keeps none
// but the field's first.
func Read(body []byte, path ...string) (Field, error) {
	if len(path) == 0 {
		return Field{}, errors.New("bodyfield: Read needs a path")
	}
	w := walk{dec: json.NewDecoder(bytes.NewReader(body))}
	if len(body) == 0 {
		return Field{}, nil
	}
	if !utf8.Valid(body) {
		return Field{}, &Error{Refusal: RefNotObject}
	}
	w.dec.UseNumber()
	t, err := w.token()
	if err != nil {
		return Field{}, err
	}
	if t != json.Delim('{') {
		return Field{}, &Error{Refusal: RefNotObject}
	}
	if err := w.object(path); err != nil {
		return Field{}, err
	}
	if _, err := w.dec.Token(); err != io.EOF {
		return Field{}, &Error{Refusal: RefNotObject}
	}
	return w.field, nil
}

// walk reads a body token by token, so a duplicate key, which encoding/json's
// Unmarshal would resolve to its last value, stays visible.
type walk struct {
	dec   *json.Decoder
	depth int
	field Field
}

func (w *walk) token() (json.Token, error) {
	t, err := w.dec.Token()
	if err != nil {
		return nil, &Error{Refusal: RefNotObject}
	}
	switch t {
	case json.Delim('{'), json.Delim('['):
		if w.depth++; w.depth > MaxDepth {
			return nil, &Error{Refusal: RefTooDeep}
		}
	case json.Delim('}'), json.Delim(']'):
		w.depth--
	}
	return t, nil
}

// object reads the members of the object whose '{' w read last, through its
// '}', and descends into the member path[0].
func (w *walk) object(path []string) error {
	seen := map[string]bool{}
	for {
		t, err := w.token()
		if err != nil {
			return err
		}
		if t == json.Delim('}') {
			return nil
		}
		key, ok := t.(string)
		if !ok {
			return &Error{Refusal: RefNotObject}
		}
		if seen[key] {
			return &Error{Refusal: RefDuplicateKey}
		}
		if key != path[0] && respells(key, path[0]) {
			return &Error{Refusal: RefKeySpelling}
		}
		seen[key] = true
		v, err := w.token()
		if err != nil {
			return err
		}
		switch {
		case key != path[0]:
			err = w.skip(v)
		case len(path) == 1:
			w.field = Field{Found: true, Value: v}
			err = w.skip(v)
		case v == json.Delim('{'):
			err = w.object(path[1:])
		default:
			w.field.NotObject = true
			err = w.skip(v)
		}
		if err != nil {
			return err
		}
	}
}

// skip reads through the end of the value whose first token is v.
func (w *walk) skip(v json.Token) error {
	if v != json.Delim('{') && v != json.Delim('[') {
		return nil
	}
	for end := w.depth - 1; w.depth > end; {
		if _, err := w.token(); err != nil {
			return err
		}
	}
	return nil
}

// respells reports whether key spells want another way: in another case, or
// with characters other than letters and digits added or left out.
func respells(key, want string) bool {
	return strings.EqualFold(lettersAndDigits(key), lettersAndDigits(want))
}

func lettersAndDigits(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return r
		}
		return -1
	}, s)
}
