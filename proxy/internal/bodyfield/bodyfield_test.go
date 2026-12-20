package bodyfield

import (
	"encoding/json"
	"errors"
	"testing"
)

// TestRead: what Read finds on one key and on two, and the body it refuses
// whatever the path. internal/lifetimecap and internal/sipcall test the rules
// through their checks.
func TestRead(t *testing.T) {
	for _, c := range []struct {
		name, body string
		path       []string
		want       Field
		refusal    Refusal
	}{
		{"empty", ``, []string{"a"}, Field{}, 0},
		{"absent", `{"b":1}`, []string{"a"}, Field{}, 0},
		{"number", `{"a":5}`, []string{"a"}, Field{Found: true, Value: json.Number("5")}, 0},
		{"string", `{"a":"x"}`, []string{"a"}, Field{Found: true, Value: "x"}, 0},
		{"null", `{"a":null}`, []string{"a"}, Field{Found: true, Value: nil}, 0},
		{"object", `{"a":{"b":1},"c":2}`, []string{"a"}, Field{Found: true, Value: json.Delim('{')}, 0},
		{"array", `{"a":[1,2],"c":2}`, []string{"a"}, Field{Found: true, Value: json.Delim('[')}, 0},
		{"nested", `{"a":{"b":"x"}}`, []string{"a", "b"}, Field{Found: true, Value: "x"}, 0},
		{"nested absent", `{"a":{"c":"x"}}`, []string{"a", "b"}, Field{}, 0},
		{"parent absent", `{"c":{"b":"x"}}`, []string{"a", "b"}, Field{}, 0},
		{"parent not object", `{"a":"x"}`, []string{"a", "b"}, Field{NotObject: true}, 0},
		{"parent array", `{"a":[{"b":"x"}]}`, []string{"a", "b"}, Field{NotObject: true}, 0},
		{"duplicate off the path is read", `{"c":{"d":1,"d":2},"a":1}`, []string{"a"}, Field{Found: true, Value: json.Number("1")}, 0},

		{"duplicate", `{"a":1,"a":2}`, []string{"a"}, Field{}, RefDuplicateKey},
		{"duplicate other key", `{"c":1,"a":1,"c":2}`, []string{"a"}, Field{}, RefDuplicateKey},
		{"spelling", `{"a_b":1,"AB":2}`, []string{"a_b"}, Field{}, RefKeySpelling},
		{"not object", `[1]`, []string{"a"}, Field{}, RefNotObject},
		{"truncated", `{"a":1`, []string{"a"}, Field{}, RefNotObject},
		{"trailing", `{"a":1} {}`, []string{"a"}, Field{}, RefNotObject},
		{"broken after the field", `{"a":1,"b":[}`, []string{"a"}, Field{}, RefNotObject},
	} {
		f, err := Read([]byte(c.body), c.path...)
		var got Refusal
		if e, ok := errors.AsType[*Error](err); ok {
			got = e.Refusal
		} else if err != nil {
			t.Fatalf("%s: error %v is not an *Error", c.name, err)
		}
		if got != c.refusal || f != c.want {
			t.Errorf("%s: %+v, refusal %d; want %+v, refusal %d", c.name, f, got, c.want, c.refusal)
		}
	}
	if _, err := Read([]byte(`{}`)); err == nil {
		t.Error("Read with no path returned no error")
	}
}
