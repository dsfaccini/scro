package intake

import (
	"errors"
	"strings"
	"testing"
)

// The vectors pin the refusals both consumers must make; these are the
// strict JSON edges Go's decoder alone would accept.
func TestParsePlaintextStrictJSON(t *testing.T) {
	for name, in := range map[string]string{
		"case-folded member":   `{"entries":[{"Index":0,"source":"s","name":"n","value":"v"}]}`,
		"null value":           `{"entries":[{"index":0,"source":"s","name":"n","value":null}]}`,
		"string index":         `{"entries":[{"index":"0","source":"s","name":"n","value":"v"}]}`,
		"fractional index":     `{"entries":[{"index":0.0,"source":"s","name":"n","value":"v"}]}`,
		"unknown top-level":    `{"entries":[{"index":0,"source":"s","name":"n","value":"v"}],"x":1}`,
		"trailing data":        `{"entries":[{"index":0,"source":"s","name":"n","value":"v"}]} {}`,
		"top-level array":      `[{"index":0,"source":"s","name":"n","value":"v"}]`,
		"invalid UTF-8":        "{\"entries\":[{\"index\":0,\"source\":\"s\",\"name\":\"n\",\"value\":\"\xff\"}]}",
		"lone surrogate":       `{"entries":[{"index":0,"source":"s","name":"n","value":"\ud800"}]}`,
		"entries not an array": `{"entries":{}}`,
	} {
		if _, err := ParsePlaintext([]byte(in)); !errors.Is(err, ErrNotStrictJSON) {
			t.Errorf("%s: err = %v, want ErrNotStrictJSON", name, err)
		}
	}
	entries, err := ParsePlaintext([]byte(` {"entries": [{"value": "v", "name": "n", "source": "s", "index": 0}]} `))
	if err != nil || len(entries) != 1 || entries[0] != (Entry{Source: "s", Name: "n", Value: "v"}) {
		t.Fatalf("members in any order with whitespace = %v, %v", entries, err)
	}
}

// The vectors pin a newline in a name and NUL in a value; these pin the rest
// of the character rule.
func TestParsePlaintextCharacters(t *testing.T) {
	for name, c := range map[string]struct {
		in   string
		want error
	}{
		"DEL in source":  {`{"entries":[{"index":0,"source":"s\u007f","name":"n","value":"v"}]}`, ErrControlCharacter},
		"tab in source":  {`{"entries":[{"index":0,"source":"s\t","name":"n","value":"v"}]}`, ErrControlCharacter},
		"U+001F in name": {`{"entries":[{"index":0,"source":"s","name":"n\u001f","value":"v"}]}`, ErrControlCharacter},
		"NUL in name":    {`{"entries":[{"index":0,"source":"s","name":"\u0000","value":"v"}]}`, ErrControlCharacter},
		"empty source":   {`{"entries":[{"index":0,"source":"","name":"n","value":"v"}]}`, ErrEmptyField},
		"whitespace past the size bound": {
			`{"entries":[{"index":0,"source":"s","name":"n","value":"v"}]}` + strings.Repeat(" ", MaxPlaintextBytes), ErrPlaintextTooLarge,
		},
	} {
		if _, err := ParsePlaintext([]byte(c.in)); !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", name, err, c.want)
		}
	}
	if _, err := ParsePlaintext([]byte(`{"entries":[{"index":0,"source":"s\u0085","name":"n\u0085","value":"\u0001\u001f\u007f\n"}]}`)); err != nil {
		t.Fatalf("C1 controls in source and name, and controls but NUL in value: %v", err)
	}
}
