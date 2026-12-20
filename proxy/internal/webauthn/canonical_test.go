package webauthn

import (
	"errors"
	"testing"
)

func TestCanonicalAction(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"sorted keys, no whitespace", ` { "kind" : "vault.unlock", "duration_s" : 3600 } `,
			`{"duration_s":3600,"kind":"vault.unlock"}`},
		{"nested objects sorted, arrays kept", `{"kind":"k","b":[3,1,{"z":1,"a":2}],"a":{"y":true,"x":null}}`,
			`{"a":{"x":null,"y":true},"b":[3,1,{"a":2,"z":1}],"kind":"k"}`},
		{"no HTML escaping", `{"kind":"k","s":"<a>&b"}`, `{"kind":"k","s":"<a>&b"}`},
		{"no escaping of U+2028 or non-ASCII", "{\"kind\":\"k\",\"s\":\" é😀\"}", "{\"kind\":\"k\",\"s\":\" é😀\"}"},
		{"escapes decoded", `{"kind":"k","s":"é😀\/"}`, `{"kind":"k","s":"é😀/"}`},
		{"control characters as JSON.stringify", `{"kind":"k","s":"\b\f\n\r\t\u0001\u001f\"\\"}`,
			`{"kind":"k","s":"\b\f\n\r\t\u0001\u001f\"\\"}`},
		{"keys sorted by UTF-16 code units", "{\"kind\":\"k\",\"｡\":1,\"😀\":2}", "{\"kind\":\"k\",\"😀\":2,\"｡\":1}"},
		{"negative and max safe integers", `{"kind":"k","a":-9007199254740991,"b":9007199254740991,"c":0}`,
			`{"a":-9007199254740991,"b":9007199254740991,"c":0,"kind":"k"}`},
		{"empty containers", `{"kind":"k","a":{},"b":[]}`, `{"a":{},"b":[],"kind":"k"}`},
	}
	for _, c := range cases {
		got, err := CanonicalAction([]byte(c.in))
		if err != nil || string(got) != c.want {
			t.Errorf("%s: got %s, %v; want %s", c.name, got, err, c.want)
			continue
		}
		again, err := CanonicalAction(got)
		if err != nil || string(again) != c.want {
			t.Errorf("%s: not idempotent: %s, %v", c.name, again, err)
		}
	}
}

func TestCanonicalActionRejects(t *testing.T) {
	deep := `{"kind":"k","a":`
	for range maxDepth + 1 {
		deep += "["
	}
	for _, in := range []string{
		``, `[]`, `"kind"`, `{}`, `{"kind":1}`, `{"Kind":"k"}`,
		`{"kind":"k","kind":"k"}`,
		`{"kind":"k","a":1.0}`, `{"kind":"k","a":1e3}`, `{"kind":"k","a":-0}`, `{"kind":"k","a":01}`,
		`{"kind":"k","a":9007199254740992}`, `{"kind":"k","a":-9007199254740992}`,
		`{"kind":"k","a":-}`, `{"kind":"k","a":+1}`,
		"{\"kind\":\"k\",\"a\":\"\xff\"}", `{"kind":"k","a":"\ud800"}`, `{"kind":"k","a":"\udc00"}`,
		`{"kind":"k","a":"\ud800A"}`, "{\"kind\":\"k\",\"a\":\"\n\"}", `{"kind":"k","a":"\x"}`,
		`{"kind":"k"} {}`, `{"kind":"k",}`, `{"kind":"k","a":[1,]}`, `{"kind":"k","a":tru}`,
		`{"kind":"k"`, `{"kind":"k","a":"\u12"}`, `{'kind':'k'}`,
		deep,
	} {
		if got, err := CanonicalAction([]byte(in)); !errors.Is(err, ErrNotCanonicalizable) {
			t.Errorf("CanonicalAction(%q) = %s, %v; want ErrNotCanonicalizable", in, got, err)
		}
	}
}
