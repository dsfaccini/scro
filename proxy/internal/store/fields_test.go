package store

import (
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
)

func fieldsCredential(edit func(*Credential)) Credential {
	c := Credential{
		Env: []string{"APP_KEY", "CLIENT_ID"},
		Fields: []Field{
			{Name: "client_id", Kind: FieldIdentifier, Value: "abc.access", Env: "CLIENT_ID"},
			{Name: "app_key", Kind: FieldSecret, Env: "APP_KEY"},
			{Name: "pin", Kind: FieldSecret},
		},
		Inject: []Injection{
			{Host: "a.example.com", Scheme: SchemeFields, Place: []Placement{
				{In: PlaceHeader, Name: "X-Client-Id", Value: "{client_id}"},
				{In: PlaceHeader, Name: "X-App-Key", Value: "Key {app_key}"},
			}},
			{Host: "b.example.com", Scheme: SchemeFields, Place: []Placement{
				{In: PlaceBasic, Value: "{client_id}:{pin}"},
				{In: PlaceQuery, Name: "apikey", Value: "{app_key}"},
			}},
		},
	}
	if edit != nil {
		edit(&c)
	}
	return c
}

func TestValidateFields(t *testing.T) {
	t.Parallel()
	if err := ValidateFields(fieldsCredential(nil)); err != nil {
		t.Fatal(err)
	}
	if err := ValidateFields(Credential{Inject: []Injection{{Scheme: SchemeBearer}}}); err != nil {
		t.Fatalf("a credential with one secret: %v", err)
	}
	place := func(p ...Placement) func(*Credential) {
		return func(c *Credential) { c.Inject[0].Place = p }
	}
	key := Placement{In: PlaceHeader, Name: "X-App-Key", Value: "{app_key}"}
	for name, edit := range map[string]func(*Credential){
		"placements with no fields":     func(c *Credential) { c.Fields = nil },
		"a gate":                        func(c *Credential) { c.Gate = "github" },
		"a group":                       func(c *Credential) { c.Group = "g" },
		"no secret field":               func(c *Credential) { c.Fields = c.Fields[:1] },
		"a field twice":                 func(c *Credential) { c.Fields = append(c.Fields, c.Fields[2]) },
		"a field name":                  func(c *Credential) { c.Fields[2].Name = "Pin" },
		"a kind":                        func(c *Credential) { c.Fields[2].Kind = "public" },
		"a listed secret":               func(c *Credential) { c.Fields[2].Value = "1234" },
		"an identifier with no value":   func(c *Credential) { c.Fields[0].Value = "" },
		"an identifier a shell reads":   func(c *Credential) { c.Fields[0].Value = "$(id)" },
		"env beside the fields":         func(c *Credential) { c.Env = []string{"APP_KEY"} },
		"one variable for two fields":   func(c *Credential) { c.Fields[0].Env, c.Env = "APP_KEY", []string{"APP_KEY", "APP_KEY"} },
		"another scheme":                func(c *Credential) { c.Inject[0] = Injection{Host: "a.example.com", Scheme: SchemeBearer} },
		"an unused secret":              func(c *Credential) { c.Inject = c.Inject[:1] },
		"no placement":                  place(),
		"an identifier alone":           place(Placement{In: PlaceHeader, Name: "X-Client-Id", Value: "{client_id}"}),
		"an unknown field":              place(key, Placement{In: PlaceHeader, Name: "X-Other", Value: "{other}"}),
		"a header twice":                place(key, Placement{In: PlaceHeader, Name: "x-app-key", Value: "{pin}"}),
		"basic and Authorization":       place(key, Placement{In: PlaceBasic, Value: "{client_id}:{pin}"}, Placement{In: PlaceHeader, Name: "Authorization", Value: "{pin}"}),
		"a parameter twice":             place(Placement{In: PlaceQuery, Name: "k", Value: "{pin}"}, Placement{In: PlaceQuery, Name: "K", Value: "{app_key}"}),
		"a header that frames":          place(key, Placement{In: PlaceHeader, Name: "Transfer-Encoding", Value: "{pin}"}),
		"a header that sets the method": place(key, Placement{In: PlaceHeader, Name: "X-HTTP-Method-Override", Value: "{pin}"}),
		"a header with no field":        place(key, Placement{In: PlaceHeader, Name: "X-Other", Value: "fixed"}),
		"a stray brace":                 place(key, Placement{In: PlaceHeader, Name: "X-Other", Value: "{pin}}"}),
		"a control character":           place(key, Placement{In: PlaceHeader, Name: "X-Other", Value: "{pin}\r\nHost: x"}),
		"a templated query":             place(key, Placement{In: PlaceQuery, Name: "k", Value: "a{pin}"}),
		"a query name":                  place(key, Placement{In: PlaceQuery, Name: "a&b", Value: "{pin}"}),
		"a basic with no colon":         place(key, Placement{In: PlaceBasic, Value: "{pin}"}),
		"a named basic":                 place(key, Placement{In: PlaceBasic, Name: "x", Value: "{client_id}:{pin}"}),
		"another part":                  place(key, Placement{In: "body", Name: "x", Value: "{pin}"}),
	} {
		if err := ValidateFields(fieldsCredential(edit)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestFieldValues(t *testing.T) {
	t.Parallel()
	c := fieldsCredential(nil)
	got, err := FieldValues(c, []byte(`{"app_key":"s3cr{pin}et","pin":"12\"34"}`))
	if err != nil {
		t.Fatal(err)
	}
	if got["client_id"] != "abc.access" || got["app_key"] != "s3cr{pin}et" || got["pin"] != `12"34` {
		t.Fatalf("values %q", got)
	}
	// A value that holds "{pin}" is not a template.
	if v, err := c.Inject[0].Place[1].Render(got); err != nil || v != "Key s3cr{pin}et" {
		t.Fatalf("rendered %q, %v", v, err)
	}
	for name, secret := range map[string]string{
		"not JSON":          "sensitive",
		"an array":          `["sensitive"]`,
		"a missing field":   `{"app_key":"sensitive"}`,
		"another field":     `{"app_key":"sensitive","pin":"1","client_id":"x"}`,
		"a field twice":     `{"app_key":"sensitive","app_key":"b","pin":"1"}`,
		"a number":          `{"app_key":"sensitive","pin":1}`,
		"an object":         `{"app_key":"sensitive","pin":{}}`,
		"an empty value":    `{"app_key":"sensitive","pin":""}`,
		"a line break":      `{"app_key":"sensitive\r\nX: y","pin":"1"}`,
		"a space at an end": `{"app_key":"sensitive ","pin":"1"}`,
		"no ASCII":          `{"app_key":"sensitivé","pin":"1"}`,
		"text after it":     `{"app_key":"sensitive","pin":"1"} x`,
		"cut short":         `{"app_key":"sensitive","pin":"1"`,
		"too long":          `{"app_key":"` + strings.Repeat("s", MaxFieldSecretBytes+1) + `","pin":"1"}`,
	} {
		_, err := FieldValues(c, []byte(secret))
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "sensitiv") {
			t.Errorf("%s: the error carries the value: %v", name, err)
		}
	}
	c.Inject[1].Place[0].Value = "{app_key}:{pin}"
	if _, err := FieldValues(c, []byte(`{"app_key":"a:b","pin":"1"}`)); err == nil {
		t.Error("a basic user name with ':' was accepted")
	}
}

// TestPlacementBoundsAndLegacyOpen checks RenderedLen, MaxRenderedLen,
// ValidatePlacementBounds at the 16 KiB boundary, FieldValues refusing
// oversized rendered values without leaking secrets, and store.Open still
// loading pre-upgrade records whose templates exceed worst-case 16 KiB.
func TestPlacementBoundsAndLegacyOpen(t *testing.T) {
	t.Parallel()
	exact := Placement{In: PlaceHeader, Name: "X-Exact", Value: "{s}{s}{s}{s}"}
	over := Placement{In: PlaceHeader, Name: "X-Over", Value: "x{s}{s}{s}{s}"}
	byName := map[string]Field{
		"id": {Name: "id", Kind: FieldIdentifier, Value: "abc"},
		"s":  {Name: "s", Kind: FieldSecret},
	}

	if n, err := exact.MaxRenderedLen(byName); err != nil || n != MaxRenderedPlacementBytes {
		t.Fatalf("exact MaxRenderedLen = (%d, %v), want (%d, nil)", n, err, MaxRenderedPlacementBytes)
	}
	if n, err := over.MaxRenderedLen(byName); err != nil || n != MaxRenderedPlacementBytes+1 {
		t.Fatalf("over MaxRenderedLen = (%d, %v), want (%d, nil)", n, err, MaxRenderedPlacementBytes+1)
	}
	idExact := Placement{In: PlaceHeader, Name: "X-ID", Value: "abc{s}{s}{s}{s}"}
	if n, err := idExact.MaxRenderedLen(byName); err != nil || n != MaxRenderedPlacementBytes+3 {
		t.Fatalf("idExact MaxRenderedLen = (%d, %v), want (%d, nil)", n, err, MaxRenderedPlacementBytes+3)
	}

	vals := map[string]string{"id": "abc", "s": strings.Repeat("Z", MaxFieldSecretBytes)}
	if n, err := exact.RenderedLen(vals); err != nil || n != MaxRenderedPlacementBytes {
		t.Fatalf("exact RenderedLen = (%d, %v), want (%d, nil)", n, err, MaxRenderedPlacementBytes)
	}
	if n, err := over.RenderedLen(vals); err != nil || n != MaxRenderedPlacementBytes+1 {
		t.Fatalf("over RenderedLen = (%d, %v), want (%d, nil)", n, err, MaxRenderedPlacementBytes+1)
	}
	if _, err := exact.RenderedLen(map[string]string{}); err == nil {
		t.Fatal("RenderedLen accepted missing field")
	}

	mkCred := func(p Placement) Credential {
		return Credential{
			ID:         "legacy-fields",
			Ciphertext: []byte("ct"),
			Allow:      []allowlist.Rule{{Host: "api.example.com", Methods: []string{"GET"}, Path: "/**"}},
			Deny:       []allowlist.Rule{},
			Fields:     []Field{{Name: "s", Kind: FieldSecret}},
			Inject:     []Injection{{Host: "api.example.com", Scheme: SchemeFields, Place: []Placement{p}}},
			MAC:        make([]byte, 32),
		}
	}

	if err := ValidatePlacementBounds(mkCred(exact)); err != nil {
		t.Fatalf("16 KiB boundary rejected: %v", err)
	}
	if err := ValidatePlacementBounds(mkCred(over)); err == nil {
		t.Fatal("16 KiB + 1 placement template accepted")
	}

	secretVal := "SENSITIVE-" + strings.Repeat("Q", MaxFieldSecretBytes-len("SENSITIVE-"))
	if _, err := FieldValues(mkCred(over), []byte(`{"s":"`+secretVal+`"}`)); err == nil {
		t.Fatal("FieldValues accepted rendered placement > 16 KiB")
	} else if strings.Contains(err.Error(), "SENSITIVE") {
		t.Fatalf("FieldValues error leaked secret value: %v", err)
	}

	// Pre-upgrade state.json with a template exceeding worst-case 16 KiB must
	// still load cleanly via store.Open.
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	legacy := mkCred(Placement{In: PlaceHeader, Name: "X-Legacy", Value: "{s}{s}{s}{s}{s}"})
	if err := s.Update(func(st *State) error {
		_ = setUp(st)
		st.Credentials = append(st.Credentials, legacy)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err != nil {
		t.Fatalf("store.Open rejected pre-upgrade oversized template: %v", err)
	}
}

// TestCredentialCloneSharesNothing: an edit of a clone's placement or field
// never reaches the stored record.
func TestCredentialCloneSharesNothing(t *testing.T) {
	t.Parallel()
	c := fieldsCredential(nil)
	d := c.clone()
	d.Inject[0].Place[0].Value, d.Fields[0].Value = "x", "x"
	if c.Inject[0].Place[0].Value == "x" || c.Fields[0].Value == "x" {
		t.Fatal("a clone shares its fields or placements")
	}
}
