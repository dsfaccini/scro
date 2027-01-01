package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
)

// FieldKind says whether a credential field's value is sealed.
type FieldKind string

const (
	// FieldSecret is a value held only in the credential's ciphertext.
	FieldSecret FieldKind = "secret"
	// FieldIdentifier is a value that is no secret, such as an account id. It
	// is stored readable in the record, and the record MAC covers it.
	FieldIdentifier FieldKind = "identifier"
)

// Field is one named value of a credential with several.
type Field struct {
	Name string    `json:"name"`
	Kind FieldKind `json:"kind"`
	// Value is an identifier's value, absent for a secret field.
	Value string `json:"value,omitempty"`
	// Env is the variable an agent machine sets for the field: to the
	// credential's placeholder for a secret, to Value for an identifier.
	// Absent for none.
	Env string `json:"env,omitempty"`
}

// PlaceIn is the part of a request a placement fills.
type PlaceIn string

const (
	PlaceHeader PlaceIn = "header" // {name}: {value}
	PlaceBasic  PlaceIn = "basic"  // Authorization: Basic base64({value}), value "{user}:{password}"
	// PlaceQuery puts the value in the URL, where the service's logs may keep
	// it, so no preset uses it and the vault page asks the person to confirm it.
	PlaceQuery PlaceIn = "query" // ?{name}={value}
)

// Placement attaches fields to one part of a request. Value is a template:
// text with "{field}" for each field's value.
type Placement struct {
	In    PlaceIn `json:"in"`
	Name  string  `json:"name,omitempty"`
	Value string  `json:"value"`
}

const (
	// MaxFields bounds a credential's fields, and MaxPlacements the placements
	// of one injection.
	MaxFields     = 8
	MaxPlacements = 8
	// MaxFieldSecretBytes bounds one secret field's value.
	MaxFieldSecretBytes = 4 << 10
	// MaxRenderedPlacementBytes bounds a single rendered fields placement value
	// so repeating templates cannot amplify a 4 KiB secret into an oversized header
	// or redactor pattern.
	MaxRenderedPlacementBytes = 16 << 10
)

var (
	fieldName       = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	identifierValue = regexp.MustCompile(`^[!-~]{1,256}$`)
	// identifierEnvValue is a value a setup line prints as it is.
	identifierEnvValue = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
	placeHeaderName    = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	placeQueryName     = regexp.MustCompile(`^[A-Za-z0-9_.~-]{1,64}$`)
	placeTemplate      = regexp.MustCompile(`^[ -~]{1,256}$`)
	basicTemplate      = regexp.MustCompile(`^\{[a-z][a-z0-9_]{0,31}\}:\{[a-z][a-z0-9_]{0,31}\}$`)
	queryTemplate      = regexp.MustCompile(`^\{[a-z][a-z0-9_]{0,31}\}$`)
	fieldRef           = regexp.MustCompile(`\{([a-z][a-z0-9_]{0,31})\}`)
)

// refusedPlaceHeaders are headers that frame a request, belong to one hop or
// change its method, which no placement sets.
var refusedPlaceHeaders = []string{
	"host", "content-length", "content-type", "content-encoding", "transfer-encoding", "connection", "keep-alive", "te", "trailer", "upgrade", "expect",
	"proxy-authorization", "proxy-authenticate", "proxy-connection",
	"x-http-method-override", "x-http-method", "x-method-override",
}

// Refs are the field names value names, in order.
func (p Placement) Refs() []string {
	var out []string
	for _, m := range fieldRef.FindAllStringSubmatch(p.Value, -1) {
		out = append(out, m[1])
	}
	return out
}

// RenderedLen returns the byte length of p.Render(values) without allocating
// a copy of the rendered value. A field values lacks is an error.
func (p Placement) RenderedLen(values map[string]string) (int, error) {
	total := len(p.Value)
	for _, m := range fieldRef.FindAllStringSubmatchIndex(p.Value, -1) {
		v, ok := values[p.Value[m[2]:m[3]]]
		if !ok {
			return 0, errors.New("a placement names a field the credential lacks")
		}
		total += len(v) - (m[1] - m[0])
	}
	return total, nil
}

// MaxRenderedLen returns the worst-case byte length of p when every identifier
// field uses its stored length and every secret field uses MaxFieldSecretBytes.
func (p Placement) MaxRenderedLen(byName map[string]Field) (int, error) {
	total := len(p.Value)
	for _, m := range fieldRef.FindAllStringSubmatchIndex(p.Value, -1) {
		name := p.Value[m[2]:m[3]]
		f, ok := byName[name]
		if !ok {
			return 0, fmt.Errorf("no field is named %s", name)
		}
		if f.Kind == FieldSecret {
			total += MaxFieldSecretBytes - (m[1] - m[0])
		} else {
			total += len(f.Value) - (m[1] - m[0])
		}
	}
	return total, nil
}

// ValidatePlacementBounds rejects a credential with fields whose placement
// template can render larger than MaxRenderedPlacementBytes under worst-case
// secret lengths. It is kept separate from ValidateFields so pre-upgrade
// vaults remain loadable on store.Open.
func ValidatePlacementBounds(c Credential) error {
	if len(c.Fields) == 0 {
		return nil
	}
	byName := make(map[string]Field, len(c.Fields))
	for _, f := range c.Fields {
		byName[f.Name] = f
	}
	for i, inj := range c.Inject {
		for _, p := range inj.Place {
			n, err := p.MaxRenderedLen(byName)
			if err != nil {
				return fmt.Errorf("inject %d: %w", i, err)
			}
			if n > MaxRenderedPlacementBytes {
				return fmt.Errorf("inject %d: a placement can render up to %d bytes, exceeding the %d-byte limit", i, n, MaxRenderedPlacementBytes)
			}
		}
	}
	return nil
}

// Render is the placement's value with each field replaced by its value, once:
// a value that holds "{name}" stays as it is. A field values lacks is an error.
func (p Placement) Render(values map[string]string) (string, error) {
	missing := false
	out := fieldRef.ReplaceAllStringFunc(p.Value, func(ref string) string {
		v, ok := values[ref[1:len(ref)-1]]
		missing = missing || !ok
		return v
	})
	if missing {
		return "", errors.New("a placement names a field the credential lacks")
	}
	return out, nil
}

func (p Placement) check() error {
	switch p.In {
	case PlaceHeader:
		if !placeHeaderName.MatchString(p.Name) {
			return errors.New("a header placement needs a header name of A-Z, a-z, 0-9, '-' and '_'")
		}
		if lower := strings.ToLower(p.Name); slices.Contains(refusedPlaceHeaders, lower) || strings.HasPrefix(lower, "sec-") {
			return fmt.Errorf("no placement sets the header %s", p.Name)
		}
		if !placeTemplate.MatchString(p.Value) || strings.TrimSpace(p.Value) != p.Value {
			return errors.New("a header placement's value is 1 to 256 printable ASCII characters with no space at either end")
		}
	case PlaceBasic:
		if p.Name != "" {
			return errors.New("a basic placement has no name")
		}
		if !basicTemplate.MatchString(p.Value) {
			return errors.New("a basic placement's value is {user field}:{password field}")
		}
	case PlaceQuery:
		if !placeQueryName.MatchString(p.Name) {
			return errors.New("a query placement needs a parameter name of A-Z, a-z, 0-9, '_', '.', '~' and '-'")
		}
		if !queryTemplate.MatchString(p.Value) {
			return errors.New("a query placement's value is one {field}")
		}
	default:
		return errors.New("a placement goes in a header, basic or query")
	}
	if len(p.Refs()) == 0 || strings.ContainsAny(fieldRef.ReplaceAllString(p.Value, ""), "{}") {
		return errors.New("a placement's value names at least one field as {field}, and holds no other brace")
	}
	return nil
}

// target is what a placement fills, for finding two that fill the same.
func (p Placement) target() string {
	switch p.In {
	case PlaceBasic:
		return "header authorization"
	case PlaceHeader:
		return "header " + strings.ToLower(p.Name)
	}
	return string(p.In) + " " + strings.ToLower(p.Name)
}

// ValidateFields checks c's fields, the placements of its injections and the
// two together. A credential without fields has no placement. One with fields
// carries no gate, sends every injection with the scheme fields, uses each
// secret field, and sends a secret field on each host; its env is exactly the
// fields' names.
func ValidateFields(c Credential) error {
	if len(c.Fields) == 0 {
		for i, inj := range c.Inject {
			if inj.Scheme == SchemeFields || len(inj.Place) > 0 {
				return fmt.Errorf("inject %d: a placement needs a credential with fields", i)
			}
		}
		return nil
	}
	if c.Gate != "" || c.Group != "" {
		return errors.New("a credential with fields carries no gate and no group")
	}
	if len(c.Fields) > MaxFields {
		return fmt.Errorf("fields must hold at most %d fields", MaxFields)
	}
	byName := map[string]Field{}
	env := []string{}
	secrets := 0
	for _, f := range c.Fields {
		if !fieldName.MatchString(f.Name) {
			return errors.New("a field name must be 1 to 32 of a-z, 0-9 and '_', starting with a letter")
		}
		if _, ok := byName[f.Name]; ok {
			return fmt.Errorf("field %s is given twice", f.Name)
		}
		byName[f.Name] = f
		switch f.Kind {
		case FieldSecret:
			secrets++
			if f.Value != "" {
				return fmt.Errorf("field %s is secret, so its value is sealed and never listed", f.Name)
			}
		case FieldIdentifier:
			if !identifierValue.MatchString(f.Value) {
				return fmt.Errorf("the value of field %s must be 1 to 256 printable ASCII characters without a space", f.Name)
			}
			if f.Env != "" && !identifierEnvValue.MatchString(f.Value) {
				return fmt.Errorf("the value of field %s must be 1 to 128 of A-Z, a-z, 0-9, '_', '.' and '-' to go in a variable", f.Name)
			}
		default:
			return fmt.Errorf("field %s must be secret or identifier", f.Name)
		}
		if f.Env != "" {
			env = append(env, f.Env)
		}
	}
	if secrets == 0 {
		return errors.New("a credential needs at least one secret field")
	}
	slices.Sort(env)
	if err := ValidateEnv(env); err != nil {
		return err
	}
	if !slices.Equal(env, c.Env) {
		return errors.New("env must hold exactly the names of the fields")
	}
	used := map[string]bool{}
	for i, inj := range c.Inject {
		if inj.Scheme != SchemeFields || inj.Name != "" {
			return fmt.Errorf("inject %d: every injection of a credential with fields has the scheme fields and no name", i)
		}
		if len(inj.Place) == 0 || len(inj.Place) > MaxPlacements {
			return fmt.Errorf("inject %d: place must hold 1 to %d placements", i, MaxPlacements)
		}
		targets := map[string]bool{}
		sendsSecret := false
		for _, p := range inj.Place {
			if err := p.check(); err != nil {
				return fmt.Errorf("inject %d: %w", i, err)
			}
			if targets[p.target()] {
				return fmt.Errorf("inject %d: two placements fill the same %s", i, p.target())
			}
			targets[p.target()] = true
			for j, ref := range p.Refs() {
				f, ok := byName[ref]
				if !ok {
					return fmt.Errorf("inject %d: no field is named %s", i, ref)
				}
				if p.In == PlaceBasic && j == 0 && strings.Contains(f.Value, ":") {
					return fmt.Errorf("inject %d: a basic user name holds no ':'", i)
				}
				used[ref] = true
				sendsSecret = sendsSecret || f.Kind == FieldSecret
			}
		}
		if !sendsSecret {
			return fmt.Errorf("inject %d: no placement sends a secret field", i)
		}
	}
	for _, f := range c.Fields {
		if f.Kind == FieldSecret && !used[f.Name] {
			return fmt.Errorf("no placement sends the secret field %s", f.Name)
		}
	}
	return nil
}

// FieldValues are the values of c's fields: the identifiers of its record, and
// the secrets of secret, a JSON object of exactly the secret fields' names to
// strings. Each secret value is 1 to 4096 printable ASCII characters with no
// space at either end, and a basic user name holds no ':'. An error names a
// field at most, never a value.
func FieldValues(c Credential, secret []byte) (map[string]string, error) {
	sealed, err := decodeFieldSecret(secret)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, f := range c.Fields {
		if f.Kind != FieldSecret {
			out[f.Name] = f.Value
			continue
		}
		v, ok := sealed[f.Name]
		if !ok {
			return nil, fmt.Errorf("the secret lacks the field %s", f.Name)
		}
		if v == "" || len(v) > MaxFieldSecretBytes || strings.TrimSpace(v) != v || strings.IndexFunc(v, func(r rune) bool { return r < ' ' || r > '~' }) >= 0 {
			return nil, fmt.Errorf("the field %s must be 1 to %d printable ASCII characters with no space at either end", f.Name, MaxFieldSecretBytes)
		}
		out[f.Name] = v
		delete(sealed, f.Name)
	}
	if len(sealed) > 0 {
		return nil, errors.New("the secret holds a field the credential does not name")
	}
	for _, inj := range c.Inject {
		for _, p := range inj.Place {
			if refs := p.Refs(); p.In == PlaceBasic && len(refs) > 0 && strings.Contains(out[refs[0]], ":") {
				return nil, fmt.Errorf("the field %s is a basic user name, which holds no ':'", refs[0])
			}
			n, err := p.RenderedLen(out)
			if err != nil {
				return nil, err
			}
			if n > MaxRenderedPlacementBytes {
				return nil, fmt.Errorf("a placement's rendered value exceeds the %d-byte limit", MaxRenderedPlacementBytes)
			}
		}
	}
	return out, nil
}

// decodeFieldSecret reads one JSON object of strings, each name once.
func decodeFieldSecret(secret []byte) (map[string]string, error) {
	bad := errors.New("the secret of a credential with fields must be one JSON object of field names to strings")
	dec := json.NewDecoder(bytes.NewReader(secret))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, bad
	}
	out := map[string]string{}
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return nil, bad
		}
		name, ok := k.(string)
		if !ok {
			return nil, bad
		}
		if _, dup := out[name]; dup {
			return nil, bad
		}
		v, err := dec.Token()
		if err != nil {
			return nil, bad
		}
		value, ok := v.(string)
		if !ok {
			return nil, bad
		}
		out[name] = value
	}
	if _, err := dec.Token(); err != nil {
		return nil, bad
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, bad
	}
	return out, nil
}

// SecretFields are the names of c's secret fields, in order; nil for none.
func (c Credential) SecretFields() []string {
	var out []string
	for _, f := range c.Fields {
		if f.Kind == FieldSecret {
			out = append(out, f.Name)
		}
	}
	return out
}

// EnvValue is the value the setup lines give the variable name of c: an
// identifier field's own value, else placeholder.
func (c Credential) EnvValue(name, placeholder string) string {
	for _, f := range c.Fields {
		if f.Env == name && f.Kind == FieldIdentifier {
			return f.Value
		}
	}
	return placeholder
}

// SameInjection reports whether a and b send a credential alike; it does not
// compare their hosts.
func SameInjection(a, b Injection) bool {
	return a.Scheme == b.Scheme && a.Name == b.Name && slices.Equal(a.Place, b.Place)
}

// CloneInjections returns a copy of in that shares no memory with it.
func CloneInjections(in []Injection) []Injection {
	out := slices.Clone(in)
	for i := range out {
		out[i].Place = slices.Clone(out[i].Place)
	}
	return out
}

// Headers are the names of the headers inj fills, for a scheme that names
// them: header's own, and each header placement's, with Authorization for a
// basic one.
func (inj Injection) Headers() []string {
	if inj.Scheme == SchemeHeader && inj.Name != "" {
		return []string{inj.Name}
	}
	var out []string
	for _, p := range inj.Place {
		switch p.In {
		case PlaceHeader:
			out = append(out, p.Name)
		case PlaceBasic:
			out = append(out, "Authorization")
		}
	}
	return out
}

// UsesQuery reports whether inj puts a field in the URL's query.
func (inj Injection) UsesQuery() bool {
	return slices.ContainsFunc(inj.Place, func(p Placement) bool { return p.In == PlaceQuery })
}
