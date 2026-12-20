package lifetimecap

import (
	"errors"
	"net/url"
	"runtime"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/passroute"
	"github.com/dsfaccini/scro/proxy/internal/streamroute"
)

func lookup(t *testing.T, method, raw string) (Route, bool) {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return Lookup(method, u)
}

// TestTable: the rows of docs/design/websocket.md §8.1, each on
// expires_after.seconds with the one cap, the field optional where the
// provider defaults to 600 s and required on ElevenLabs.
func TestTable(t *testing.T) {
	want := map[string]bool{
		"api.openai.com/v1/realtime/client_secrets":              true,
		"api.openai.com/v1/realtime/translations/client_secrets": true,
		"api.x.ai/v1/realtime/client_secrets":                    true,
		"us.api.x.ai/v1/realtime/client_secrets":                 true,
		"api.elevenlabs.io/v1/convai/realtime/client_secrets":    false,
	}
	if len(table) != len(want) {
		t.Fatalf("table has %d rows, want %d", len(table), len(want))
	}
	for _, r := range table {
		mayOmit, ok := want[r.Host+r.Path]
		if !ok || r.Method != "POST" || r.Field != [2]string{"expires_after", "seconds"} || r.Cap != 600 || r.MayOmit != mayOmit {
			t.Errorf("row %+v", r)
		}
		if strings.ContainsAny(r.Path, ".:;") {
			t.Errorf("row path %s holds a suffix separator", r.Path)
		}
		if got, ok := lookup(t, r.Method, "https://"+r.Host+r.Path); !ok || got != r {
			t.Errorf("Lookup %s %s = %+v, %t", r.Method, r.Host+r.Path, got, ok)
		}
	}
}

// TestLookup: every spelling a server may route to a mint finds its row, as
// a deny rule's would; a near miss finds none.
func TestLookup(t *testing.T) {
	const oa = "https://api.openai.com"
	for _, c := range []struct {
		method, url string
		want        bool
	}{
		{"POST", oa + "/v1/realtime/client_secrets?x=1", true},
		{"post", oa + "/v1/realtime/client_secrets", true},
		{"POST", "https://API.OpenAI.com:443/v1/realtime/client_secrets", true},
		{"POST", "https://api.openai.com./v1/realtime/client_secrets", true},
		{"POST", oa + "/v1/realtime/client_secrets/", true},
		{"POST", oa + "//v1//realtime//client_secrets//", true},
		{"POST", oa + "/V1/Realtime/Client_Secrets", true},
		{"POST", oa + "/v1/realtime/client_secrets.json", true},
		{"POST", oa + "/v1/realtime/client_secrets:create", true},
		{"POST", oa + "/v1/realtime/client_secrets;x=y", true},
		{"POST", oa + "/v1.json/realtime/client_secrets", true},
		{"POST", oa + "/v1/realtime/client%5Fsecrets", true},
		{"POST", oa + "/v1/realtime/client%255Fsecrets", true},
		{"POST", oa + "/v1/realtime%2Fclient_secrets", true},
		{"POST", oa + "/v1/realtime%5Cclient_secrets", true},
		{"POST", oa + "/v1/realtime/client_secrets%2E", true},
		{"POST", oa + "/v1/realtime/client_secrets.x%2Fy", true},
		{"POST", oa + "/v1/./realtime/client_secrets", true},
		{"POST", oa + "/v1/x/../realtime/client_secrets", true},
		{"POST", oa + "/v1/x/%2e%2e/realtime/client_secrets", true},
		{"POST", oa + "/v1/realtime/client_secrets/.", true},
		{"POST", oa + "/v1/realtime/translations/client_secrets/", true},
		{"POST", "https://us.api.x.ai/V1/realtime/client_secrets.json", true},
		{"POST", "https://api.elevenlabs.io/v1/convai/realtime/client_secrets/", true},

		{"GET", oa + "/v1/realtime/client_secrets", false},
		{"PUT", oa + "/v1/realtime/client_secrets", false},
		{"POST", oa + "/v1/realtime/client_secrets/x", false},
		{"POST", oa + "/v1/realtime/client_secretsx", false},
		{"POST", oa + "/v1/realtime/client_secret", false},
		{"POST", oa + "/v1/realtime/client_secrets_x", false},
		{"POST", oa + "/v1/realtime/sessions", false},
		{"POST", oa + "/v2/realtime/client_secrets", false},
		{"POST", oa + "/realtime/client_secrets", false},
		{"POST", oa + "/v1/realtime", false},
		{"POST", oa + "/x/v1/realtime/client_secrets", false},
		{"POST", "https://api.openai.com:8443/v1/realtime/client_secrets", false},
		{"POST", "https://openai.com/v1/realtime/client_secrets", false},
		{"POST", "https://api.openai.com.example/v1/realtime/client_secrets", false},
		{"POST", "https://x.ai/v1/realtime/client_secrets", false},
		{"POST", "https://api.x.ai/v1/realtime/translations/client_secrets", false},
		{"POST", "https://api.elevenlabs.io/v1/realtime/client_secrets", false},
		{"POST", "https://api.us.elevenlabs.io/v1/convai/realtime/client_secrets", false},
		{"POST", "https://api.openai.com/v1/convai/realtime/client_secrets", false},
	} {
		if _, got := lookup(t, c.method, c.url); got != c.want {
			t.Errorf("%s %s = %t, want %t", c.method, c.url, got, c.want)
		}
	}
}

var (
	omittable = table[0]
	required  = table[4]
)

// refusal returns the refusal of err, 0 for nil, and fails on any other error.
func refusal(t *testing.T, err error) Refusal {
	t.Helper()
	if err == nil {
		return 0
	}
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("error %v is not an *Error", err)
	}
	return e.Refusal
}

// TestCheck: each rule on a route that lets the field be left out and on one
// that refuses that.
func TestCheck(t *testing.T) {
	missing := func(r Route) Refusal {
		if r.MayOmit {
			return 0
		}
		return RefMissing
	}
	for _, c := range []struct {
		name, body string
		want       Refusal
		omitted    bool
	}{
		{"cap", `{"expires_after":{"anchor":"created_at","seconds":600},"session":{"type":"realtime"}}`, 0, false},
		{"one", `{"expires_after":{"seconds":1}}`, 0, false},
		{"whitespace", " \n\t{ \"expires_after\" : { \"seconds\" : 300 } }\r\n ", 0, false},
		{"escaped key", `{"expires_after":{"seconds":300}}`, 0, false},
		{"other fields", `{"session":{"seconds":7200,"expires_after":{"seconds":7200},"a":1,"a":2},"seconds":7200,"expires_after":{"anchor":"x","seconds":5}}`, 0, false},

		{"empty", ``, 0, true},
		{"empty object", `{}`, 0, true},
		{"no expires_after", `{"session":{"model":"gpt-realtime"}}`, 0, true},
		{"no seconds", `{"expires_after":{"anchor":"created_at"}}`, 0, true},
		{"empty expires_after", `{"expires_after":{}}`, 0, true},

		{"only whitespace", "  ", RefNotObject, false},
		{"array", `[{"expires_after":{"seconds":5}}]`, RefNotObject, false},
		{"string", `"x"`, RefNotObject, false},
		{"null", `null`, RefNotObject, false},
		{"number", `5`, RefNotObject, false},
		{"truncated", `{"expires_after":{"seconds":5}`, RefNotObject, false},
		{"two objects", `{"expires_after":{"seconds":5}}{"expires_after":{"seconds":7200}}`, RefNotObject, false},
		{"trailing data", `{"expires_after":{"seconds":5}} x`, RefNotObject, false},
		{"trailing comma", `{"expires_after":{"seconds":5},}`, RefNotObject, false},
		{"trailing NUL", "{\"expires_after\":{\"seconds\":5}}\x00", RefNotObject, false},
		{"single quotes", `{'expires_after':{'seconds':5}}`, RefNotObject, false},
		{"BOM", "\xef\xbb\xbf{}", RefNotObject, false},
		{"invalid UTF-8", "{\"session\":\"\xff\"}", RefNotObject, false},
		{"NaN", `{"expires_after":{"seconds":NaN}}`, RefNotObject, false},

		{"duplicate expires_after", `{"expires_after":{"seconds":5},"expires_after":{"seconds":7200}}`, RefDuplicateKey, false},
		{"duplicate seconds", `{"expires_after":{"seconds":5,"seconds":7200}}`, RefDuplicateKey, false},
		{"duplicate seconds escaped", `{"expires_after":{"seconds":5,"seconds":7200}}`, RefDuplicateKey, false},
		{"duplicate other top-level key", `{"session":{},"expires_after":{"seconds":5},"session":{}}`, RefDuplicateKey, false},
		{"duplicate other key in expires_after", `{"expires_after":{"anchor":"a","seconds":5,"anchor":"b"}}`, RefDuplicateKey, false},

		{"Expires_After", `{"Expires_After":{"seconds":7200}}`, RefKeySpelling, false},
		{"EXPIRES_AFTER beside", `{"expires_after":{"seconds":5},"EXPIRES_AFTER":{"seconds":7200}}`, RefKeySpelling, false},
		{"expiresAfter", `{"expiresAfter":{"seconds":7200}}`, RefKeySpelling, false},
		{"expires-after", `{"expires-after":{"seconds":7200}}`, RefKeySpelling, false},
		{"expires_after NUL", `{"expires_after\u0000":{"seconds":7200}}`, RefKeySpelling, false},
		{"SECONDS", `{"expires_after":{"SECONDS":7200}}`, RefKeySpelling, false},
		{"long s", `{"expires_after":{"ſeconds":7200}}`, RefKeySpelling, false},
		{"seconds space", `{"expires_after":{"seconds ":7200,"seconds":5}}`, RefKeySpelling, false},

		{"string seconds", `{"expires_after":{"seconds":"600"}}`, RefNotWhole, false},
		{"null seconds", `{"expires_after":{"seconds":null}}`, RefNotWhole, false},
		{"bool seconds", `{"expires_after":{"seconds":true}}`, RefNotWhole, false},
		{"object seconds", `{"expires_after":{"seconds":{"n":5}}}`, RefNotWhole, false},
		{"array seconds", `{"expires_after":{"seconds":[5]}}`, RefNotWhole, false},
		{"fraction", `{"expires_after":{"seconds":600.5}}`, RefNotWhole, false},
		{"point zero", `{"expires_after":{"seconds":600.0}}`, RefNotWhole, false},
		{"exponent", `{"expires_after":{"seconds":6e2}}`, RefNotWhole, false},
		{"upper exponent", `{"expires_after":{"seconds":6E+2}}`, RefNotWhole, false},
		{"huge exponent", `{"expires_after":{"seconds":1e400}}`, RefNotWhole, false},
		{"negative fraction", `{"expires_after":{"seconds":-1.5}}`, RefNotWhole, false},
		{"expires_after number", `{"expires_after":600}`, RefNotWhole, false},
		{"expires_after null", `{"expires_after":null}`, RefNotWhole, false},
		{"expires_after string", `{"expires_after":"600"}`, RefNotWhole, false},
		{"expires_after array", `{"expires_after":[{"seconds":5}]}`, RefNotWhole, false},

		{"zero", `{"expires_after":{"seconds":0}}`, RefTooShort, false},
		{"minus zero", `{"expires_after":{"seconds":-0}}`, RefTooShort, false},
		{"negative", `{"expires_after":{"seconds":-5}}`, RefTooShort, false},
		{"below int64", `{"expires_after":{"seconds":-9223372036854775809}}`, RefTooShort, false},

		{"cap + 1", `{"expires_after":{"seconds":601}}`, RefTooLong, false},
		{"two hours", `{"expires_after":{"seconds":7200}}`, RefTooLong, false},
		{"max int64", `{"expires_after":{"seconds":9223372036854775807}}`, RefTooLong, false},
		{"over int64", `{"expires_after":{"seconds":9223372036854775808}}`, RefTooLong, false},
	} {
		for _, r := range []Route{omittable, required} {
			want := c.want
			if c.omitted {
				want = missing(r)
			}
			if got := refusal(t, r.Check(nil, []byte(c.body))); got != want {
				t.Errorf("%s, MayOmit %t: refusal %d, want %d", c.name, r.MayOmit, got, want)
			}
		}
	}
}

// TestContentEncoding: any Content-Encoding is refused, an empty one too,
// before the body is read.
func TestContentEncoding(t *testing.T) {
	for _, enc := range [][]string{{"gzip"}, {"identity"}, {""}, {"br", "gzip"}} {
		for _, r := range []Route{omittable, required} {
			if got := refusal(t, r.Check(enc, []byte(`{"expires_after":{"seconds":5}}`))); got != RefContentEncoding {
				t.Errorf("Content-Encoding %q: refusal %d", enc, got)
			}
		}
	}
}

// TestSeconds: a lifetime over the cap carries its seconds, and one that
// does not fit an int64 carries none.
func TestSeconds(t *testing.T) {
	for body, want := range map[string]int64{
		`{"expires_after":{"seconds":7200}}`:                7200,
		`{"expires_after":{"seconds":601}}`:                 601,
		`{"expires_after":{"seconds":9223372036854775808}}`: 0,
	} {
		var e *Error
		if err := omittable.Check(nil, []byte(body)); !errors.As(err, &e) || e.Refusal != RefTooLong || e.Seconds != want {
			t.Errorf("%s: %v, want seconds %d", body, err, want)
		}
	}
	err := omittable.Check(nil, []byte(`{"expires_after":{"seconds":7200}}`))
	if got := err.Error(); got != "lifetimecap: the lifetime is 7200 s, over the cap" {
		t.Errorf("Error() = %q", got)
	}
}

// TestLargeBody: a 1 MiB body of other fields is still decided on its field,
// before or after them.
func TestLargeBody(t *testing.T) {
	var b strings.Builder
	b.WriteString(`"session":{"instructions":"`)
	b.WriteString(strings.Repeat("x", 512<<10))
	b.WriteString(`","tools":[`)
	for i := 0; b.Len() < 1<<20; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"type":"function","name":"f","parameters":{"type":"object","properties":{"a":{"type":"array","items":{"type":"string"}}}}}`)
	}
	b.WriteString(`]}`)
	other := b.String()
	for _, c := range []struct {
		body string
		want Refusal
	}{
		{`{` + other + `,"expires_after":{"seconds":300}}`, 0},
		{`{` + other + `,"expires_after":{"seconds":7200}}`, RefTooLong},
		{`{"expires_after":{"seconds":300},` + other + `}`, 0},
		{`{"expires_after":{"seconds":300},` + other + `,"expires_after":{"seconds":7200}}`, RefDuplicateKey},
		{`{` + other + `}`, RefMissing},
	} {
		if got := refusal(t, required.Check(nil, []byte(c.body))); got != c.want {
			t.Errorf("body of %d bytes: refusal %d, want %d", len(c.body), got, c.want)
		}
	}
}

func nested(depth int) string {
	return `{"expires_after":{"seconds":5},"session":` + strings.Repeat("[", depth-1) + strings.Repeat("]", depth-1) + `}`
}

// TestDepth: MaxDepth levels pass, one more is refused, on the field's path
// and off it.
func TestDepth(t *testing.T) {
	for _, c := range []struct {
		name, body string
		want       Refusal
	}{
		{"at MaxDepth", nested(MaxDepth), 0},
		{"over MaxDepth", nested(MaxDepth + 1), RefTooDeep},
		{"over MaxDepth in expires_after", `{"expires_after":{"x":` + strings.Repeat("[", MaxDepth-1) + strings.Repeat("]", MaxDepth-1) + `,"seconds":5}}`, RefTooDeep},
		{"objects over MaxDepth", `{"expires_after":{"seconds":5},"a":` + strings.Repeat(`{"a":`, MaxDepth) + `1` + strings.Repeat("}", MaxDepth) + `}`, RefTooDeep},
	} {
		if got := refusal(t, required.Check(nil, []byte(c.body))); got != c.want {
			t.Errorf("%s: refusal %d, want %d", c.name, got, c.want)
		}
	}
}

// TestDeepBodyBounded: a body of 4 MiB of open arrays is refused at
// MaxDepth, with neither its stack nor its allocations growing with the body.
func TestDeepBodyBounded(t *testing.T) {
	body := []byte(`{"session":` + strings.Repeat("[", 4<<20))
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	err := required.Check(nil, body)
	runtime.ReadMemStats(&after)
	if got := refusal(t, err); got != RefTooDeep {
		t.Fatalf("refusal %d, want RefTooDeep", got)
	}
	if n := after.TotalAlloc - before.TotalAlloc; n > 64<<10 {
		t.Errorf("Check allocated %d bytes on a 4 MiB deep body", n)
	}
}

// TestNoStreamOrPassRoute: no capped route is a stream route or a pass
// route, so serveCredentialed always holds the whole body it checks and
// sends a request on one with a credential.
func TestNoStreamOrPassRoute(t *testing.T) {
	for _, r := range table {
		for _, raw := range []string{"https://" + r.Host + r.Path, "https://" + r.Host + r.Path + "?upload_id=x", "https://" + r.Host + r.Path + "?base64=true"} {
			u, err := url.Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := streamroute.Lookup(r.Method, u); ok {
				t.Errorf("%s %s is a stream route", r.Method, raw)
			}
			if _, ok := passroute.Lookup(r.Method, u); ok {
				t.Errorf("%s %s is a pass route", r.Method, raw)
			}
		}
	}
}
