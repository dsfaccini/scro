package sigv4

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	r2Account = "023e105f4ecef8ad9ca31a8372d0c353"
	r2Main    = r2Account + ".r2.cloudflarestorage.com"
	r2KeyID   = "0123456789abcdef0123456789abcdef"
)

var r2Key = strings.Repeat("0123456789abcdef", 4)

func TestLookupR2(t *testing.T) {
	for host, want := range map[string]bool{
		r2Main: true, r2Main + ":443": true,
		r2Account + ".eu.r2.cloudflarestorage.com":      true,
		r2Account + ".fedramp.r2.cloudflarestorage.com": true,
		r2Account + ".us.r2.cloudflarestorage.com":      false,
		"uploads." + r2Main:                             false,
		"abc.r2.cloudflarestorage.com":                  false,
		"r2.cloudflarestorage.com":                      false,
		r2Main + ".example.com":                         false,
		r2Main + ":8443":                                false,
		"s3.amazonaws.com":                              false,
	} {
		row, ok := LookupR2(host)
		if ok != want || ok && (!row.IsS3() || row.SigningName != "s3" || row.Region != "auto") {
			t.Errorf("LookupR2(%s) = %+v %v, want %v", host, row, ok, want)
		}
		if _, onTable := Lookup(host); ok && onTable {
			t.Errorf("%s is on the sigv4 host table too", host)
		}
	}
}

func TestParseSecretOn(t *testing.T) {
	aws := "AKIAIOSFODNN7EXAMPLE:wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	for name, tc := range map[string]struct {
		host, secret string
		ok           bool
	}{
		"R2 pair on R2":     {r2Main, r2KeyID + ":" + r2Key, true},
		"R2 pair on AWS":    {"s3.amazonaws.com", r2KeyID + ":" + r2Key, false},
		"AWS pair on R2":    {r2Main, aws, false},
		"AWS pair on AWS":   {"s3.amazonaws.com", aws, true},
		"no colon":          {r2Main, r2KeyID + r2Key, false},
		"short key":         {r2Main, r2KeyID + ":" + r2Key[1:], false},
		"upper-case key id": {r2Main, strings.ToUpper(r2KeyID) + ":" + r2Key, false},
	} {
		_, err := ParseSecretOn(tc.host, []byte(tc.secret))
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
		if err != nil && (strings.Contains(err.Error(), r2Key[1:]) || strings.Contains(err.Error(), r2KeyID)) {
			t.Errorf("%s: the error names the secret", name)
		}
	}
}

func TestSignR2Scope(t *testing.T) {
	key, err := ParseSecretOn(r2Main, []byte(r2KeyID+":"+r2Key))
	if err != nil {
		t.Fatal(err)
	}
	u := &url.URL{Scheme: "https", Host: r2Main, Path: "/uploads/a.bin", RawQuery: "uploads="}
	s, err := Sign(Request{Method: "POST", URL: u, BodySHA256: strings.Repeat("0", 64)}, key, time.Date(2026, 10, 23, 12, 0, 0, 0, time.UTC))
	if err != nil || !strings.Contains(s.Authorization, r2KeyID+"/20261023/auto/s3/aws4_request") || s.ContentSHA256 == "" {
		t.Fatalf("%+v %v", s, err)
	}
}

func TestDeclaredSHA256(t *testing.T) {
	const hexSum = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
	const b64Sum = "LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ="
	for name, tc := range map[string]struct {
		content, checksum, want string
		err                     error
	}{
		"content hash":     {hexSum, "", hexSum, nil},
		"checksum":         {"UNSIGNED-PAYLOAD", b64Sum, hexSum, nil},
		"both agree":       {hexSum, b64Sum, hexSum, nil},
		"both differ":      {strings.Repeat("0", 64), b64Sum, "", ErrDigests},
		"unsigned":         {"UNSIGNED-PAYLOAD", "", "", nil},
		"none":             {"", "", "", nil},
		"a short checksum": {"", "AAAA", "", nil},
	} {
		h := http.Header{}
		if tc.content != "" {
			h.Set("X-Amz-Content-Sha256", tc.content)
		}
		if tc.checksum != "" {
			h.Set("X-Amz-Checksum-Sha256", tc.checksum)
		}
		if got, err := DeclaredSHA256(h); got != tc.want || err != tc.err {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
}

func TestR2ObjectPut(t *testing.T) {
	for target, want := range map[string]bool{
		"PUT " + r2Main + "/b/k":             true,
		"PUT " + r2Main + "/b/a/b?x=1":       true,
		"PUT " + r2Main + "/b":               false,
		"PUT " + r2Main + "/b/":              false,
		"POST " + r2Main + "/b/k":            false,
		"PUT s3.us-east-1.amazonaws.com/b/k": false,
	} {
		method, rest, _ := strings.Cut(target, " ")
		u, err := url.Parse("https://" + rest)
		if err != nil {
			t.Fatal(err)
		}
		if got := R2ObjectPut(method, u); got != want {
			t.Errorf("%s = %v", target, got)
		}
	}
}

// TestR2HeadersFile pins R2DeclaredNames and R2DeclaredPrefixes to
// docs/testdata/r2_headers.json, which the gate cloudflare reads too.
func TestR2HeadersFile(t *testing.T) {
	raw, err := os.ReadFile("../../docs/testdata/r2_headers.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct{ Names, Prefixes []string }
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(file.Names, R2DeclaredNames) || !slices.Equal(file.Prefixes, R2DeclaredPrefixes) || !slices.IsSorted(R2DeclaredNames) {
		t.Fatal("internal/sigv4 differs from docs/testdata/r2_headers.json")
	}
}
