package presets

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
)

type cloudflarePages struct {
	Name           string
	Types          []string
	MaxPermissions int `json:"max_permissions"`
	Pages          []struct {
		Permissions []CloudflarePermission
		Name        string
		Account     string
	}
}

func readCloudflarePages(t *testing.T) cloudflarePages {
	t.Helper()
	raw, err := os.ReadFile("../../docs/testdata/cloudflare_token.json")
	if err != nil {
		t.Fatal(err)
	}
	var pinned cloudflarePages
	if err := json.Unmarshal(raw, &pinned); err != nil {
		t.Fatal(err)
	}
	return pinned
}

// TestCloudflareSecretPage pins the cloudflare preset's secret page and a
// credential request's page to docs/testdata/cloudflare_token.json, which
// scro cloudflare token-url reads too: the account token page, named scro,
// with no permission preselected, or with the request's. No other preset
// takes secret page params.
func TestCloudflareSecretPage(t *testing.T) {
	pinned := readCloudflarePages(t)
	if pinned.Name != "scro" || !slices.Equal(pinned.Types, cfPermissionTypes) || pinned.MaxPermissions != MaxCloudflarePermissions {
		t.Fatalf("cloudflare_token.json = %+v, want the name scro, types %v and at most %d", pinned, cfPermissionTypes, MaxCloudflarePermissions)
	}
	cf := Cloudflare()
	if cf.SecretPage != pinned.Pages[0].Account {
		t.Errorf("Cloudflare secret page = %s, want %s", cf.SecretPage, pinned.Pages[0].Account)
	}
	checked := 0
	for _, page := range pinned.Pages[1:] {
		if page.Name != pinned.Name {
			continue
		}
		params, err := json.Marshal(map[string][]CloudflarePermission{"permissions": page.Permissions})
		if err != nil {
			t.Fatal(err)
		}
		got, err := cf.RequestSecretPage(params)
		if err != nil || got != page.Account {
			t.Errorf("page of %v = %s %v, want %s", page.Permissions, got, err, page.Account)
		}
		checked++
	}
	if checked < 2 {
		t.Fatalf("checked %d pages of cloudflare_token.json", checked)
	}
	for _, p := range All() {
		if p.Name != "cloudflare" && p.SecretPageFor != nil {
			t.Errorf("%s takes secret page params", p.Name)
		}
		if _, err := p.RequestSecretPage([]byte(`{"permissions":[{"key":"dns","type":"edit"}]}`)); p.Name != "cloudflare" && !errors.Is(err, ErrSecretPageParams) {
			t.Errorf("%s took secret page params: %v", p.Name, err)
		}
	}
}

// TestCloudflareSecretPageRefusals: an agent writes the params, so the
// shape, the count, the key's characters and the type are checked strictly.
func TestCloudflareSecretPageRefusals(t *testing.T) {
	entry := `{"key":"dns","type":"edit"}`
	many := func(n int) string {
		return `{"permissions":[` + strings.TrimSuffix(strings.Repeat(entry+",", n), ",") + `]}`
	}
	if _, err := cloudflareSecretPageFor([]byte(many(MaxCloudflarePermissions))); err != nil {
		t.Fatalf("%d permissions: %v", MaxCloudflarePermissions, err)
	}
	for name, params := range map[string]string{
		"no permissions":      `{"permissions":[]}`,
		"too many":            many(MaxCloudflarePermissions + 1),
		"null":                `null`,
		"not an object":       `[{"key":"dns","type":"edit"}]`,
		"null permissions":    `{"permissions":null}`,
		"unknown member":      `{"permissions":[{"key":"dns","type":"edit"}],"name":"x"}`,
		"unknown entry field": `{"permissions":[{"key":"dns","type":"edit","id":"x"}]}`,
		"no type":             `{"permissions":[{"key":"dns"}]}`,
		"duplicate member":    `{"permissions":[{"key":"dns","type":"edit","type":"read"}]}`,
		"write is no type":    `{"permissions":[{"key":"dns","type":"write"}]}`,
		"type case":           `{"permissions":[{"key":"dns","type":"Edit"}]}`,
		"empty key":           `{"permissions":[{"key":"","type":"edit"}]}`,
		"upper case key":      `{"permissions":[{"key":"DNS","type":"edit"}]}`,
		"hyphen":              `{"permissions":[{"key":"dns-records","type":"edit"}]}`,
		"digit first":         `{"permissions":[{"key":"1dns","type":"edit"}]}`,
		"query in key":        `{"permissions":[{"key":"dns&name=x","type":"edit"}]}`,
		"long key":            `{"permissions":[{"key":"` + "a" + strings.Repeat("b", 64) + `","type":"edit"}]}`,
		"31-hex id":           `{"permissions":[{"key":"` + strings.Repeat("0", 31) + `","type":"read"}]}`,
		"upper case id":       `{"permissions":[{"key":"` + strings.Repeat("A", 32) + `","type":"read"}]}`,
		"trailing data":       `{"permissions":[{"key":"dns","type":"edit"}]} {}`,
	} {
		if page, err := cloudflareSecretPageFor([]byte(params)); !errors.Is(err, ErrSecretPageParams) || page != "" {
			t.Errorf("%s: %q %v", name, page, err)
		}
	}
}
