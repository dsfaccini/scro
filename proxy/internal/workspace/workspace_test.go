package workspace

import (
	"encoding/json"
	"net/url"
	"os"
	"slices"
	"testing"
)

// TestHeadersFile pins DeclaredNames to docs/testdata/googleworkspace_headers.json,
// which the gate googleworkspace reads.
func TestHeadersFile(t *testing.T) {
	raw, err := os.ReadFile("../../docs/testdata/googleworkspace_headers.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Names []string `json:"names"`
	}
	if err := json.Unmarshal(raw, &f); err != nil || !slices.Equal(f.Names, DeclaredNames) || !slices.IsSorted(DeclaredNames) {
		t.Fatalf("internal/workspace differs from docs/testdata/googleworkspace_headers.json: %v %v", f.Names, err)
	}
}

func parse(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestCheckRoute(t *testing.T) {
	for raw, want := range map[string]Route{
		"https://gmail.googleapis.com/gmail/v1/users/me/messages":                                            RouteOK,
		"https://gmail.googleapis.com/batch":                                                                 RouteBatch,
		"https://www.googleapis.com/batch/drive/v3":                                                          RouteBatch,
		"https://www.googleapis.com//batch/calendar/v3":                                                      RouteBatch,
		"https://www.googleapis.com/oauth2/v4/token":                                                         RouteLegacyToken,
		"https://www.googleapis.com/oauth2/v3/token":                                                         RouteLegacyToken,
		"https://www.googleapis.com/oauth2/v1/certs":                                                         RouteOK,
		"https://www.googleapis.com/drive/v2/files":                                                          RouteDriveV2,
		"https://www.googleapis.com/upload/drive/v2/files":                                                   RouteDriveV2,
		"https://www.googleapis.com/discovery/v1/apis/drive/v2/rest":                                         RouteOK,
		"https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable":                              RouteOK,
		"https://gmail.googleapis.com/upload/gmail/v1/users/me/messages/send?uploadType=resumable":           RouteResumableMail,
		"https://gmail.googleapis.com/upload/gmail/v1/users/me/messages/send?upload_protocol=resumable":      RouteResumableMail,
		"https://gmail.googleapis.com/upload/gmail/v1/users/me/messages/send?uploadType=media&upload_id=x":   RouteResumableMail,
		"https://gmail.googleapis.com/resumable/upload/gmail/v1/users/me/messages/send?uploadType=resumable": RouteResumableMail,
		"https://gmail.googleapis.com/upload/gmail/v1/users/me/messages/send?uploadType=multipart&alt=json":  RouteOK,
	} {
		if got := CheckRoute(parse(t, raw)); got != want {
			t.Errorf("%s: %v, want %v", raw, got, want)
		}
	}
}

func TestAttaches(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://gmail.googleapis.com/gmail/v1/users/me/messages":          true,
		"https://www.googleapis.com/drive/v3/files":                        true,
		"https://www.googleapis.com/upload/drive/v3/files":                 true,
		"https://www.googleapis.com/calendar/v3/calendars/primary/events":  true,
		"https://www.googleapis.com/calendar/v3/calendars/primary/events/": false,
		"https://www.googleapis.com/drive/v3//files":                       false,
		"https://www.googleapis.com/youtube/v3/videos":                     false,
		"https://www.googleapis.com/admin/directory/v1/users":              false,
		"https://gmail.googleapis.com/drive/v3/files":                      false,
		"https://www.googleapis.com/gmail/v1/users/me/messages":            false,
		"https://storage.googleapis.com/drive/v3/files":                    false,
		"https://www.googleapis.com/drive/v3beta/files":                    false,
	} {
		if got := Attaches(parse(t, raw)); got != want {
			t.Errorf("%s: %v, want %v", raw, got, want)
		}
	}
}

func TestLookup(t *testing.T) {
	const drive, calendar = "https://www.googleapis.com/drive/v3/files/", "https://www.googleapis.com/calendar/v3/calendars/"
	for raw, want := range map[string]bool{
		drive + "1aB_-?supportsAllDrives=true":                           true,
		calendar + "primary/events/e1":                                   true,
		calendar + "team%40group.calendar.google.com/events/e1_20261224": true,
		drive + "1aB": false,
		drive + "1aB?supportsAllDrives=true&alt=media":                         false,
		drive + "generateCseToken?supportsAllDrives=true":                      false,
		drive + "1aB/permissions?supportsAllDrives=true":                       false,
		calendar + "primary/events":                                            false,
		calendar + "primary/events/e1?alt=json":                                false,
		calendar + "primary/events/e1?":                                        false,
		"https://gmail.googleapis.com/drive/v3/files/a?supportsAllDrives=true": false,
	} {
		if got := Lookup("GET", parse(t, raw)); got != want {
			t.Errorf("%s: %v, want %v", raw, got, want)
		}
	}
	if Lookup("POST", parse(t, calendar+"primary/events/e1")) {
		t.Error("a POST is a lookup")
	}
}
