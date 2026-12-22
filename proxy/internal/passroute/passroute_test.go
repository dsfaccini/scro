package passroute

import (
	"net/url"
	"slices"
	"testing"
)

func TestLookup(t *testing.T) {
	const (
		acct = "https://api.cloudflare.com/client/v4/accounts/023e105f4ecef8ad9ca31a8372d0c353"
		hash = "0123456789abcdef0123456789abcdef"
	)
	for _, c := range []struct {
		method, url string
		want        string
	}{
		{"PUT", "https://storage.googleapis.com/upload/storage/v1/b/bkt/o?uploadType=resumable&upload_id=ADPy", "upload session"},
		{"PUT", "https://storage.googleapis.com/resumable/upload/storage/v1/b/bkt/o?uploadType=resumable&upload_id=ADPy", "upload session"},
		{"DELETE", "https://storage.googleapis.com/upload/storage/v1/b/bkt/o?upload_id=ADPy", "upload session"},
		{"PUT", "https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable&upload_id=ADPy", "upload session"},
		{"DELETE", "https://www.googleapis.com/resumable/upload/drive/v3/files/f1?upload_id=ADPy", "upload session"},
		{"POST", "https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable", ""},
		{"PUT", "https://www.googleapis.com/upload/drive/v2/files?upload_id=a", ""},
		{"PUT", "https://gmail.googleapis.com/upload/gmail/v1/users/me/messages/send?upload_id=a", ""},
		{"POST", acct + "/workers/assets/upload?base64=true", "upload token"},
		{"POST", acct + "/workers/assets/upload/" + hash, "upload token"},
		{"POST", "https://api.cloudflare.com/client/v4/pages/assets/check-missing", "upload token"},
		{"POST", "https://api.cloudflare.com/client/v4/pages/assets/upload", "upload token"},
		{"POST", "https://api.cloudflare.com/client/v4/pages/assets/upsert-hashes", "upload token"},
		// E2B volume content API (per-volume bearer JWT, required path query).
		{"GET", "https://api.e2b.app/volumecontent/vol_abc-123/path?path=/data/a.txt", "volume token"},
		{"PATCH", "https://api.e2b.app/volumecontent/vol_abc-123/path?path=/data/a.txt", "volume token"},
		{"DELETE", "https://api.e2b.app/volumecontent/vol_abc-123/path?path=/data/a.txt", "volume token"},
		{"GET", "https://api.e2b.app/volumecontent/vol_abc-123/dir?path=/data&depth=2", "volume token"},
		{"POST", "https://api.e2b.app/volumecontent/vol_abc-123/dir?path=/data&force=true", "volume token"},
		{"GET", "https://api.e2b.app/volumecontent/vol_abc-123/file?path=/data/a.txt", "volume token"},
		{"PUT", "https://api.e2b.app/volumecontent/vol_abc-123/file?path=/data/a.txt&mode=420", "volume token"},
		// A Slack upload URL, whose path authorizes it.
		{"POST", "https://files.slack.com/upload/v1/CwABAAAAXAoAAVnX-_=", "upload URL"},
		{"GET", "https://files.slack.com/upload/v1/CwAB", ""},
		{"POST", "https://files.slack.com/upload/v1/", ""},
		{"POST", "https://files.slack.com/upload/v1/CwAB/x", ""},
		{"POST", "https://files.slack.com/upload/v1/CwAB?token=x", ""},
		{"POST", "https://files.slack.com/files-pri/T1-F1/a.png", ""},
		{"POST", "https://slack.com/upload/v1/CwAB", ""},
		// The start, a repeated upload_id, another path, another method.
		{"POST", "https://storage.googleapis.com/upload/storage/v1/b/bkt/o?uploadType=resumable&name=a", ""},
		{"PUT", "https://storage.googleapis.com/upload/storage/v1/b/bkt/o?upload_id=a&upload_id=b", ""},
		{"PUT", "https://storage.googleapis.com/storage/v1/b/bkt/o?upload_id=a", ""},
		{"GET", "https://storage.googleapis.com/upload/storage/v1/b/bkt/o?upload_id=a", ""},
		{"PUT", "https://iam.googleapis.com/upload/storage/v1/b/bkt/o?upload_id=a", ""},
		// The asset routes take exactly their query and fixed segments.
		{"POST", acct + "/workers/assets/upload", ""},
		{"POST", acct + "/workers/assets/upload?base64=true&x=1", ""},
		{"POST", acct + "/workers/assets/upload/" + hash + "?base64=true", ""},
		{"POST", acct + "/workers/assets/upload/" + hash + "/x", ""},
		{"POST", acct + "/workers/assets/uplo%61d?base64=true", ""},
		{"POST", "https://api.cloudflare.com/client/v4/accounts/a%2Fb/workers/assets/upload?base64=true", ""},
		{"GET", "https://api.cloudflare.com/client/v4/pages/assets/upload", ""},
		{"POST", "https://api.cloudflare.com/client/v4/pages/assets/upload?", ""},
		{"POST", "https://api.cloudflare.com/client/v4/accounts/023e105f4ecef8ad9ca31a8372d0c353/workers/assets-upload-session", ""},
		{"POST", "https://api.cloudflare.com:8443/client/v4/pages/assets/upload", ""},
		// E2B volume content negative cases: missing/empty/duplicate path, wrong method, traversal, wrong host or port.
		{"GET", "https://api.e2b.app/volumecontent/vol_1/file", ""},
		{"GET", "https://api.e2b.app/volumecontent/vol_1/file?path=", ""},
		{"GET", "https://api.e2b.app/volumecontent/vol_1/file?path=/a&path=/b", ""},
		{"POST", "https://api.e2b.app/volumecontent/vol_1/file?path=/a", ""},
		{"DELETE", "https://api.e2b.app/volumecontent/vol_1/dir?path=/a", ""},
		{"GET", "https://api.e2b.app/volumecontent/vol_1/path/extra?path=/a", ""},
		{"GET", "https://api.e2b.app/volumecontent/a%2Fb/file?path=/a", ""},
		{"GET", "https://api.e2b.app/volumecontent/../volumes?path=/a", ""},
		{"GET", "https://api.e2b.app/volumes?path=/a", ""},
		{"GET", "https://api.e2b.app:8443/volumecontent/vol_1/file?path=/a", ""},
		{"GET", "https://evil.example/volumecontent/vol_1/file?path=/a", ""},
	} {
		u, err := url.Parse(c.url)
		if err != nil {
			t.Fatal(err)
		}
		r, ok := Lookup(c.method, u)
		if ok != (c.want != "") || r.Name != c.want {
			t.Errorf("%s %s: %q %v, want %q", c.method, c.url, r.Name, ok, c.want)
		}
	}
	if !slices.Contains(uploadToken.Headers, "authorization") || !slices.Contains(volumeToken.Headers, "authorization") ||
		slices.Contains(uploadSession.Headers, "authorization") || !slices.Contains(uploadSession.Headers, "content-range") {
		t.Fatal("an upload or volume token route carries the client's Authorization; an upload session carries none")
	}
}
