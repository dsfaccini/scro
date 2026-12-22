package workspace

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite docs/testdata/googleworkspace_mail.json")

const (
	mailVectorsPath = "../../docs/testdata/googleworkspace_mail.json"
	sendURL         = "https://gmail.googleapis.com/gmail/v1/users/me/messages/send"
	draftSendURL    = "https://gmail.googleapis.com/gmail/v1/users/me/drafts/send"
	uploadURL       = "https://gmail.googleapis.com/upload/gmail/v1/users/me/messages/send?uploadType="
)

func rawJSON(message string) string {
	return `{"raw":"` + base64.URLEncoding.EncodeToString([]byte(message)) + `"}`
}

func crlf(lines ...string) string { return strings.Join(lines, "\r\n") }

var plainMessage = crlf("To: ana@example.com", "Subject: Lunch", "Content-Type: text/plain; charset=utf-8", "", "See you at 12.", "")

// alternative is a message whose plain-text part says less than its HTML part.
func alternative(boundary, date string) string {
	return crlf("From: Me <me@example.com>", "To: ana@example.com", "Subject: =?UTF-8?B?UMOkaXbDpA==?=", "Date: "+date, "Message-ID: <"+boundary+"@x>",
		"MIME-Version: 1.0", `Content-Type: multipart/alternative; boundary="`+boundary+`"`, "",
		"--"+boundary, "Content-Type: text/plain", "", "Nothing to see.",
		"--"+boundary, "Content-Type: text/html; charset=utf-8", "Content-Transfer-Encoding: quoted-printable", "",
		`<style>p{color:red}</style><p>Pay the <b>new</b> account &amp; reply</p><!--[if mso]><p>For Outlook</p><![endif]--><a href=3D"https://Evil.example/x">invoice</a><img alt=3D"logo" src=3D"https://cdn.example/l.png">`,
		"--"+boundary+"--", "")
}

type mailVector struct {
	Name        string `json:"name"`
	Method      string `json:"method"`
	URL         string `json:"url"`
	ContentType string `json:"content_type"`
	Body        string `json:"body"`
	Mail        *Mail  `json:"mail,omitempty"`
	Refused     string `json:"refused,omitempty"`
}

func mailCases() []mailVector {
	js := func(name, u, body string) mailVector {
		method := "POST"
		if strings.Contains(u, "/drafts/r-") {
			method = "PUT"
		}
		return mailVector{Name: name, Method: method, URL: u, ContentType: "application/json", Body: body}
	}
	send := func(name string, lines ...string) mailVector { return js(name, sendURL, rawJSON(crlf(lines...))) }
	upload := func(name, kind, ct, body string) mailVector {
		return mailVector{Name: name, Method: "POST", URL: uploadURL + kind, ContentType: ct, Body: body}
	}
	mixed := func(parts ...string) string {
		out := "To: ana@example.com\r\nContent-Type: multipart/mixed; boundary=b1\r\n\r\n"
		for _, p := range parts {
			out += "--b1\r\n" + p + "\r\n"
		}
		return rawJSON(out + "--b1--\r\n")
	}
	multipart := func(meta string) string {
		return "--up\n" + "Content-Type: application/json\n\n" + meta + "\n--up\nContent-Type: message/rfc822\nContent-Transfer-Encoding: binary\n\n" + plainMessage + "\n--up--\n"
	}
	return []mailVector{
		js("plain text", sendURL, rawJSON(plainMessage)),
		js("LF line ends, as Python writes", sendURL, rawJSON(strings.ReplaceAll(plainMessage, "\r\n", "\n"))),
		js("thread and labels", sendURL, `{"threadId":"t1","labelIds":["INBOX"],`+rawJSON(plainMessage)[1:]),
		send("hidden Bcc", "To: ana@example.com", "Subject: x", "bCc: Spy <spy@evil.example>", "", "hi"),
		send("folded header", "To: ana@example.com,", " Bo <bo@example.com>", "Reply-To: other@example.org", "Subject: a", "\tb", "", "hi"),
		send("a name that reads as an address", "To: =?UTF-8?Q?boss=40example.com?= <eve@evil.example>", "", "hi"),
		js("an HTML part that says more than the text", sendURL, rawJSON(alternative("b1", "Mon, 21 Dec 2026 10:00:00 +0000"))),
		js("attachments", sendURL, mixed("Content-Type: text/plain\r\n\r\nSee attached.",
			"Content-Type: application/pdf; name=\"report.pdf\"\r\nContent-Disposition: attachment; filename=\"report.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERi0x\r\nLjQ=",
			"Content-Type: text/calendar; method=REQUEST\r\n\r\nBEGIN:VCALENDAR")),
		js("draft create", "https://gmail.googleapis.com/gmail/v1/users/me/drafts", `{"message":`+rawJSON(plainMessage)+`}`),
		js("draft update", "https://gmail.googleapis.com/gmail/v1/users/me/drafts/r-1", `{"id":"r-1","message":`+rawJSON(plainMessage)+`}`),
		js("draft send with its content", draftSendURL, `{"id":"r-1","message":{"threadId":"t1",`+rawJSON(plainMessage)[1:]+`}`),
		js("draft send by id only", draftSendURL, `{"id":"r-1"}`),
		upload("media upload", "media", "message/rfc822", plainMessage),
		upload("multipart upload", "multipart", "multipart/related; boundary=up", multipart(`{"threadId":"t1"}`)),

		send("repeated To", "To: ana@example.com", "To: eve@evil.example", "", "hi"),
		send("repeated Subject", "To: ana@example.com", "Subject: a", "subject: b", "", "hi"),
		send("repeated Bcc", "To: ana@example.com", "Bcc: a@example.com", "Bcc: b@example.com", "", "hi"),
		js("bare LF in the headers", sendURL, rawJSON("To: ana@example.com\r\nSubject: a\nBcc: eve@evil.example\r\n\r\nhi")),
		js("bare CR in the headers", sendURL, rawJSON("To: ana@example.com\r\nSubject: a\rBcc: eve@evil.example\r\n\r\nhi")),
		js("bare CR in the body", sendURL, rawJSON("To: ana@example.com\r\n\r\nhi\rthere")),
		send("a header name with a space", "To: ana@example.com", "Bcc : eve@evil.example", "", "hi"),
		send("an address that does not parse", "To: ana at example.com", "", "hi"),
		send("a non-ASCII domain", "To: ana@exämple.com", "", "hi"),
		send("a name that reads as a list", "To: =?UTF-8?Q?a=40x.example=2C_b?= <c@example.com>", "", "hi"),
		send("a Resent header", "To: ana@example.com", "Resent-Bcc: eve@evil.example", "", "hi"),
		send("a read receipt", "To: ana@example.com", "Disposition-Notification-To: eve@evil.example", "", "hi"),
		send("an unsubscribe link", "To: ana@example.com", "List-Unsubscribe: <https://evil.example/u>", "", "hi"),
		send("a boundary in two forms", "To: ana@example.com", "Content-Type: multipart/mixed; boundary=a; boundary*0=b", "", "--b", "", "hi", "--b--", ""),
		send("text after the last boundary", "To: ana@example.com", "Content-Type: multipart/mixed; boundary=b", "", "--b", "", "hi", "--b--", "more"),
		send("a version the preview does not show", "To: ana@example.com", "Content-Type: multipart/alternative; boundary=b", "", "--b", "", "hi", "--b", "Content-Type: text/x-amp-html", "", "<p>other</p>", "--b--", ""),
		js("an attachment with two names", sendURL, mixed("Content-Type: application/pdf; name=\"a.pdf\"\r\nContent-Disposition: attachment; filename=\"b.exe\"\r\n\r\nx")),
		send("an unknown charset", "To: ana@example.com", "Content-Type: text/plain; charset=utf-7", "", "hi"),
		send("an unknown encoding", "To: ana@example.com", "Content-Transfer-Encoding: x-uuencode", "", "hi"),
		send("a multipart with no end", "To: ana@example.com", "Content-Type: multipart/mixed; boundary=b", "", "--b", "", "hi"),
		send("no headers", "", "hi"),
		js("an unknown member", sendURL, `{"payload":{},`+rawJSON(plainMessage)[1:]),
		js("a member twice", sendURL, `{"raw":"QQ",`+rawJSON(plainMessage)[1:]),
		js("another spelling of a member", sendURL, `{"thread_id":"t",`+rawJSON(plainMessage)[1:]),
		js("raw that is not base64", sendURL, `{"raw":"To: a@b"}`),
		js("no message", sendURL, `{"threadId":"t1"}`),
		js("two draft ids", "https://gmail.googleapis.com/gmail/v1/users/me/drafts/r-1", `{"id":"r-2","message":`+rawJSON(plainMessage)+`}`),
		js("an unknown query parameter", sendURL+"?raw=x", rawJSON(plainMessage)),
		upload("raw together with an upload", "multipart", "multipart/related; boundary=up", multipart(rawJSON(plainMessage))),
		upload("a media upload of another type", "media", "text/plain", plainMessage),
		{Name: "a form body", Method: "POST", URL: sendURL, ContentType: "application/x-www-form-urlencoded", Body: rawJSON(plainMessage)},
	}
}

func parseVector(t *testing.T, c mailVector) (*Mail, error) {
	t.Helper()
	u, err := url.Parse(c.URL)
	if err != nil {
		t.Fatal(err)
	}
	if !CarriesMail(c.Method, u) {
		t.Fatalf("%s: CarriesMail is false", c.Name)
	}
	return ParseMail(c.Method, u, c.ContentType, []byte(c.Body))
}

// TestMailVectors writes and checks docs/testdata/googleworkspace_mail.json,
// which the gate googleworkspace reads its mail previews from in tests.
func TestMailVectors(t *testing.T) {
	f := struct {
		Comment string       `json:"comment"`
		Cases   []mailVector `json:"cases"`
	}{Comment: "Requests that carry a message, each with the mail preview the proxy process sends the gate googleworkspace in it (docs/seam.md §1) or the reason it refuses the request for. internal/workspace TestMailVectors writes and checks this file."}
	for _, c := range mailCases() {
		mail, err := parseVector(t, c)
		c.Mail = mail
		if err != nil {
			c.Refused = err.Error()
		}
		f.Cases = append(f.Cases, c)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(f); err != nil {
		t.Fatal(err)
	}
	if *update {
		if err := os.WriteFile(mailVectorsPath, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	onDisk, err := os.ReadFile(mailVectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(onDisk, buf.Bytes()) {
		t.Fatalf("%s differs from what the Go code produces; regenerate with -update and review the diff", mailVectorsPath)
	}
}

func mustParse(t *testing.T, message string) *Mail {
	t.Helper()
	mail, err := parseVector(t, mailVector{Name: "message", Method: "POST", URL: sendURL, ContentType: "application/json", Body: rawJSON(message)})
	if err != nil {
		t.Fatal(err)
	}
	return mail
}

func TestMailShowsWhatRecipientsSee(t *testing.T) {
	mail := mustParse(t, alternative("b1", "Mon, 21 Dec 2026 10:00:00 +0000"))
	m := mail.Message
	if m.Subject != "Päivä" || m.Text != "Nothing to see." || m.HTMLText == nil {
		t.Fatalf("message %+v", m)
	}
	for _, want := range []string{"Pay the new account & reply", "For Outlook", "invoice", "logo"} {
		if !strings.Contains(*m.HTMLText, want) {
			t.Errorf("the HTML text %q lacks %q", *m.HTMLText, want)
		}
	}
	if strings.Contains(*m.HTMLText, "color") || strings.Join(m.LinkHosts, ",") != "cdn.example,evil.example" {
		t.Errorf("HTML text %q, link hosts %v", *m.HTMLText, m.LinkHosts)
	}
}

func TestMailFingerprint(t *testing.T) {
	first := mustParse(t, alternative("b1", "Mon, 21 Dec 2026 10:00:00 +0000")).Fingerprint
	if again := mustParse(t, alternative("another", "Mon, 21 Dec 2026 10:05:00 +0000")).Fingerprint; again != first {
		t.Error("a retry with another boundary, Date and Message-ID has another fingerprint")
	}
	base := alternative("b1", "x")
	for _, change := range [][2]string{{"To: ana", "To: bob"}, {"new", "old"}, {"Nothing", "Something"}, {"https://Evil", "https://other"}, {"Me <me", "You <me"}, {"MIME-Version", "Cc: c@d.example\r\nMIME-Version"}} {
		if mustParse(t, strings.Replace(base, change[0], change[1], 1)).Fingerprint == first {
			t.Errorf("changing %q keeps the fingerprint", change[0])
		}
	}
}

func TestMailLargeAttachmentAndLongText(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789abcdef"), 20<<20/16)
	var wrapped strings.Builder
	enc := base64.StdEncoding.EncodeToString(data)
	for len(enc) > 76 {
		wrapped.WriteString(enc[:76] + "\r\n")
		enc = enc[76:]
	}
	wrapped.WriteString(enc)
	long := strings.Repeat("<&\u20ac word ", 20000)
	mail := mustParse(t, crlf("To: ana@example.com", "Content-Type: multipart/mixed; boundary=b", "", "--b", "Content-Type: text/plain; charset=utf-8", "", long,
		"--b", "Content-Type: text/html; charset=utf-8", "", strings.Repeat("<p>visible</p>", 20000),
		"--b", "Content-Type: application/zip", "Content-Transfer-Encoding: base64", "Content-Disposition: attachment; filename=a.zip", "", wrapped.String(), "--b--", ""))
	m := mail.Message
	if len(m.Attachments) != 1 || m.Attachments[0].Bytes != 20<<20 || m.Attachments[0].Name != "a.zip" {
		t.Fatalf("attachments %+v", m.Attachments)
	}
	b, err := json.Marshal(mail)
	if err != nil || len(b) > MailLimit || len(b) < MailLimit-1024 {
		t.Fatalf("the preview is %d bytes, %v", len(b), err)
	}
	if !m.TextTruncated || !m.HTMLTruncated || m.Text == "" || *m.HTMLText == "" {
		t.Fatal("both texts are long, so both are cut and neither is empty")
	}
}

func TestMailRefusesMoreThanFits(t *testing.T) {
	var to []string
	for i := range 4000 {
		to = append(to, fmt.Sprintf("person%d@example.com", i))
	}
	_, err := parseVector(t, mailVector{Name: "many", Method: "POST", URL: sendURL, ContentType: "application/json", Body: rawJSON("To: " + strings.Join(to, ",\r\n ") + "\r\n\r\nhi")})
	if err == nil || !strings.Contains(err.Error(), "more recipients") {
		t.Fatalf("err %v", err)
	}
}

func TestVisibleText(t *testing.T) {
	for in, want := range map[string]string{
		`a<script>x</script>b`:                       "ab",
		`<svg><style><p>shown</p></style></svg>`:     "shown",
		`<style>a::after{content:"wire it"}</style>`: "wire it",
		`<a title=">" href="x">t</a>`:                "t",
		`<p>one<p>two`:                               "one\ntwo",
		`a <b`:                                       "a <b",
		`x<!-- c -->y<!-- open z`:                    "xy open z",
		`<!--[if mso]>m<![endif]-->n`:                "mn",
		`1 < 2 &lt;b&gt;`:                            "1 < 2 <b>",
		`<title>t</title><input value="v">`:          "t v",
	} {
		got, _, err := visibleText(in)
		if err != nil || got != want {
			t.Errorf("%s: %q %v, want %q", in, got, err, want)
		}
	}
	for link, want := range map[string]string{
		"https://A.example/x": "a.example", "https://good.example@evil.example/": "evil.example", `https:\\evil.example\x`: "evil.example",
		"//cdn.example": "cdn.example", "mailto:a@b.example": "", "#top": "", " ht\ntps://e.example:8443/": "e.example",
	} {
		if got, err := linkHost(link); err != nil || got != want {
			t.Errorf("%q: %q %v, want %q", link, got, err, want)
		}
	}
	if _, err := linkHost("https:///"); err == nil {
		t.Error("a link with no host is read")
	}
}

func FuzzParseMail(f *testing.F) {
	for _, c := range mailCases() {
		f.Add(c.Body)
	}
	u, _ := url.Parse(sendURL)
	f.Fuzz(func(t *testing.T, message string) {
		mail, err := ParseMail("POST", u, "application/json", []byte(rawJSON(message)))
		if err != nil {
			return
		}
		if b, err := json.Marshal(mail); err != nil || len(b) > MailLimit {
			t.Fatalf("a preview of %d bytes, %v", len(b), err)
		}
	})
}
