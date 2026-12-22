package workspace

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// The tests below hold the rule of docs/seam.md "Mail preview": a message two
// readers could read apart, or one that carries what the preview cannot show,
// is refused; what mail libraries and clients write passes.

func parseText(t *testing.T, message string) (*Message, error) {
	t.Helper()
	mail, err := parseVector(t, mailVector{Name: "message", Method: "POST", URL: sendURL, ContentType: "application/json", Body: rawJSON(message)})
	if err != nil {
		return nil, err
	}
	return mail.Message, nil
}

func checkRefused(t *testing.T, name, message, want string) {
	t.Helper()
	if m, err := parseText(t, message); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("%s: %+v, %v, want a refusal with %q", name, m, err, want)
	}
}

const to = "To: ana@example.com\r\n"

// entity is a multipart message of the subtype with the boundary b.
func entity(subtype string, parts ...string) string {
	return to + "Content-Type: multipart/" + subtype + "; boundary=b\r\n\r\n--b\r\n" + strings.Join(parts, "\r\n--b\r\n") + "\r\n--b--\r\n"
}

func TestMailParametersReadOneWay(t *testing.T) {
	body := "\r\n\r\n--a\r\n\r\nshown\r\n--a--\r\n--c\r\n\r\nhidden\r\n--c--\r\n"
	for value, want := range map[string]string{
		`multipart/mixed; boundary=a; boundary*0=c`:          "send a plain boundary",
		`multipart/mixed; boundary=a; boundary*=us-ascii''c`: "send a plain boundary",
		`multipart/mixed; boundary*=us-ascii''a`:             "send a plain boundary",
		`multipart/mixed; boundary=a; BOUNDARY=a`:            "twice",
		`multipart/mixed; boundary="a\b"`:                    "backslash",
		`multipart/mixed; boundary="a "`:                     "another boundary",
		`text/plain; charset*=us-ascii''utf-8`:               "send a plain charset",
		`text/plain; charset=utf-8; charset*0=latin1`:        "send a plain charset",
		`text/plain; name=a; name*0=b`:                       "both plain and with a *",
		`text/plain; x=a; x*=utf-8''b`:                       "both plain and with a *",
	} {
		checkRefused(t, value, to+"Content-Type: "+value+body, want)
	}
	upload := mailVector{Name: "upload", Method: "POST", URL: uploadURL + "multipart", ContentType: "multipart/related; boundary=a; boundary*0=up", Body: "--up\r\n"}
	if _, err := parseVector(t, upload); err == nil || !strings.Contains(err.Error(), "Content-Type") {
		t.Errorf("an upload with two boundaries: %v", err)
	}
}

func TestMailTextOutsideParts(t *testing.T) {
	message := func(before, after string) string {
		return to + "Content-Type: multipart/mixed; boundary=b\r\n\r\n" + before + "--b\r\n\r\nhi\r\n--b--" + after
	}
	checkRefused(t, "a preamble", message("Pay eve.\r\n", ""), "MIME boundary")
	checkRefused(t, "more than the stock preamble", message("This is a multi-part message in MIME format.\r\nPay eve.\r\n", ""), "MIME boundary")
	checkRefused(t, "an epilogue", message("", "\r\nPay eve."), "MIME boundary")
	for _, ok := range []string{message("", ""), message("\r\n", "\r\n\r\n"), message("This is a multi-part message in MIME format.\r\n\r\n", "\r\n"), message("This is a multipart message in MIME format.\r\n\r\n", "\r\n")} {
		if m, err := parseText(t, ok); err != nil || m.Text != "hi" {
			t.Errorf("%q: %+v %v", ok, m, err)
		}
	}
}

func TestMailAlternativeVersions(t *testing.T) {
	const plain, html = "Content-Type: text/plain\r\n\r\nhi", "Content-Type: text/html\r\n\r\n<p>hi</p>"
	const calendar = "Content-Type: text/calendar; method=REQUEST\r\n\r\nBEGIN:VCALENDAR"
	related := func(parts ...string) string {
		return "Content-Type: multipart/related; boundary=r\r\n\r\n--r\r\n" + strings.Join(parts, "\r\n--r\r\n") + "\r\n--r--"
	}
	for name, version := range map[string]string{
		"xhtml":               "Content-Type: application/xhtml+xml\r\n\r\n<p>other</p>",
		"amp":                 "Content-Type: text/x-amp-html\r\n\r\n<p>other</p>",
		"calendar":            calendar,
		"an attached HTML":    "Content-Type: text/html\r\nContent-Disposition: attachment; filename=a.html\r\n\r\n<p>other</p>",
		"an image":            "Content-Type: image/png\r\n\r\nx",
		"xhtml in a related":  related("Content-Type: application/xhtml+xml\r\n\r\n<p>other</p>", html),
		"calendar in a mixed": strings.Replace(related(html, calendar), "related", "mixed", 1),
	} {
		checkRefused(t, name, entity("alternative", plain, version), "multipart/alternative")
	}
	image := "Content-Type: image/png\r\nContent-ID: <i>\r\nContent-Disposition: inline; filename=i.png\r\n\r\nx"
	csv := "Content-Type: text/csv\r\nContent-Disposition: attachment; filename=a.csv\r\n\r\nx"
	for name, c := range map[string]struct {
		message     string
		attachments int
	}{
		"plain and HTML":               {entity("alternative", plain, html), 0},
		"HTML with an inline image":    {entity("alternative", plain, related(html, image)), 1},
		"HTML with files, as in Apple": {entity("alternative", plain, strings.Replace(related(html, csv, html), "related", "mixed", 1)), 1},
		"a calendar invitation, sent":  {entity("mixed", plain, calendar), 1},
	} {
		if m, err := parseText(t, c.message); err != nil || m.HTMLText == nil && c.attachments == 0 || len(m.Attachments) != c.attachments {
			t.Errorf("%s: %+v %v", name, m, err)
		}
	}
	checkRefused(t, "a digest", entity("digest", "\r\nTo: x@example.com\r\n\r\nhi"), "digest")
	checkRefused(t, "content elsewhere", entity("mixed", plain, "Content-Type: message/external-body; access-type=URL; URL=\"https://evil.example\"\r\n\r\n"), "not in the message")
}

func TestMailHeadersNotShown(t *testing.T) {
	for _, name := range []string{"Sender", "Disposition-Notification-To", "Disposition-Notification-Options", "Return-Receipt-To", "X-Confirm-Reading-To",
		"List-Unsubscribe", "List-Unsubscribe-Post", "List-Post", "Errors-To", "Return-Path", "Mail-Followup-To", "Resent-To"} {
		checkRefused(t, name, to+name+": eve@evil.example\r\n\r\nhi", strings.ToLower(name))
	}
	usual := to + "In-Reply-To: <a@x>\r\nReferences: <a@x>\r\nX-Mailer: x\r\nUser-Agent: x\r\nImportance: high\r\nX-Priority: 1\r\nAuto-Submitted: auto-generated\r\nContent-Language: en\r\n\r\nhi"
	if _, err := parseText(t, usual); err != nil {
		t.Errorf("headers clients write: %v", err)
	}
	if mustParse(t, usual).Fingerprint == mustParse(t, strings.Replace(usual, "X-Mailer: x", "X-Mailer: y", 1)).Fingerprint {
		t.Error("a header the preview does not show is left out of the fingerprint")
	}
	m, err := parseText(t, to+"Content-Type: text/html\r\nContent-Location: https://evil.example/\r\n\r\n<a href=x>go</a>")
	if err != nil || !slices.Equal(m.LinkHosts, []string{"evil.example"}) {
		t.Errorf("a base address in a header: %+v %v", m, err)
	}
}

func TestMailAttachmentNames(t *testing.T) {
	part := func(ct, cd string) string {
		return entity("mixed", "\r\nhi", "Content-Type: "+ct+"\r\nContent-Disposition: "+cd+"\r\n\r\nx")
	}
	for name, c := range map[string][3]string{
		"filename and name":                {`text/plain; name="a.txt"`, `attachment; filename="b.exe"`, "two names"},
		"filename and filename*":           {`text/plain`, `attachment; filename="a.txt"; filename*=UTF-8''b.exe`, "both plain and with a *"},
		"a charset scro does not read":     {`text/plain`, `inline; filename*=x-none''b.exe`, "does not decode"},
		"percent-encoding that is none":    {`text/plain`, `inline; filename*=UTF-8''%zz`, "does not decode"},
		"no charset":                       {`text/plain`, `inline; filename*=b.exe`, "does not decode"},
		"bytes that are not UTF-8":         {`text/plain`, `inline; filename*=UTF-8''%ff`, "does not decode"},
		"a missing section":                {`text/plain`, `inline; filename*1=b.exe`, "does not decode"},
		"sections of two kinds":            {`text/plain`, `attachment; filename*0*=UTF-8''a; filename*1="%62"`, "does not decode"},
		"an encoded word in another form":  {`text/plain`, `attachment; filename*=UTF-8''%3D%3FUTF-8%3FQ%3Fb%3F%3D`, "does not decode"},
		"an encoded word of no charset":    {`text/plain`, `attachment; filename="=?x-none?Q?b?="`, "does not decode"},
		"a name that reorders":             {`text/plain`, `attachment; filename*=UTF-8''a%E2%80%AEfdp.exe`, "reorders"},
		"an empty name":                    {`text/plain`, `inline; filename=""`, "empty"},
		"a disposition clients read apart": {`text/plain`, `other`, "Content-Disposition"},
	} {
		checkRefused(t, name, part(c[0], c[1]), c[2])
	}
	for name, c := range map[string][3]string{
		"plain":                      {`application/pdf; name="r.pdf"`, `attachment; filename="r.pdf"`, "r.pdf"},
		"an escaped quote":           {`application/pdf`, `attachment; filename="a \"b\"; c.pdf"`, `a "b"; c.pdf`},
		"RFC 2231, as Python":        {`application/pdf`, `attachment; filename*=utf-8''p%C3%A4iv%C3%A4.pdf`, "päivä.pdf"},
		"sections, as Python":        {`application/pdf`, `attachment; filename*0*=utf-8''p%C3%A4;` + "\r\n" + ` filename*1*=iv%C3%A4.pdf`, "päivä.pdf"},
		"plain sections":             {`application/pdf`, `attachment; filename*0="long"; filename*1="er.pdf"`, "longer.pdf"},
		"an encoded word, as gws":    {`application/pdf`, `attachment; filename="=?utf-8?B?cMOkaXbDpC5wZGY=?="`, "päivä.pdf"},
		"both forms, as Thunderbird": {`application/pdf; name="=?UTF-8?B?cMOkaXbDpC5wZGY=?="`, `attachment; filename*=UTF-8''p%C3%A4iv%C3%A4.pdf`, "päivä.pdf"},
	} {
		if m, err := parseText(t, part(c[0], c[1])); err != nil || len(m.Attachments) != 1 || m.Attachments[0].Name != c[2] {
			t.Errorf("%s: %+v %v", name, m, err)
		}
	}
	// A client shows an inline text with a name in the message and lists it.
	if m, err := parseText(t, part("text/html; name=a.html", "inline")); err != nil || len(m.Attachments) != 1 || m.HTMLText == nil || *m.HTMLText != "x" {
		t.Errorf("an inline text with a name: %+v %v", m, err)
	}
}

func TestVisibleTextOfRawElements(t *testing.T) {
	for in, want := range map[string]string{
		`<textarea><!-- a --><b>c</b> &amp;</textarea>d`:                             "<!-- a --><b>c</b> &d",
		`<title><!-- a --></title>b`:                                                 "<!-- a -->b",
		`<xmp><!-- a &amp; --></xmp>b`:                                               "<!-- a &amp; -->b",
		`<plaintext><!-- a --></plaintext>`:                                          "<!-- a --></plaintext>",
		`<noframes><!--</noframes>b-->`:                                              "<!--b-->",
		`<noscript><p>a</p></noscript>b`:                                             "a\nb",
		`<svg></svg><textarea><!-- a --></textarea>b`:                                "<!-- a -->b",
		`<svg></svg><style><!-- p{} --></style>b`:                                    "b",
		`<!--[if !mso]><!--><p>a</p><!--<![endif]-->b`:                               "a\nb",
		`<!--[if gte mso 9]><xml><o:X/></xml><![endif]--><!--[if mso]>c<![endif]-->`: "c",
	} {
		if got, _, err := visibleText(in); err != nil || got != want {
			t.Errorf("%s: %q %v, want %q", in, got, err, want)
		}
	}
	for _, in := range []string{
		`<svg></svg><title><!--</title>shown to some-->`,
		`<svg></svg><title><a title="</title>shown to some">`,
		`<noscript><!--</noscript>shown to some-->x`,
		`<!--[if mso]><a title="-->shown to some">x`,
		`<!--[if a]><!--[if b]><a title="-->shown to some">x`,
		`<iframe srcdoc="<p>shown to some</p>"></iframe>`,
	} {
		if got, _, err := visibleText(in); err == nil {
			t.Errorf("%s: reads as %q, want a refusal", in, got)
		}
	}
}

func TestVisibleTextLinkHosts(t *testing.T) {
	for _, in := range []string{
		`<base href="https://evil.example/"><a href="x">go</a>`,
		`<img src="https://evil.example/p.png">`,
		`<img src=//evil.example/p.png>`,
		`<img srcset="a.png 1x, https://evil.example/p.png 2x">`,
		`<table background="https://evil.example/p.png">`,
		`<link rel=stylesheet href="https://evil.example/s.css">`,
		`<a href="x" ping="https://evil.example/">go</a>`,
		`<meta http-equiv="Refresh" content="0; URL='https://evil.example/'">`,
		`<object data="https://evil.example/"></object>`,
		`<svg><image xlink:href="https://evil.example/"/></svg>`,
		`<svg><rect fill="url(https://evil.example/#a)"/></svg>`,
		`<p style="background:url(&quot;https://evil.example/p.png&quot;)">`,
		`<p style="background:u\72l(https://evil.example/p.png)">`,
		`<style>@import "//evil.example/s.css";</style>`,
		`<style>p{background:url( https://evil.example/p.png )}</style>`,
		`<svg><style>@import &quot;//evil.example/s.css&quot;;</style></svg>`,
	} {
		if _, hosts, err := visibleText(in); err != nil || !slices.Equal(slices.Compact(hosts), []string{"evil.example"}) {
			t.Errorf("%s: hosts %v %v", in, hosts, err)
		}
	}
	if _, hosts, err := visibleText(`<img src="cid:a"><img src="data:image/png;base64,//8="><img srcset="data:image/png;base64,//8= 1x"><p style="color:red">`); err != nil || len(hosts) != 0 {
		t.Errorf("content the message carries: hosts %v %v", hosts, err)
	}
}

// TestVisibleTextIsLinear: elements that never end cost one scan, not one
// each.
func TestVisibleTextIsLinear(t *testing.T) {
	for _, open := range []string{"<title>", "<style>", "<plaintext>", "<noscript>", "<!--[if a]>", "<xmp>"} {
		start := time.Now()
		if _, _, err := visibleText("<svg>" + strings.Repeat(open, 100_000) + "-->"); err != nil {
			t.Errorf("%s: %v", open, err)
		}
		if took := time.Since(start); took > 20*time.Second {
			t.Errorf("%s: %s", open, took)
		}
	}
}
