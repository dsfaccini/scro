package workspace

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// MailLimit bounds a mail preview's JSON on the authorize call.
const MailLimit = 64 << 10

// Mail is the mail preview: what the gate and the person read of a request
// that carries a message (docs/seam.md §1). The original bytes go upstream.
type Mail struct {
	DraftID  string   `json:"draft_id,omitempty"`
	ThreadID string   `json:"thread_id,omitempty"`
	LabelIDs []string `json:"label_ids"`
	// Message is null when a drafts.send names a draft and no content.
	Message *Message `json:"message"`
	// Fingerprint is the lowercase hex SHA-256 over what a recipient sees of
	// the message, "" with none: two builds of one message share it.
	Fingerprint string `json:"fingerprint"`
}

// Message is a parsed message.
type Message struct {
	From    []Address `json:"from"`
	To      []Address `json:"to"`
	Cc      []Address `json:"cc"`
	Bcc     []Address `json:"bcc"`
	ReplyTo []Address `json:"reply_to"`
	Subject string    `json:"subject"`
	// Text holds the inline text/plain parts.
	Text          string `json:"text"`
	TextTruncated bool   `json:"text_truncated"`
	// HTMLText is the visible text of the inline text/html parts, nil with
	// none.
	HTMLText      *string `json:"html_text,omitempty"`
	HTMLTruncated bool    `json:"html_truncated"`
	// LinkHosts are the hosts the HTML parts link to or load content from,
	// sorted and unique.
	LinkHosts   []string     `json:"link_hosts"`
	Attachments []Attachment `json:"attachments"`
}

// Address is one mailbox.
type Address struct {
	Name    string `json:"name,omitempty"`
	Address string `json:"address"`
}

// Attachment is a part of a message that is not inline text: its decoded size
// and SHA-256 stand for its content.
type Attachment struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

// mailRoute is a Gmail method whose request carries a message.
type mailRoute struct {
	// draft: the body is a Draft, which wraps the message.
	draft bool
	// bodyID: the Draft may name its id.
	bodyID bool
	// send: a drafts.send, whose Draft may name an id and no message.
	send bool
	// pathID is the draft id the path names.
	pathID string
	upload bool
}

var mailPath = regexp.MustCompile(`^(/upload)?/gmail/v1/users/[^/]+/(messages|messages/send|messages/import|drafts|drafts/send|drafts/([^/]+))$`)

func mailRouteOf(method string, u *url.URL) (mailRoute, bool) {
	m := mailPath.FindStringSubmatch(u.Path)
	if m == nil || strings.TrimSuffix(u.Host, ":443") != GmailHost {
		return mailRoute{}, false
	}
	r := mailRoute{upload: m[1] != "", draft: strings.HasPrefix(m[2], "drafts")}
	if m[2] == "drafts/send" {
		r.send, r.bodyID = true, true
	} else if m[3] != "" {
		r.pathID, r.bodyID = m[3], true
	}
	if r.pathID != "" {
		return r, method == http.MethodPut
	}
	return r, method == http.MethodPost
}

// CarriesMail reports whether a request with method to u carries a message:
// messages.send, insert and import, and drafts.create, update and send, as
// JSON or as an upload.
func CarriesMail(method string, u *url.URL) bool {
	_, ok := mailRouteOf(method, u)
	return ok
}

// mailQuery are the query parameters a request that carries a message may
// send. Any other could name a field scro does not read.
var mailQuery = []string{"alt", "$alt", "fields", "prettyPrint", "quotaUser", "uploadType",
	"internalDateSource", "neverMarkSpam", "processForCalendar", "deleted"}

// refused is a message request scro does not pass to the gate. Its text is a
// clause for the agent: what is wrong; what to do.
func refused(format string, args ...any) error { return fmt.Errorf(format, args...) }

// ParseMail returns the mail preview of a request that CarriesMail, or an
// error whose text tells the agent what to change.
func ParseMail(method string, u *url.URL, contentType string, body []byte) (*Mail, error) {
	route, ok := mailRouteOf(method, u)
	if !ok {
		return nil, errors.New("the request carries no message")
	}
	q := u.Query()
	for name, vals := range q {
		if !slices.Contains(mailQuery, name) || len(vals) > 1 {
			return nil, refused("the query holds %s, which this method does not take, or takes once; remove it", quoted(name))
		}
	}
	mt, params, err := mediaType("Content-Type", contentType)
	if err != nil {
		return nil, refused("the request's Content-Type does not parse; send type/subtype with plain parameters, each once")
	}
	var meta, raw []byte
	switch {
	case !route.upload:
		if q.Has("uploadType") {
			return nil, refused("uploadType goes only on an /upload/ path; send the message base64url-encoded in raw, or use /upload/gmail/v1/")
		}
		if mt != "application/json" {
			return nil, refused("the body is not application/json; send JSON with the message base64url-encoded in raw")
		}
		meta = body
	case q.Get("uploadType") == "media":
		if mt != "message/rfc822" {
			return nil, refused("an upload with uploadType=media is one message; send it with Content-Type message/rfc822")
		}
		raw = body
	case q.Get("uploadType") == "multipart":
		if mt != "multipart/related" {
			return nil, refused("an upload with uploadType=multipart is multipart/related; send a JSON part, then a message/rfc822 part")
		}
		if meta, raw, err = splitUpload(body, params["boundary"]); err != nil {
			return nil, err
		}
	default:
		return nil, refused("a Gmail upload needs uploadType=media or uploadType=multipart; send one of them")
	}
	mail := &Mail{LabelIDs: []string{}, DraftID: route.pathID}
	if meta != nil {
		if err := readMeta(meta, route, mail, &raw); err != nil {
			return nil, err
		}
	}
	if raw == nil {
		if route.send && mail.DraftID != "" {
			return mail, nil
		}
		return nil, refused("the request names no message; send it base64url-encoded in raw")
	}
	parsed, err := parseMessage(raw)
	if err != nil {
		return nil, err
	}
	mail.Message, mail.Fingerprint = parsed.message()
	if err := mail.fit(parsed.text, parsed.html); err != nil {
		return nil, err
	}
	return mail, nil
}

// readMeta reads a Message, or the Draft that wraps one, into mail, and its
// raw message into raw. A request that is an upload carries none.
func readMeta(meta []byte, route mailRoute, mail *Mail, raw *[]byte) error {
	members, err := object(meta)
	if err != nil {
		return err
	}
	if route.draft {
		for name, v := range members {
			switch {
			case name == "id" && route.bodyID:
				id, err := text(name, v)
				if err != nil {
					return err
				}
				if route.pathID != "" && id != route.pathID {
					return refused("the body and the path name different drafts; name one draft")
				}
				mail.DraftID = id
			case name == "message":
			default:
				return unknownMember(name, "a draft here takes message"+map[bool]string{true: " and id"}[route.bodyID])
			}
		}
		inner, ok := members["message"]
		if !ok {
			return nil
		}
		if members, err = object(inner); err != nil {
			return err
		}
	}
	for name, v := range members {
		switch name {
		case "raw":
			if route.upload {
				return refused("the request carries raw together with an upload; send the message once")
			}
			if *raw, err = decodeRaw(v); err != nil {
				return err
			}
		case "threadId":
			if mail.ThreadID, err = text(name, v); err != nil {
				return err
			}
		case "labelIds":
			if json.Unmarshal(v, &mail.LabelIDs) != nil || mail.LabelIDs == nil || len(mail.LabelIDs) > 100 {
				return refused("labelIds is not a list of at most 100 label ids; send one")
			}
		default:
			return unknownMember(name, "a message here takes raw, threadId and labelIds")
		}
	}
	return nil
}

func unknownMember(name, takes string) error {
	return refused("the JSON holds the member %s, which scro does not read; %s, so remove it", quoted(name), takes)
}

// quoted is s for a refusal: at most 40 bytes of printable ASCII.
func quoted(s string) string {
	if len(s) > 40 {
		s = s[:40]
	}
	return fmt.Sprintf("%+q", s)
}

func text(name string, v json.RawMessage) (string, error) {
	var s string
	if len(v) == 0 || v[0] != '"' || json.Unmarshal(v, &s) != nil || s == "" || len(s) > 256 {
		return "", refused("%s is not a string of 1 to 256 bytes; send one", name)
	}
	return s, nil
}

// object reads one JSON object whose names are unique, each value raw.
func object(b []byte) (map[string]json.RawMessage, error) {
	bad := refused("the body is not one JSON object; send one")
	dec := json.NewDecoder(bytes.NewReader(b))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, bad
	}
	out := map[string]json.RawMessage{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, bad
		}
		name, ok := t.(string)
		if !ok {
			return nil, bad
		}
		if _, twice := out[name]; twice {
			return nil, refused("the JSON holds %s twice; send each member once", quoted(name))
		}
		var v json.RawMessage
		if dec.Decode(&v) != nil {
			return nil, bad
		}
		out[name] = v
	}
	if _, err := dec.Token(); err != nil || dec.More() || len(bytes.TrimSpace(b[dec.InputOffset():])) > 0 {
		return nil, bad
	}
	return out, nil
}

// decodeRaw decodes a JSON string of base64, base64url as Gmail documents it
// or the standard alphabet, padded or not.
func decodeRaw(v json.RawMessage) ([]byte, error) {
	bad := refused("raw is not base64url; encode the whole message once with no line breaks")
	if len(v) < 2 || v[0] != '"' {
		return nil, bad
	}
	s := []byte(v[1 : len(v)-1])
	if bytes.IndexByte(s, '\\') >= 0 {
		// An encoder may write "/" as "\/" and "=" as an escape.
		var decoded string
		if json.Unmarshal(v, &decoded) != nil {
			return nil, bad
		}
		s = []byte(decoded)
	}
	trimmed := bytes.TrimRight(s, "=")
	if pad := len(s) - len(trimmed); pad > 2 || pad > 0 && len(s)%4 != 0 {
		return nil, bad
	}
	enc := base64.RawURLEncoding
	if bytes.ContainsAny(trimmed, "+/") {
		enc = base64.RawStdEncoding
	}
	if bytes.ContainsAny(trimmed, "\r\n") {
		return nil, bad
	}
	out := make([]byte, enc.DecodedLen(len(trimmed)))
	n, err := enc.Strict().Decode(out, trimmed)
	if err != nil || n == 0 {
		return nil, bad
	}
	return out[:n], nil
}

// splitUpload splits a multipart/related upload into its JSON part and its
// message. The boundary occurs in body exactly as its three delimiter lines,
// so no reader splits it another way.
func splitUpload(body []byte, boundary string) (meta, raw []byte, err error) {
	if boundary == "" {
		return nil, nil, refused("the multipart/related body names no boundary; name one")
	}
	delim := []byte("--" + boundary)
	if n := bytes.Count(body, []byte(boundary)); n != 3 {
		return nil, nil, refused("the upload does not hold exactly a JSON part and a message/rfc822 part, or its boundary occurs inside a part; send those two parts with another boundary")
	}
	parts, err := splitParts(body, string(delim[2:]))
	if err != nil {
		return nil, nil, err
	}
	if len(parts) != 2 {
		return nil, nil, refused("the upload does not hold exactly a JSON part and a message/rfc822 part; send those two")
	}
	for i, want := range []string{"application/json", "message/rfc822"} {
		h, content, err := splitHeader(parts[i])
		if err != nil {
			return nil, nil, err
		}
		if err := h.structure(); err != nil {
			return nil, nil, err
		}
		mt, _, err := mediaType("Content-Type", h.get("content-type"))
		if err != nil || mt != want {
			return nil, nil, refused("part %d of the upload is not %s; send a JSON part, then a message/rfc822 part", i+1, want)
		}
		switch strings.ToLower(h.get("content-transfer-encoding")) {
		case "", "7bit", "8bit", "binary":
		default:
			return nil, nil, refused("part %d of the upload has a Content-Transfer-Encoding; send it as it is, or send the message base64url-encoded in raw", i+1)
		}
		if i == 0 {
			meta = content
		} else {
			raw = content
		}
	}
	return meta, raw, nil
}

// fit sets the texts of m's message, cut so that m's JSON stays within
// MailLimit. It refuses a message whose recipients, subject and attachments
// alone do not fit: none of them is ever left out.
func (m *Mail) fit(plain string, html *string) error {
	msg := m.Message
	msg.Text = ""
	if html != nil {
		empty := ""
		msg.HTMLText = &empty
	}
	msg.TextTruncated, msg.HTMLTruncated = false, false
	fixed, err := json.Marshal(m)
	if err != nil {
		return err
	}
	room := MailLimit - len(fixed)
	if room < 1<<10 {
		return refused("the message names more recipients, links or attachments than scro can show the person; split it into smaller messages")
	}
	if html == nil {
		msg.Text, msg.TextTruncated = cut(plain, room)
		return nil
	}
	// The HTML part comes first: most recipients see it.
	htmlRoom := max(room/2, room-jsonLen(plain))
	shown, truncated := cut(*html, htmlRoom)
	msg.HTMLText, msg.HTMLTruncated = &shown, truncated
	msg.Text, msg.TextTruncated = cut(plain, room-jsonLen(shown))
	return nil
}

// runeCost is the bytes json.Marshal writes for r inside a string.
func runeCost(r rune) int {
	switch {
	case r == '"' || r == '\\' || r == '\n' || r == '\r' || r == '\t':
		return 2
	case r < ' ' || r == '<' || r == '>' || r == '&' || r == '\u2028' || r == '\u2029':
		return 6
	}
	return len(string(r))
}

func jsonLen(s string) int {
	n := 0
	for _, r := range s {
		n += runeCost(r)
	}
	return n
}

// cut returns the longest start of s whose JSON is within room bytes, and
// whether it is less than s. s is valid UTF-8.
func cut(s string, room int) (string, bool) {
	n := 0
	for i, r := range s {
		if n += runeCost(r); n > room {
			return s[:i], true
		}
	}
	return s, false
}
