package workspace

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxMIMEDepth = 16
	maxMIMEParts = 1000
	// maxHeaderBytes bounds one header block.
	maxHeaderBytes = 256 << 10
)

// field is one header field: its lowercase name and its unfolded value, with
// the space around it.
type field struct{ name, value string }

type header []field

func (h header) get(name string) string {
	for _, f := range h {
		if f.name == name {
			return strings.TrimSpace(f.value)
		}
	}
	return ""
}

func (h header) count(name string) int {
	n := 0
	for _, f := range h {
		if f.name == name {
			n++
		}
	}
	return n
}

// structure refuses a header that names a part's type or encoding twice,
// which two readers may read as two different bodies.
func (h header) structure() error {
	for _, name := range []string{"content-type", "content-transfer-encoding", "content-disposition", "content-base", "content-location"} {
		if h.count(name) > 1 {
			return refused("the message repeats a %s header; send it once", name)
		}
	}
	return nil
}

// splitHeader splits b, a message or a part, into its header and its body.
// The header's lines all end in CRLF or all in LF. A header that two readers
// could split in two ways is refused.
func splitHeader(b []byte) (header, []byte, error) {
	var h header
	ending, total := 0, len(b)
	for {
		if total-len(b) > maxHeaderBytes {
			return nil, nil, refused("the message headers are over %d KiB; send shorter headers", maxHeaderBytes>>10)
		}
		i := bytes.IndexByte(b, '\n')
		if i < 0 {
			return nil, nil, refused("the message has no empty line after its headers; send a complete RFC 5322 message")
		}
		line, end := b[:i], 1
		if i > 0 && line[i-1] == '\r' {
			line, end = line[:i-1], 2
		}
		if ending == 0 {
			ending = end
		}
		if end != ending || bytes.IndexByte(line, '\r') >= 0 {
			return nil, nil, refused("the message headers hold a bare CR or LF; end every header line the same way, with CRLF")
		}
		b = b[i+1:]
		if len(line) == 0 {
			return h, b, nil
		}
		if !utf8.Valid(line) || bytes.IndexFunc(line, func(r rune) bool { return unicode.IsControl(r) && r != '\t' }) >= 0 {
			return nil, nil, refused("a message header holds a control character or bytes that are not UTF-8; send headers as RFC 2047 encoded text")
		}
		if line[0] == ' ' || line[0] == '\t' {
			if len(h) == 0 || len(bytes.TrimSpace(line)) == 0 {
				return nil, nil, refused("the message headers hold a blank or stray continuation line; remove it")
			}
			h[len(h)-1].value += string(line)
			continue
		}
		name, value, ok := bytes.Cut(line, []byte(":"))
		if !ok || len(name) == 0 || bytes.IndexFunc(name, func(r rune) bool { return r <= ' ' || r > '~' }) >= 0 {
			return nil, nil, refused("a message header line is not Name: value; send a complete RFC 5322 message")
		}
		h = append(h, field{strings.ToLower(string(name)), string(value)})
	}
}

// splitParts splits a multipart body at its delimiter lines, whatever their
// line ending. It refuses a body without its closing delimiter, a line that
// starts with the delimiter and goes on, which some readers take for one, and
// text outside the parts, which some readers show and others drop.
func splitParts(body []byte, boundary string) (parts [][]byte, err error) {
	outside := refused("the message holds text before the first or after the last MIME boundary, which some mail clients show; move it into a part")
	delim := []byte("--" + boundary)
	start, pos, open := 0, 0, false
	for pos < len(body) {
		line, next := body[pos:], len(body)
		if i := bytes.IndexByte(line, '\n'); i >= 0 {
			line, next = line[:i], pos+i+1
		}
		if rest, ok := bytes.CutPrefix(line, delim); ok {
			closing := bytes.HasPrefix(rest, []byte("--"))
			if closing {
				rest = rest[2:]
			}
			if len(bytes.Trim(rest, " \t\r")) > 0 {
				return nil, refused("a line of the message starts with a MIME boundary and is not one; build it with another boundary")
			}
			content := trimNewline(body[start:pos])
			if open {
				parts = append(parts, content)
			} else if !slices.Contains(preambles, string(bytes.TrimSpace(content))) {
				return nil, outside
			}
			if closing {
				if !open {
					break
				}
				if len(bytes.TrimSpace(body[next:])) > 0 {
					return nil, outside
				}
				return parts, nil
			}
			open, start = true, next
		}
		pos = next
	}
	return nil, refused("a multipart part of the message has no parts or no closing boundary; send a complete MIME message")
}

// preambles are the texts before a multipart's first part that pass: none, and
// the notes to old clients that common mail libraries and Outlook write.
var preambles = []string{"", "This is a multi-part message in MIME format.", "This is a multipart message in MIME format."}

// trimNewline drops the line ending before a delimiter, which belongs to it.
func trimNewline(b []byte) []byte {
	if b, ok := bytes.CutSuffix(b, []byte("\n")); ok {
		return bytes.TrimSuffix(b, []byte("\r"))
	}
	return b
}

// parsed is a message as parseMessage reads it.
type parsed struct {
	msg   Message
	text  string
	html  *string
	print [][]any
	parts int
}

func (p *parsed) message() (*Message, string) {
	m := p.msg
	b, err := json.Marshal(p.print)
	if err != nil {
		return &m, ""
	}
	sum := sha256.Sum256(b)
	return &m, hex.EncodeToString(sum[:])
}

var addressFields = []string{"from", "to", "cc", "bcc", "reply-to"}

// unprinted are the header fields a second build of one message changes, or
// that only name its framing: the fingerprint leaves them out. content-type
// is printed with its boundary left out.
var unprinted = []string{"date", "message-id", "mime-version", "content-type", "content-transfer-encoding"}

func parseMessage(raw []byte) (*parsed, error) {
	h, body, err := splitHeader(raw)
	if err != nil {
		return nil, err
	}
	if len(h) == 0 {
		return nil, refused("the message starts with an empty line, so it has no headers; send a complete RFC 5322 message")
	}
	// A CR alone ends a line for some readers and not for others, so it can
	// hide a delimiter line.
	if bytes.Count(raw, []byte("\r")) != bytes.Count(raw, []byte("\r\n")) {
		return nil, refused("the message holds a bare CR; end its lines with CRLF and send binary parts in base64")
	}
	for _, name := range append([]string{"subject"}, addressFields...) {
		if h.count(name) > 1 {
			return nil, refused("the message repeats its %s header; send it once", name)
		}
	}
	p := &parsed{msg: Message{LinkHosts: []string{}, Attachments: []Attachment{}}}
	for i, dst := range []*[]Address{&p.msg.From, &p.msg.To, &p.msg.Cc, &p.msg.Bcc, &p.msg.ReplyTo} {
		if *dst, err = addresses(addressFields[i], h.get(addressFields[i])); err != nil {
			return nil, err
		}
	}
	subject := strings.TrimSpace(strings.ReplaceAll(h.get("subject"), "\t", " "))
	if p.msg.Subject, err = decodeWords(subject); err != nil {
		return nil, refused("the subject's encoding does not decode; encode it as UTF-8")
	}
	for _, f := range h {
		if err := unseen(f.name); err != nil {
			return nil, err
		}
		if !slices.Contains(unprinted, f.name) {
			p.print = append(p.print, []any{"header", f.name, strings.Join(strings.Fields(f.value), " ")})
		}
	}
	if err := p.part(h, body, 0, place{}); err != nil {
		return nil, err
	}
	slices.Sort(p.msg.LinkHosts)
	p.msg.LinkHosts = slices.Compact(p.msg.LinkHosts)
	return p, nil
}

// notShown are the headers, besides those that start with one of
// notShownPrefixes, that name who gets a copy, an answer, a bounce or a
// receipt.
var (
	notShown = []string{
		"sender", "return-path", "errors-to", "x-errors-to", "apparently-to", "envelope-to", "alternate-recipient",
		"mail-reply-to", "mail-followup-to", "followup-to",
		"return-receipt-to", "return-receipt-requested", "read-receipt-to", "x-confirm-reading-to", "x-pmrqc", "registered-mail-reply-requested-by",
		"notice-requested-upon-delivery-to", "generate-delivery-report", "prevent-nondelivery-report", "x-unsubscribe", "x-list-unsubscribe", "archived-at",
	}
	notShownPrefixes = []string{"resent-", "list-", "disposition-notification-"}
)

// unseen refuses the header name when it changes who receives the message or
// hears of it, or offers a link or an action, since the preview has no place
// for it. Any other header passes and counts in the fingerprint.
func unseen(name string) error {
	if slices.Contains(notShown, name) || slices.ContainsFunc(notShownPrefixes, func(p string) bool { return strings.HasPrefix(name, p) }) {
		return refused("the message holds a %s header, which reaches other people or offers an action the person does not see; remove it", quoted(name))
	}
	return nil
}

// words decodes RFC 2047 encoded words in the charsets charset reads.
var words = mime.WordDecoder{CharsetReader: func(name string, r io.Reader) (io.Reader, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	s, err := charset(name, b)
	return strings.NewReader(s), err
}}

// decodeWords decodes s's encoded words. The result holds no control
// character.
func decodeWords(s string) (string, error) {
	out, err := words.DecodeHeader(s)
	if err != nil {
		return "", err
	}
	if !utf8.ValidString(out) || strings.IndexFunc(out, unicode.IsControl) >= 0 {
		return "", fmt.Errorf("a control character")
	}
	return out, nil
}

// mailbox is the shape of an address scro shows and the gate matches.
var mailbox = regexp.MustCompile(`^[A-Za-z0-9.!#$%&'*+/=?^_{|}~` + "`" + `-]{1,64}@[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$`)

// addresses parses the value of the address header name.
func addresses(name, value string) ([]Address, error) {
	out := []Address{}
	if strings.TrimSpace(value) == "" {
		return out, nil
	}
	bad := refused("an address in the %s header does not parse; write each as local@domain or Name <local@domain>, separated by commas", name)
	list, err := (&mail.AddressParser{WordDecoder: &words}).ParseList(strings.TrimSpace(value))
	if err != nil {
		return nil, bad
	}
	for _, a := range list {
		if !mailbox.MatchString(a.Address) || strings.Contains(a.Address, "=?") {
			return nil, bad
		}
		// A name a reader that decodes before it splits would take for an
		// address of its own.
		if !utf8.ValidString(a.Name) || strings.IndexFunc(a.Name, unicode.IsControl) >= 0 || strings.ContainsAny(a.Name, "<>") ||
			strings.Contains(a.Name, "@") && strings.ContainsAny(a.Name, ",;") {
			return nil, refused("a name in the %s header reads as a list of addresses; send a plain name", name)
		}
		out = append(out, Address{a.Name, a.Address})
	}
	return out, nil
}

// place is where a part stands in a multipart/alternative, whose versions
// each stand for the whole message: a mail client shows the one it likes best.
type place struct {
	// within: the part is in a version. body: it is the version's body.
	within, body bool
}

// version refuses a part of a version of the message that a mail client may
// show and the preview does not.
func (at place) version(mt, disposition string) error {
	text := mt == "text/plain" || mt == "text/html"
	if at.body && (!text || disposition == "attachment") ||
		at.within && !text && disposition != "attachment" && (strings.HasPrefix(mt, "text/") || mt == "application/xhtml+xml") {
		return refused("a multipart/alternative holds a %s version, which a mail client may show and the person does not see; keep text/plain and text/html there, and send anything else, such as a calendar invitation, as an attachment in multipart/mixed", quoted(mt))
	}
	return nil
}

// link adds the host of link to the message's.
func (p *parsed) link(link string) error {
	host, err := linkHost(link)
	if err == nil && host != "" {
		p.msg.LinkHosts = append(p.msg.LinkHosts, host)
	}
	return err
}

// part reads one entity: a multipart's parts, an inline text, or an
// attachment.
func (p *parsed) part(h header, body []byte, depth int, at place) error {
	if p.parts++; p.parts > maxMIMEParts || depth > maxMIMEDepth {
		return refused("the message has more than %d parts or nests them deeper than %d levels; send a simpler message", maxMIMEParts, maxMIMEDepth)
	}
	if err := h.structure(); err != nil {
		return err
	}
	// Relative links in the entity start from these (RFC 2557 §4.2).
	for _, base := range []string{"content-base", "content-location"} {
		if err := p.link(h.get(base)); err != nil {
			return err
		}
	}
	mt, params := "text/plain", map[string]string{}
	if ct := h.get("content-type"); strings.TrimSpace(ct) != "" {
		var err error
		if mt, params, err = mediaType("Content-Type", ct); err != nil {
			return err
		}
		if !strings.Contains(mt, "/") {
			return refused("a Content-Type in the message does not parse; send type/subtype with quoted parameters")
		}
	}
	encoding := strings.ToLower(strings.TrimSpace(h.get("content-transfer-encoding")))
	identity := slices.Contains([]string{"", "7bit", "8bit", "binary"}, encoding)
	if strings.HasPrefix(mt, "multipart/") {
		if !identity || params["boundary"] == "" {
			return refused("a multipart part of the message has no boundary or has a Content-Transfer-Encoding; send a complete MIME message")
		}
		parts, err := splitParts(body, params["boundary"])
		if err != nil {
			return err
		}
		p.print = append(p.print, []any{"multipart", mt, printable(params), len(parts)})
		for i, b := range parts {
			ph, content, err := splitPart(b)
			if err != nil {
				return err
			}
			// A part of a digest is a message when it names no type (RFC 2046
			// §5.1.5).
			if mt == "multipart/digest" && ph.get("content-type") == "" {
				return refused("a part of a multipart/digest names no Content-Type; send message/rfc822 there")
			}
			inner := place{within: at.within, body: at.body && i == 0}
			if mt == "multipart/alternative" {
				inner = place{within: true, body: true}
			}
			if err := p.part(ph, content, depth+1, inner); err != nil {
				return err
			}
		}
		return nil
	}
	content := body
	switch {
	case identity:
	case encoding == "quoted-printable":
		var err error
		if content, err = io.ReadAll(quotedprintable.NewReader(bytes.NewReader(body))); err != nil {
			return refused("a quoted-printable part of the message does not decode; encode it again")
		}
	case encoding == "base64":
		content = make([]byte, base64.StdEncoding.DecodedLen(len(body)))
		// Decode skips CR and LF; a space or a tab at a line's end is no data.
		n, err := base64.StdEncoding.Decode(content, bytes.TrimSpace(body))
		if err != nil {
			return refused("a base64 part of the message does not decode; encode it again")
		}
		content = content[:n]
	default:
		return refused("a part of the message has the Content-Transfer-Encoding %s, which scro does not read; use base64 or quoted-printable", quoted(encoding))
	}
	sum := sha256.Sum256(content)
	digest := hex.EncodeToString(sum[:])
	disposition, dparams := "", map[string]string{}
	if cd := h.get("content-disposition"); strings.TrimSpace(cd) != "" {
		var err error
		if disposition, dparams, err = mediaType("Content-Disposition", cd); err != nil {
			return err
		}
		if disposition != "attachment" && disposition != "inline" {
			return refused("a part of the message has the Content-Disposition %s; send attachment or inline", quoted(disposition))
		}
	}
	name, err := fileName(dparams, params)
	if err != nil {
		return err
	}
	if mt == "message/external-body" || mt == "message/partial" {
		return refused("a part of the message is %s, whose content is not in the message; attach the content itself", mt)
	}
	if err := at.version(mt, disposition); err != nil {
		return err
	}
	p.print = append(p.print, []any{"part", mt, printable(params), disposition, name, digest})
	shown := disposition != "attachment" && (mt == "text/plain" || mt == "text/html")
	// A mail client shows a text part with a name in the message, and lists it
	// too.
	if !shown || name != "" {
		p.msg.Attachments = append(p.msg.Attachments, Attachment{Name: name, Type: mt, Bytes: int64(len(content)), SHA256: digest})
	}
	if !shown {
		return nil
	}
	s, err := charset(params["charset"], content)
	if err != nil {
		return refused("a text part of the message has the charset %s, which scro does not read; send it in UTF-8", quoted(params["charset"]))
	}
	if mt == "text/plain" {
		p.text = join(p.text, normalize(s))
		return nil
	}
	visible, hosts, err := visibleText(s)
	if err != nil {
		return err
	}
	if p.html != nil {
		visible = join(*p.html, visible)
	}
	p.html = &visible
	p.msg.LinkHosts = append(p.msg.LinkHosts, hosts...)
	return nil
}

// splitPart splits a part of a multipart, which may have no header: its
// content then starts with the empty line that ends one.
func splitPart(b []byte) (header, []byte, error) {
	if len(b) == 0 {
		return nil, nil, nil
	}
	if !bytes.Contains(b, []byte("\n")) || !bytes.Contains(b, []byte("\n\n")) && !bytes.Contains(b, []byte("\n\r\n")) &&
		b[0] != '\n' && !bytes.HasPrefix(b, []byte("\r\n")) {
		// A part that is all header has no content.
		b = append(slices.Clone(b), lineEnd(b)+lineEnd(b)...)
	}
	return splitHeader(b)
}

func lineEnd(b []byte) string {
	if bytes.Contains(b, []byte("\r\n")) || !bytes.Contains(b, []byte("\n")) {
		return "\r\n"
	}
	return "\n"
}

// printable is a Content-Type's parameters for the fingerprint, sorted,
// without the boundary.
func printable(params map[string]string) []string {
	out := []string{}
	for k, v := range params {
		if k != "boundary" {
			out = append(out, k+"="+v)
		}
	}
	slices.Sort(out)
	return out
}

func join(a, b string) string {
	if a == "" {
		return b
	}
	return a + "\n\n" + b
}

func normalize(s string) string { return strings.ReplaceAll(s, "\r\n", "\n") }

// windows1252 is what windows-1252 puts at 0x80 to 0x9f; 0 for none.
var windows1252 = [32]rune{0x20ac, 0, 0x201a, 0x0192, 0x201e, 0x2026, 0x2020, 0x2021, 0x02c6, 0x2030, 0x0160, 0x2039, 0x0152, 0, 0x017d, 0,
	0, 0x2018, 0x2019, 0x201c, 0x201d, 0x2022, 0x2013, 0x2014, 0x02dc, 0x2122, 0x0161, 0x203a, 0x0153, 0, 0x017e, 0x0178}

// charset decodes b from the charset name into UTF-8. Text that names no
// charset, or US-ASCII, is read as UTF-8, as mail clients do, and as
// windows-1252 where it is none.
func charset(name string, b []byte) (string, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "utf-8", "utf8":
		return strings.ToValidUTF8(string(b), "\ufffd"), nil
	case "", "us-ascii", "ascii":
		if utf8.Valid(b) {
			return string(b), nil
		}
	case "iso-8859-1", "latin1", "windows-1252", "cp1252":
	default:
		return "", fmt.Errorf("charset %q", name)
	}
	// Mail clients read ISO-8859-1 as windows-1252 (WHATWG Encoding §4.2).
	var out strings.Builder
	for _, c := range b {
		r := rune(c)
		if c >= 0x80 && c < 0xa0 {
			if r = windows1252[c-0x80]; r == 0 {
				r = utf8.RuneError
			}
		}
		out.WriteRune(r)
	}
	return out.String(), nil
}
