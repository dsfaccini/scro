package gate

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/dsfaccini/scro/proxy/internal/sigv4"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

const (
	// maxAWSDenyBytes bounds an AWS deny body.
	maxAWSDenyBytes = 64 << 10
	// maxAWSDenyMessage bounds an AWS deny message, in code points once decoded.
	maxAWSDenyMessage = 4096
	// awsApprovalPending is the code of the AWS gate's ask refusal, the same
	// on every protocol.
	awsApprovalPending = "ScroApprovalPending"
)

// checkAWSDeny accepts a deny for a call on the sigv4 host table only in its
// protocol's byte template (docs/formats.md "Deny shapes", AWS): status 400 to
// 499 but 429, which botocore retries; the protocol's content type; one of its
// two codes; the row's xmlns and the call's own request id in XML; and a
// message of 1 to 4096 code points with no control character but LF, at most
// 64 KiB of valid UTF-8 in all. Any other deny, a 200 among them, is invalid.
func checkAWSDeny(row sigv4.Row, requestID string, d Decision) error {
	if d.Status < 400 || d.Status > 499 || d.Status == 429 {
		return fmt.Errorf("AWS deny status %d is not 400 to 499 but 429", d.Status)
	}
	if len(d.Body) > maxAWSDenyBytes || !utf8.Valid(d.Body) {
		return errors.New("AWS deny body is over 64 KiB or not valid UTF-8")
	}
	body := string(d.Body)
	var want, msg string
	var ok bool
	switch row.Protocol {
	case sigv4.ProtocolQuery:
		want = "text/xml"
		msg, ok = xmlTemplate(body,
			`<ErrorResponse xmlns="`+row.XMLNamespace+`"><Error><Type>Sender</Type><Code>`,
			`</Message></Error><RequestId>`+requestID+`</RequestId></ErrorResponse>`, "AccessDenied")
	case sigv4.ProtocolEC2:
		want = "text/xml"
		msg, ok = xmlTemplate(body,
			`<Response><Errors><Error><Code>`,
			`</Message></Error></Errors><RequestID>`+requestID+`</RequestID></Response>`, "AccessDenied")
	case sigv4.ProtocolRestXML:
		want = "application/xml"
		msg, ok = xmlTemplate(body, `<Error><Code>`, `</Message><RequestId>`+requestID+`</RequestId></Error>`, "AccessDenied")
	case sigv4.ProtocolJSON, sigv4.ProtocolRestJSON:
		want = "application/json"
		if row.Protocol == sigv4.ProtocolJSON {
			want = "application/x-amz-json-" + row.JSONVersion
		}
		msg, ok = jsonTemplate(d.Body, "AccessDeniedException")
	default:
		return errors.New("AWS deny for a row with no protocol")
	}
	if d.ContentType != want {
		return fmt.Errorf("AWS deny content_type is not %s", want)
	}
	if !ok {
		return fmt.Errorf("AWS deny body is not the %s error template", row.Protocol)
	}
	return checkAWSMessage(msg)
}

// xmlTemplate matches body against prefix, a code that is denyCode or
// awsApprovalPending, "</Code><Message>", the message and suffix, and returns
// the message decoded. The message is text with &, < and > written as &amp;,
// &lt; and &gt;: no raw < or >, and no other entity.
func xmlTemplate(body, prefix, suffix, denyCode string) (string, bool) {
	rest, ok := strings.CutPrefix(body, prefix)
	if !ok {
		return "", false
	}
	for _, code := range []string{denyCode, awsApprovalPending} {
		if text, ok := strings.CutPrefix(rest, code+"</Code><Message>"); ok {
			if text, ok = strings.CutSuffix(text, suffix); ok {
				return xmlDecode(text)
			}
		}
	}
	return "", false
}

// xmlDecode decodes the three entities of the AWS deny message.
func xmlDecode(text string) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(text); i++ {
		switch c := text[i]; c {
		case '<', '>':
			return "", false
		case '&':
			matched := false
			for _, e := range [...]struct{ entity, char string }{{"&amp;", "&"}, {"&lt;", "<"}, {"&gt;", ">"}} {
				if strings.HasPrefix(text[i:], e.entity) {
					b.WriteString(e.char)
					i += len(e.entity) - 1
					matched = true
					break
				}
			}
			if !matched {
				return "", false
			}
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), true
}

// jsonTemplate accepts a strict JSON object whose only members are the
// strings __type, denyCode or awsApprovalPending, and message, and returns the
// message.
func jsonTemplate(body []byte, denyCode string) (string, bool) {
	if _, err := webauthn.CanonicalObject(body); err != nil {
		return "", false
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(body, &obj); err != nil || len(obj) != 2 {
		return "", false
	}
	code, ok1 := jsonString(obj["__type"])
	msg, ok2 := jsonString(obj["message"])
	if !ok1 || !ok2 || code != denyCode && code != awsApprovalPending {
		return "", false
	}
	return msg, true
}

func jsonString(raw json.RawMessage) (string, bool) {
	var s string
	if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &s) != nil {
		return "", false
	}
	return s, true
}

// checkAWSMessage bounds a decoded message: 1 to 4096 code points, no control
// character (Unicode Cc: C0, DEL and C1) but LF.
func checkAWSMessage(msg string) error {
	n := utf8.RuneCountInString(msg)
	if n < 1 || n > maxAWSDenyMessage {
		return fmt.Errorf("AWS deny message is %d code points, not 1 to %d", n, maxAWSDenyMessage)
	}
	for _, r := range msg {
		if r != '\n' && unicode.IsControl(r) {
			return errors.New("AWS deny message holds a control character")
		}
	}
	return nil
}
