// Package slack is what the proxy process knows of Slack: its two hosts, the
// Web API's error shape every refusal and every deny of the gate slack takes,
// the form of a stored token, and the closed list of the gate's lookups. Pure.
package slack

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

const (
	// APIHost serves the Web API at /api/{method}.
	APIHost = "slack.com"
	// FilesHost serves file downloads under /files-pri and takes uploads
	// under /upload/v1.
	FilesHost = "files.slack.com"
)

// Gate is the gate id of the gate slack, which every Slack preset carries.
const Gate = "slack"

// IsHost reports whether host, a canonical host name without port, is one of
// the gate slack's hosts.
func IsHost(host string) bool {
	return host == APIHost || host == FilesHost
}

const (
	// CodeDenied is the error of every scro refusal and deny but an ask
	// refusal.
	CodeDenied = "scro_denied"
	// CodeApprovalPending is the error of an ask refusal, whose message names
	// the approval.
	CodeApprovalPending = "scro_approval_pending"
	// MessagePrefix starts the one message of the error body: the Node SDK
	// logs a response_metadata message as an error only with it.
	MessagePrefix = "[ERROR] "
)

// ResponseMetadata holds the messages of a Web API answer.
type ResponseMetadata struct {
	Messages []string `json:"messages"`
}

// ErrorBody is the Web API's error answer: {"ok": false, "error": code,
// "response_metadata": {"messages": ["[ERROR] " + message]}}. HTML characters
// stay raw.
func ErrorBody(code, message string) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(struct {
		OK       bool             `json:"ok"`
		Error    string           `json:"error"`
		Metadata ResponseMetadata `json:"response_metadata"`
	}{false, code, ResponseMetadata{[]string{MessagePrefix + message}}}); err != nil {
		return nil
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

// RefusalBody is a proxy process refusal with status and message on host: its
// status and body. On APIHost it answers 200, as Slack answers its own
// errors: the Node SDK drops the body of any other status. FilesHost answers
// a file, so there a refusal keeps its status and no client saves it as one.
func RefusalBody(host string, status int, message string) (int, []byte) {
	if host == APIHost {
		status = http.StatusOK
	}
	return status, ErrorBody(CodeDenied, message)
}

// Kind is what a Slack token is.
type Kind int

const (
	// KindAny: a bot or a user token.
	KindAny Kind = iota
	// KindBot: a bot token, xoxb-.
	KindBot
	// KindUser: a user token, xoxp-.
	KindUser
)

const (
	botPrefix  = "xoxb-"
	userPrefix = "xoxp-"
	// rotatingPrefix starts a token, and a refresh token, of an app with
	// token rotation on.
	rotatingPrefix = "xoxe"
)

const (
	// BotPlaceholder starts the placeholder of a credential of the preset
	// slack, and UserPlaceholder one of the preset slack-user. The two presets
	// share their rules and injections, so the placeholder says which of them
	// a credential is of (KindOfPlaceholder).
	BotPlaceholder  = botPrefix + "scro"
	UserPlaceholder = userPrefix + "scro"
)

// KindOfPlaceholder is the kind of token a credential with this placeholder
// holds; KindAny when the placeholder starts as neither preset's.
func KindOfPlaceholder(placeholder string) Kind {
	switch {
	case strings.HasPrefix(placeholder, BotPlaceholder):
		return KindBot
	case strings.HasPrefix(placeholder, UserPlaceholder):
		return KindUser
	}
	return KindAny
}

// Name is what a message calls a token of kind k.
func (k Kind) Name() string {
	switch k {
	case KindBot:
		return "a Slack bot token"
	case KindUser:
		return "a Slack user token"
	}
	return "a Slack bot or user token"
}

var (
	// ErrRotating is why CheckToken refuses a token of an app with token
	// rotation on.
	ErrRotating = errors.New("a rotating token expires after 12 hours; use an app with token rotation off")
	// ErrPlaceholder is why CheckToken refuses a Slack credential's
	// placeholder.
	ErrPlaceholder = errors.New("this is a placeholder of scro, not the token")
	// ErrBot, ErrUser and ErrToken are why CheckToken refuses any other secret.
	ErrBot   = errors.New("a bot token starts with xoxb-")
	ErrUser  = errors.New("a user token starts with xoxp-")
	ErrToken = errors.New("a bot token starts with xoxb-, a user token with xoxp-")
	// ErrSpace is why CheckToken refuses a token with a space or a control
	// character in it.
	ErrSpace = errors.New("a Slack token holds no space")
)

// CheckToken checks a stored secret against the kind of token its credential
// holds.
func CheckToken(secret []byte, kind Kind) error {
	s := string(secret)
	bot, user := strings.HasPrefix(s, botPrefix), strings.HasPrefix(s, userPrefix)
	switch {
	case strings.HasPrefix(s, rotatingPrefix):
		return ErrRotating
	case KindOfPlaceholder(s) != KindAny:
		return ErrPlaceholder
	case kind == KindBot && !bot:
		return ErrBot
	case kind == KindUser && !user:
		return ErrUser
	case !bot && !user:
		return ErrToken
	case strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r >= 0x7f }):
		return ErrSpace
	}
	return nil
}

// lookups are the gate's read-through fetches: the escaped path of each and
// what its raw query must be (docs/seam.md §2).
var lookups = map[string]*regexp.Regexp{
	"/api/auth.test":          regexp.MustCompile(`^$`),
	"/api/team.info":          regexp.MustCompile(`^$`),
	"/api/conversations.info": regexp.MustCompile(`^channel=[CDG][A-Z0-9]{8,}&include_num_members=true$`),
	"/api/users.info":         regexp.MustCompile(`^user=[UW][A-Z0-9]{8,}$`),
	"/api/files.info":         regexp.MustCompile(`^file=F[A-Z0-9]{8,}$`),
}

// IsLookup reports whether a GET of u is one of the gate's lookups, byte for
// byte.
func IsLookup(u *url.URL) bool {
	q, ok := lookups[u.EscapedPath()]
	return ok && u.Host == APIHost && !u.ForceQuery && q.MatchString(u.RawQuery)
}
