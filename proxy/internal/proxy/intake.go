package proxy

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/dsfaccini/scro/proxy/internal/intake"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// Intakes serves the intake to scro import on the agent host
// (docs/intake.md §3); *intake.Box implements it.
type Intakes interface {
	Key(code string) (intake.Key, error)
	Upload(code string, u intake.Upload) error
	Result(code string) (intake.Result, error)
}

// intakePrefix is the agent host's path prefix the proxy process serves
// itself; nothing under it reaches the gate process.
const intakePrefix = "/v1/intake/"

const (
	// maxIntakeCodeBody bounds a key or result body, {code}.
	maxIntakeCodeBody = 1 << 10
	// maxIntakeUploadBody bounds an upload body: a 64 KiB ciphertext is
	// 87 382 characters of base64url, plus enc and the code.
	maxIntakeUploadBody = 96 << 10
)

// intakeRoutes are the intake routes and each one's body bound.
var intakeRoutes = map[string]int64{
	intakePrefix + "key":    maxIntakeCodeBody,
	intakePrefix + "upload": maxIntakeUploadBody,
	intakePrefix + "result": maxIntakeCodeBody,
}

// isIntakePath reports whether a request-target is under the intake prefix,
// query or not.
func isIntakePath(target string) bool {
	return strings.HasPrefix(target, intakePrefix)
}

// intakeRefusal is a refusal of the intake routes, {error, message}. Its
// message never holds the code, a key, a ciphertext or any other request data.
type intakeRefusal struct {
	status  int
	code    string
	message string
}

var (
	intakeQuery     = intakeRefusal{http.StatusBadRequest, "bad_request", "the intake routes take no query string; send the code in the body"}
	intakeNoRoute   = intakeRefusal{http.StatusNotFound, "not_found", "the agent host serves POST /v1/intake/key, /v1/intake/upload and /v1/intake/result only"}
	intakeMethod    = intakeRefusal{http.StatusMethodNotAllowed, "method_not_allowed", "the intake routes take POST only"}
	intakeNone      = intakeRefusal{http.StatusNotFound, "not_found", "this proxy process serves no intake"}
	intakeBadBody   = intakeRefusal{http.StatusBadRequest, "bad_request", "the body must be strict JSON with exactly this route's members (docs/intake.md §3)"}
	intakeTooLarge  = intakeRefusal{http.StatusRequestEntityTooLarge, "too_large", "the body is over this route's bound; an upload's ciphertext is at most 64 KiB"}
	intakeWrongCode = intakeRefusal{http.StatusNotFound, "not_found", "no intake has this code; check the code on the vault page. Each wrong code counts toward five, after which the intake closes"}
	intakeUploaded  = intakeRefusal{http.StatusConflict, "already_uploaded", "this intake has its upload already; cancel the intake on the vault page, check the machine name it shows, and open a new one"}
	intakeBadEnc    = intakeRefusal{http.StatusBadRequest, "bad_request", "enc must be a 65-byte uncompressed P-256 point, base64url"}
	intakeBadSize   = intakeRefusal{http.StatusBadRequest, "bad_request", "the ciphertext must be 17 bytes to 64 KiB, base64url"}
	intakeInternal  = intakeRefusal{http.StatusInternalServerError, "internal", "the intake failed; see the proxy process log"}
)

// serveIntake serves one intake route on the agent host. It needs the
// capability token and the unlocked vault serveRequest already checked
// (proxy D58), and forwards nothing.
func (p *Proxy) serveIntake(bw *bufio.Writer, req *http.Request, s *session, tok store.Token, l requestLog) bool {
	refuse := func(r intakeRefusal, detail string) bool {
		reason := r.message
		if detail != "" {
			reason += " (" + detail + ")"
		}
		p.logRequest(l, "intake", r.status, reason)
		writeIntakeJSON(bw, req, r.status, map[string]string{"error": r.code, "message": "scro: " + r.message}, true)
		return false
	}
	if strings.Contains(req.RequestURI, "?") {
		return refuse(intakeQuery, "")
	}
	limit, ok := intakeRoutes[req.RequestURI]
	if !ok {
		return refuse(intakeNoRoute, "")
	}
	if req.Method != http.MethodPost {
		return refuse(intakeMethod, "")
	}
	if p.cfg.Intakes == nil {
		return refuse(intakeNone, "")
	}
	body, err := p.readIntakeBody(bw, req, limit)
	defer clear(body)
	if errors.Is(err, errIntakeTooLarge) {
		return refuse(intakeTooLarge, "")
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return p.reject(bw, req, s, refBodyStalled, "", &l)
	}
	if err != nil {
		return refuse(intakeBadBody, "unreadable body")
	}
	// The token may have ended while the body arrived.
	if tok, err = p.verifiedToken(s); err != nil {
		return p.refuseToken(bw, req, s, err, l)
	}
	keep := !req.Close && req.ProtoAtLeast(1, 1)
	answer := func(status int, v any) bool {
		p.logRequest(l, "intake", status, "")
		return writeIntakeJSON(bw, req, status, v, !keep) == nil && keep
	}
	fail := func(err error) bool {
		switch {
		case errors.Is(err, intake.ErrWrongCode):
			return refuse(intakeWrongCode, "")
		case errors.Is(err, intake.ErrAlreadyUploaded):
			return refuse(intakeUploaded, "")
		case errors.Is(err, intake.ErrPoint):
			return refuse(intakeBadEnc, "")
		case errors.Is(err, intake.ErrCiphertextSize):
			return refuse(intakeBadSize, "")
		}
		p.log.Error("intake route failed", "path", req.RequestURI, "err", err)
		return refuse(intakeInternal, "")
	}
	switch req.RequestURI {
	case intakePrefix + "key":
		var in struct {
			Code string `json:"code"`
		}
		if err := intake.DecodeStrict(body, &in); err != nil {
			return refuse(intakeBadBody, "")
		}
		k, err := p.cfg.Intakes.Key(in.Code)
		if err != nil {
			return fail(err)
		}
		return answer(http.StatusOK, map[string]webauthn.Base64URL{"intake_id": k.ID, "public_key": k.PublicKey})
	case intakePrefix + "upload":
		var in struct {
			Code       string             `json:"code"`
			Enc        webauthn.Base64URL `json:"enc"`
			Ciphertext webauthn.Base64URL `json:"ciphertext"`
		}
		if err := intake.DecodeStrict(body, &in); err != nil {
			return refuse(intakeBadBody, "")
		}
		err := p.cfg.Intakes.Upload(in.Code, intake.Upload{AgentID: tok.CanonicalAgentID(), AgentAddr: s.agentAddr(), Enc: in.Enc, Ciphertext: in.Ciphertext})
		if err != nil {
			return fail(err)
		}
		return answer(http.StatusAccepted, struct{}{})
	default:
		var in struct {
			Code string `json:"code"`
		}
		if err := intake.DecodeStrict(body, &in); err != nil {
			return refuse(intakeBadBody, "")
		}
		r, err := p.cfg.Intakes.Result(in.Code)
		if err != nil {
			return fail(err)
		}
		return answer(http.StatusOK, resultView(r))
	}
}

type sealedEntryView struct {
	Index        int    `json:"index"`
	CredentialID string `json:"credential_id"`
	EnvName      string `json:"env_name"`
	Placeholder  string `json:"placeholder"`
}

type resultBody struct {
	State   string            `json:"state"`
	Entries []sealedEntryView `json:"entries"`
	Setup   []string          `json:"setup"`
}

// resultView is the result route's answer: entries and setup are [] unless
// the intake is sealed.
func resultView(r intake.Result) resultBody {
	out := resultBody{State: r.State.String(), Entries: []sealedEntryView{}, Setup: []string{}}
	if r.State != intake.Sealed {
		return out
	}
	for _, e := range r.Entries {
		out.Entries = append(out.Entries, sealedEntryView{e.Index, e.CredentialID, e.EnvName, e.Placeholder})
	}
	out.Setup = append(out.Setup, r.Setup...)
	return out
}

var errIntakeTooLarge = errors.New("intake body too large")

// readIntakeBody buffers an intake body of at most limit bytes. It answers
// Expect: 100-continue first, or refuses a body its Content-Length puts over
// the bound before the client sends it. A body over the bound is drained up
// to twice the bound, so the refusal reaches the client before the close.
func (p *Proxy) readIntakeBody(bw *bufio.Writer, req *http.Request, limit int64) ([]byte, error) {
	expect := req.Header.Get("Expect") != ""
	if expect && req.ContentLength > limit {
		return nil, errIntakeTooLarge
	}
	if expect {
		if _, err := bw.WriteString("HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
			return nil, err
		}
		if err := bw.Flush(); err != nil {
			return nil, err
		}
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		clear(body)
		_, _ = io.Copy(io.Discard, io.LimitReader(req.Body, limit))
		return nil, errIntakeTooLarge
	}
	return body, nil
}

func writeIntakeJSON(bw *bufio.Writer, req *http.Request, status int, v any, closeConn bool) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return writeSimple(bw, req, status, "application/json", append(b, '\n'), closeConn)
}
