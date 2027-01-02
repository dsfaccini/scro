package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/intake"
	"github.com/dsfaccini/scro/proxy/internal/keybox"
	"github.com/dsfaccini/scro/proxy/internal/sshbroker"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
)

// SSHBroker signs SSH logins on ssh.scro.agent. *sshbroker.Broker implements it.
type SSHBroker interface {
	Identities(c sshbroker.Caller) ([]sshbroker.Identity, error)
	Targets(c sshbroker.Caller) ([]store.SSHTargetSummary, error)
	DialCheck(ctx context.Context, c sshbroker.Caller, r sshbroker.DialRequest) error
	Sign(ctx context.Context, c sshbroker.Caller, r sshbroker.SignRequest) ([]byte, error)
}

// SSHOffers holds the SSH keys and targets a machine proposes until the
// person answers them on the vault page. *admin.Handler implements it.
type SSHOffers interface {
	OfferSSHKey(r keybox.SSHKeyRequest, sender keybox.Sender) (keybox.SSHOfferReply, error)
	SSHKeyOfferResult(id, tokenID string) (keybox.SSHOfferReply, error)
	OfferSSHTarget(t store.SSHTarget, sender keybox.Sender) (keybox.SSHOfferReply, error)
	SSHTargetOfferResult(id, tokenID string) (keybox.SSHOfferReply, error)
}

const (
	sshIdentitiesPath = "/v1/identities"
	sshTargetsPath    = "/v1/targets"
	sshSignPath       = "/v1/sign"
	sshDialCheckPath  = "/v1/dial-check"

	// maxSSHSignBody bounds a sign request: a public key, the login, and the
	// host keys and signatures of each hop, in base64.
	maxSSHSignBody = 192 << 10
	maxSSHDialBody = 1 << 10

	sshBrokerOff = "the SSH broker is off on this proxy process (SCRO_PROXY_SSH_BROKER=off)"

	// blindSSHRefusal answers a CONNECT that would carry SSH past scro.
	blindSSHRefusal = "scro: SSH does not go through scro's tunnel; run scro setup ssh once, then use ssh as usual"
)

// sshRefusalBody is how ssh.scro.agent refuses.
type sshRefusalBody struct {
	Error       string `json:"error"`
	Message     string `json:"message"`
	ApprovalID  string `json:"approval_id,omitempty"`
	ApprovalURL string `json:"approval_url,omitempty"`
}

func writeSSHJSON(bw *bufio.Writer, req *http.Request, status int, v any, closeConn bool) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	body := append(b, '\n')
	h := http.Header{
		"Content-Type":  {"application/json"},
		"Cache-Control": {"no-store"},
	}
	if status == http.StatusTooManyRequests {
		h.Set("Retry-After", "5")
	}
	resp := &http.Response{
		StatusCode: status, ProtoMajor: 1, ProtoMinor: 1, Header: h, Request: req,
		Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body)), Close: closeConn,
	}
	if req != nil && req.Method == http.MethodHead {
		resp.Body = http.NoBody
	}
	return resp.Write(bw)
}

// serveSSH serves one request on ssh.scro.agent. Like the other terminated
// routes it runs only while the vault is unlocked.
func (p *Proxy) serveSSH(ctx context.Context, bw *bufio.Writer, req *http.Request, s *session, tok store.Token, l requestLog) bool {
	refuse := func(err error) bool {
		r, ok := errors.AsType[*sshbroker.Refusal](err)
		if !ok {
			p.log.Error("ssh route failed", "path", req.RequestURI, "err", err)
			r = &sshbroker.Refusal{Status: http.StatusInternalServerError, Code: "internal", Message: "the SSH route failed; see the proxy process log"}
		}
		p.logRequest(l, "ssh", r.Status, r.Code)
		_ = writeSSHJSON(bw, req, r.Status, sshRefusalBody{r.Code, "scro: " + r.Message, r.ApprovalID, r.ApprovalURL}, true)
		return false
	}
	refusal := func(status int, code, message string) bool {
		return refuse(&sshbroker.Refusal{Status: status, Code: code, Message: message})
	}
	if p.cfg.SSHBroker == nil {
		return refusal(http.StatusServiceUnavailable, "ssh_broker_disabled", sshBrokerOff)
	}
	if f := p.blockFault(s, tok); f != nil {
		return p.rejectFault(bw, req, s, *f, &l)
	}
	route, ok := map[string]keyRoute{
		sshIdentitiesPath: {http.MethodGet, 0},
		sshTargetsPath:    {http.MethodGet, 0},
		sshSignPath:       {http.MethodPost, maxSSHSignBody},
		sshDialCheckPath:  {http.MethodPost, maxSSHDialBody},
	}[req.RequestURI]
	if !ok {
		return refusal(http.StatusNotFound, "not_found", "ssh.scro.agent serves GET /v1/identities and /v1/targets, and POST /v1/sign and /v1/dial-check")
	}
	if req.Method != route.method {
		return refusal(http.StatusMethodNotAllowed, "method_not_allowed", "this route takes "+route.method)
	}
	var body []byte
	if route.limit > 0 {
		var err error
		if body, err = p.readIntakeBody(bw, req, route.limit); err != nil {
			return refusal(http.StatusBadRequest, "bad_request", "the body is unreadable or too large")
		}
		if tok, err = p.verifiedToken(s); err != nil {
			return p.refuseToken(bw, req, s, err, l)
		}
		if f := p.blockFault(s, tok); f != nil {
			return p.rejectFault(bw, req, s, *f, &l)
		}
	}
	caller := sshbroker.Caller{
		AgentID: tok.CanonicalAgentID(), TokenID: tok.ID, InstanceID: s.instanceID, DisplayHint: s.displayHint, AgentAddr: s.agentAddr(),
		Ancestors:         slices.Clone(s.ancestorInstances),
		AllowedCreds:      slices.Clone(effectiveToken(tok, s.allowedCredIDs).Credentials),
		CheckStillAllowed: func(credID string) error { return p.checkPGStillAllowed(s, credID) },
	}
	answer := func(v any) bool {
		p.logRequest(l, "ssh", http.StatusOK, "")
		keep := !req.Close && req.ProtoAtLeast(1, 1)
		return writeSSHJSON(bw, req, http.StatusOK, v, !keep) == nil && keep
	}
	badBody := func() bool {
		return refusal(http.StatusBadRequest, "bad_request", "the body must be strict JSON with exactly this route's members")
	}
	switch req.RequestURI {
	case sshIdentitiesPath:
		ids, err := p.cfg.SSHBroker.Identities(caller)
		if err != nil {
			return refuse(err)
		}
		return answer(struct {
			Identities []sshbroker.Identity `json:"identities"`
		}{ids})
	case sshTargetsPath:
		targets, err := p.cfg.SSHBroker.Targets(caller)
		if err != nil {
			return refuse(err)
		}
		return answer(struct {
			Targets []store.SSHTargetSummary `json:"targets"`
		}{targets})
	case sshDialCheckPath:
		var in sshbroker.DialRequest
		if err := intake.DecodeStrict(body, &in); err != nil {
			return badBody()
		}
		if err := p.cfg.SSHBroker.DialCheck(ctx, caller, in); err != nil {
			return refuse(err)
		}
		return answer(struct {
			OK         bool  `json:"ok"`
			LeaseTTLMs int64 `json:"lease_ttl_ms"`
		}{true, sshbroker.LeaseTTL.Milliseconds()})
	default:
		var in sshbroker.SignRequest
		if err := intake.DecodeStrict(body, &in); err != nil {
			return badBody()
		}
		// An approval is good for this login alone, so it ends with its client.
		ctx := s.watch.start(ctx)
		signature, err := p.cfg.SSHBroker.Sign(ctx, caller, in)
		if clientGone(ctx) {
			p.logRequest(l, "abandoned", 0, errClientGone.Error())
			return false
		}
		if err != nil {
			return refuse(err)
		}
		return answer(struct {
			Signature []byte `json:"signature_b64"`
		}{signature})
	}
}

// checkSSHOffer checks an import's offer: what the vault page shows beside
// the key, and nothing that belongs to a key HTTP requests carry.
func checkSSHOffer(in offerBody) ([]string, string) {
	c := in.customFields
	if in.Gate != store.SSHGate {
		return nil, "an SSH key's gate is ssh"
	}
	if len(c.Hosts)+len(c.Ask)+len(c.Deny)+len(c.Inject)+len(c.Env)+len(c.Fields)+len(in.Allow)+len(in.DropDeny)+len(in.Regions) > 0 || in.GoogleRoot != nil || in.AzureRoot != nil {
		return nil, "an SSH key takes no rules, injections, placeholder names, fields, regions or roots"
	}
	return checkCustomOffer(in)
}

// serveSSHOffers serves the routes where a machine proposes an SSH key or an
// SSH target, and reads what became of it.
func (p *Proxy) serveSSHOffers(path string, body []byte, s *session, sender keybox.Sender, answer func(int, any) bool, refuse func(intakeRefusal, string) bool) bool {
	if s.ephemeral || s.isSubsession {
		return refuse(intakeRefusal{http.StatusForbidden, "forbidden", "SSH offers require a primary machine token"}, "")
	}
	if p.cfg.SSHOffers == nil {
		return refuse(intakeRefusal{http.StatusServiceUnavailable, "ssh_broker_disabled", sshBrokerOff}, "")
	}
	var (
		reply    keybox.SSHOfferReply
		err      error
		fragment string
	)
	switch path {
	case sshKeyOffersPath:
		var in keybox.SSHKeyRequest
		if err := intake.DecodeStrict(body, &in); err != nil {
			return refuse(keysBadBody, "")
		}
		fragment = "/#ssh-key="
		reply, err = p.cfg.SSHOffers.OfferSSHKey(in, sender)
	case sshTargetOffersPath:
		var in store.SSHTarget
		if err := intake.DecodeStrict(body, &in); err != nil {
			return refuse(keysBadBody, err.Error())
		}
		fragment = "/#ssh-target="
		reply, err = p.cfg.SSHOffers.OfferSSHTarget(in, sender)
	default:
		var in struct {
			OfferID string `json:"offer_id"`
		}
		if err := intake.DecodeStrict(body, &in); err != nil {
			return refuse(keysBadBody, "")
		}
		if path == sshKeyOfferResultPath {
			reply, err = p.cfg.SSHOffers.SSHKeyOfferResult(in.OfferID, sender.TokenID)
		} else {
			reply, err = p.cfg.SSHOffers.SSHTargetOfferResult(in.OfferID, sender.TokenID)
		}
	}
	switch {
	case errors.Is(err, vault.ErrLocked):
		return refuse(keysLocked, "")
	case errors.Is(err, keybox.ErrSSHBrokerDisabled):
		return refuse(intakeRefusal{http.StatusServiceUnavailable, "ssh_broker_disabled", sshBrokerOff}, "")
	case errors.Is(err, keybox.ErrNoSSHOffer):
		return refuse(intakeRefusal{http.StatusNotFound, "not_found", err.Error()}, "")
	case errors.Is(err, keybox.ErrSSHOffersFull):
		return refuse(intakeRefusal{http.StatusConflict, "offers_full", err.Error()}, "")
	case err != nil:
		return refuse(intakeRefusal{http.StatusConflict, "ssh_offer_refused", err.Error()}, "")
	}
	if fragment != "" && p.cfg.VaultOrigin != "" {
		reply.ReviewURL = strings.TrimRight(p.cfg.VaultOrigin, "/") + fragment + reply.OfferID
	}
	return answer(http.StatusOK, reply)
}

// blocksBlindSSH reports whether tok's blind tunnels refuse SSH: on every
// machine with SCRO_PROXY_BLOCK_BLIND_SSH=on, and always on one that holds an
// SSH key, whose logins scro gates.
func (p *Proxy) blocksBlindSSH(tok store.Token) bool {
	if p.cfg.BlockBlindSSH {
		return true
	}
	return p.cfg.SSHBroker != nil && slices.ContainsFunc(p.cfg.Credentials.Credentials(), func(c store.Credential) bool {
		return c.SSH != nil && tok.MayUse(c.ID)
	})
}

var errBlindSSH = errors.New("ssh through a blind tunnel is refused")

// maxSSHPrelude bounds what an SSH server may send before its version string
// (RFC 4253 section 4.2) that noSSHConn still recognizes.
const maxSSHPrelude = 8 << 10

// noSSHConn is the upstream of a blind tunnel that refuses SSH on any port:
// it ends the tunnel at the version string either side opens with.
type noSSHConn struct {
	net.Conn
	// fromServer and fromClient hold each side's opening until it is known
	// not to be SSH. Read and Write run on their own goroutines and each
	// touches its own.
	fromServer, fromClient sshSniffer
}

// sshSniffer looks for a line that starts with SSH- in what one side opens with.
type sshSniffer struct {
	done  bool
	line  []byte
	total int
}

// sawSSH takes the next bytes and reports whether a line in them opens SSH.
func (s *sshSniffer) sawSSH(b []byte) bool {
	for _, c := range b {
		if s.done {
			return false
		}
		if s.total++; s.total > maxSSHPrelude {
			s.done = true
			return false
		}
		if c == '\n' {
			s.line = s.line[:0]
			continue
		}
		if len(s.line) < 4 {
			if s.line = append(s.line, c); bytes.Equal(s.line, []byte("SSH-")) {
				return true
			}
		}
	}
	return false
}

func (c *noSSHConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if c.fromServer.sawSSH(b[:n]) {
		c.end()
		return 0, errBlindSSH
	}
	return n, err
}

func (c *noSSHConn) Write(b []byte) (int, error) {
	if c.fromClient.sawSSH(b) {
		c.end()
		return 0, errBlindSSH
	}
	return c.Conn.Write(b)
}

func (c *noSSHConn) end() {
	_ = c.SetDeadline(time.Now())
	_ = c.Conn.Close()
}
