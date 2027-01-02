package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/azure"
	"github.com/dsfaccini/scro/proxy/internal/cloudflare"
	"github.com/dsfaccini/scro/proxy/internal/counters"
	"github.com/dsfaccini/scro/proxy/internal/e2b"
	"github.com/dsfaccini/scro/proxy/internal/gate"
	"github.com/dsfaccini/scro/proxy/internal/gcp"
	"github.com/dsfaccini/scro/proxy/internal/lifetimecap"
	"github.com/dsfaccini/scro/proxy/internal/mcp"
	"github.com/dsfaccini/scro/proxy/internal/mcpoauth"
	"github.com/dsfaccini/scro/proxy/internal/npm"
	"github.com/dsfaccini/scro/proxy/internal/passroute"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/railway"
	"github.com/dsfaccini/scro/proxy/internal/redact"
	routegate "github.com/dsfaccini/scro/proxy/internal/route"
	"github.com/dsfaccini/scro/proxy/internal/sigv4"
	"github.com/dsfaccini/scro/proxy/internal/sipcall"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/streamroute"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/workspace"
)

const (
	// maxHeaderBytes bounds a request line plus header block on a terminated connection.
	maxHeaderBytes = 64 << 10
	idleTimeout    = 2 * time.Minute
	// streamBodyCloseWait bounds how long a streamed request waits for the
	// upstream transport to close the request body before giving up on
	// keeping the client connection open.
	streamBodyCloseWait = 200 * time.Millisecond
	// redactorBudgetMessage explains a 503 refusal when the process-wide
	// redactor memory budget is full or cannot admit a request.
	redactorBudgetMessage = "the proxy process holds as many active secret redactors as it may at once; send the request again in a minute"
)

// serveTerminated terminates TLS with a leaf for the CONNECT host and serves
// HTTP/1.1 requests until the client or an error ends the connection.
func (p *Proxy) serveTerminated(client net.Conn, s *session) {
	leaf, err := p.cfg.CA.Leaf(s.name)
	if err != nil {
		p.log.Info("connect", "host", s.host, "agent", s.agentID, "decision", "error", "reason", "no leaf certificate for the CONNECT host")
		return
	}
	tconn := tls.Server(client, &tls.Config{
		// D53: the leaf is for the CONNECT host; a different SNI aborts the handshake.
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if hello.ServerName != "" && !strings.EqualFold(strings.TrimSuffix(hello.ServerName, "."), s.name) {
				return nil, errors.New("SNI differs from the CONNECT host")
			}
			return leaf, nil
		},
		NextProtos: []string{"http/1.1"},
		MinVersion: tls.VersionTLS12,
	})
	tconn.SetDeadline(time.Now().Add(handshakeTimeout))
	if err := tconn.Handshake(); err != nil {
		return
	}
	tconn.SetDeadline(time.Time{})
	ctx, cancel := context.WithCancel(p.closeCtx)
	defer cancel()
	in := &idleConn{conn: tconn}
	br := bufio.NewReaderSize(in, maxHeaderBytes)
	bw := bufio.NewWriter(tconn)
	s.watch = &clientWatch{conn: tconn, br: br}
	for {
		if !p.setIdle(tconn, true) {
			return
		}
		// An exchange or enroll connection serves one request under a short deadline.
		if s.route == routeExchange || s.route == routeEnroll {
			tconn.SetReadDeadline(time.Now().Add(p.exchangeReadTimeout))
		} else {
			tconn.SetReadDeadline(time.Now().Add(idleTimeout))
		}
		head, err := peekHead(br)
		p.setIdle(tconn, false)
		if s.route != routeExchange && s.route != routeEnroll {
			tconn.SetReadDeadline(time.Time{})
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			p.reject(bw, nil, s, refHeaderTooLarge, "", nil)
			bw.Flush()
			return
		}
		if err != nil {
			return
		}
		keep := false
		if hasContentLengthAndTransferEncoding(head) {
			p.reject(bw, nil, s, refLengthAndChunked, "", nil)
		} else if req, err := http.ReadRequest(br); err != nil {
			p.reject(bw, nil, s, refMalformedRequest, "", nil)
		} else {
			// An exchange or enroll connection's one deadline also covers its body.
			if s.route != routeExchange && s.route != routeEnroll {
				req.Body = idleBody{req.Body, in, p.bodyIdle}
			}
			keep = p.serveRequest(ctx, bw, req, s)
			s.watch.stop()
		}
		if bw.Flush() != nil || !keep {
			return
		}
	}
}

// peekHead returns the request line and header block, through the empty line,
// without consuming them.
func peekHead(br *bufio.Reader) ([]byte, error) {
	for {
		if n := br.Buffered(); n > 0 {
			b, _ := br.Peek(n)
			if end := headEnd(b); end >= 0 {
				return b[:end], nil
			}
			if n >= br.Size() {
				return nil, bufio.ErrBufferFull
			}
		}
		if _, err := br.Peek(br.Buffered() + 1); err != nil {
			return nil, err
		}
	}
}

// headEnd returns the offset just past the first empty line in b, or -1.
func headEnd(b []byte) int {
	start := 0
	for {
		i := bytes.IndexByte(b[start:], '\n')
		if i < 0 {
			return -1
		}
		line := bytes.TrimSuffix(b[start:start+i], []byte("\r"))
		if len(line) == 0 {
			return start + i + 1
		}
		start += i + 1
	}
}

// hasContentLengthAndTransferEncoding inspects the raw header block: net/http
// drops Content-Length when Transfer-Encoding is present, so the parsed request
// cannot show both.
func hasContentLengthAndTransferEncoding(head []byte) bool {
	lines := strings.Split(string(head), "\n")
	cl, te := false, false
	for _, line := range lines[1:] {
		name, _, ok := strings.Cut(line, ":")
		if !ok || strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "content-length":
			cl = true
		case "transfer-encoding":
			te = true
		}
	}
	return cl && te
}

// requestLog is the one log line per request. It never carries a query string,
// a header value or a body.
type requestLog struct {
	method, host, path, credential, agent string
}

func (p *Proxy) logRequest(l requestLog, decision string, status int, reason string) {
	attrs := []any{"method", l.method, "host", l.host, "path", l.path, "credential", l.credential, "agent", l.agent, "decision", decision, "status", status}
	if reason != "" {
		attrs = append(attrs, "reason", reason)
	}
	p.log.Info("request", attrs...)
}

// lockedRefusal is the refusal of a request while the vault is locked: a
// lock by a restart ("start" or "upgrade") or a window end tells the agent to
// wait and resend; a lock by the person ("passkey" or "local") tells the agent
// to stop and tell the person; any other lock asks the person to unlock
// (docs/design/upgrade-robustness.md §3.3, Q4).
func (p *Proxy) lockedRefusal() refusal {
	switch p.cfg.Vault.LockedBy() {
	case "start", "upgrade":
		return refVaultRestarted
	case "window":
		return refVaultWindowEnded
	case "passkey", "local":
		return refVaultPersonLocked
	}
	if p.cfg.Vault.Unlocked() {
		return refVaultReopened
	}
	return refVaultLocked
}

// reject writes the refusal kind (D115), logs it with detail and closes the
// connection. detail goes only to the log.
func (p *Proxy) reject(bw *bufio.Writer, req *http.Request, s *session, kind refusal, detail string, l *requestLog) bool {
	return p.rejectWith(bw, req, s, kind, kind.message(req), detail, l)
}

// rejectWith is reject with the message msg, for a refusal whose reason holds
// more than the route, such as expiredMessage.
func (p *Proxy) rejectWith(bw *bufio.Writer, req *http.Request, s *session, kind refusal, msg, detail string, l *requestLog) bool {
	if l == nil {
		l = &requestLog{host: s.host, agent: s.agentID}
	}
	if k, ok := ephemeralRefusals[kind]; ok && (s.ephemeral || s.route == routeExchange) {
		kind, msg = k, k.message(req)
	}
	spec := refusals[kind]
	reason := msg
	if detail != "" {
		reason += " (" + detail + ")"
	}
	p.logRequest(*l, spec.logAs, spec.status, reason)
	p.writeRefusal(bw, req, kind, msg, s)
	return false
}

func writeSimple(bw *bufio.Writer, req *http.Request, status int, contentType string, body []byte, closeConn bool) error {
	h := http.Header{}
	if contentType != "" {
		h.Set("Content-Type", contentType)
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

// writeUpstream relays an upstream response with hop-by-hop fields removed and
// every match from red scrubbed from header values and the body. Each body
// chunk is flushed as the scrub releases it (D141).
func writeUpstream(bw *bufio.Writer, req *http.Request, up *http.Response, red *redact.Redactor) error {
	h := scrubHeader(up.Header, red)
	// Never let an untrusted upstream forge scro-originated pending-approval headers.
	h.Del("Scro-Approval-Id")
	h.Del("Scro-Approval-Url")
	out := &http.Response{
		StatusCode: up.StatusCode, ProtoMajor: 1, ProtoMinor: 1, Request: req,
		Header: h,
		Close:  req.Close || !req.ProtoAtLeast(1, 1),
	}
	if req.Method == http.MethodHead || !bodyAllowed(up.StatusCode) {
		out.Body = http.NoBody
		if req.Method == http.MethodHead && up.ContentLength >= 0 {
			out.ContentLength = up.ContentLength
		}
	} else {
		var body io.Reader = up.Body
		if !red.Empty() {
			sr := acquireScrubReader(up.Body, red)
			defer sr.Release()
			body = sr
		}
		out.Body = io.NopCloser(flushBeforeRead{bw, body})
		out.ContentLength = -1
		if req.ProtoAtLeast(1, 1) {
			out.TransferEncoding = []string{"chunked"}
		}
	}
	return out.Write(writerOnly{bw})
}

// writerOnly hides bw's ReadFrom from Response.Write. Unchunked, as for an
// HTTP/1.0 client, Response.Write copies the body through
// bufio.Writer.ReadFrom, which reads into bw's own buffer, and
// flushBeforeRead's flush during that read would send stale buffer bytes in
// place of the body.
type writerOnly struct{ io.Writer }

// writeObject relays the 2xx answer to an object read that carries a
// Content-Encoding (C63): the head as writeUpstream sends it, with
// Content-Length kept, and the body as S3 sent it, unscrubbed. The body is
// not wrapped in flushBeforeRead: with a known length Response.Write copies it
// through bw's ReadFrom, which reads into bw's own buffer, and a flush during
// that read would corrupt it.
func writeObject(bw *bufio.Writer, req *http.Request, up *http.Response, red *redact.Redactor) error {
	h := scrubHeader(up.Header, red)
	h.Del("Scro-Approval-Id")
	h.Del("Scro-Approval-Url")
	out := &http.Response{
		StatusCode: up.StatusCode, ProtoMajor: 1, ProtoMinor: 1, Request: req,
		Header:        h,
		Close:         req.Close || !req.ProtoAtLeast(1, 1),
		Body:          up.Body,
		ContentLength: up.ContentLength,
	}
	if up.ContentLength < 0 && req.ProtoAtLeast(1, 1) {
		out.TransferEncoding = []string{"chunked"}
	}
	return out.Write(bw)
}

// flushBeforeRead flushes w before each read of r. Response.Write writes the
// head, then each chunk read from r, to w; net/http flushes after each chunk
// only for a request body. Flushing before the next read sends the head and
// every chunk before the proxy waits on upstream again.
type flushBeforeRead struct {
	w *bufio.Writer
	r io.Reader
}

func (f flushBeforeRead) Read(p []byte) (int, error) {
	if err := f.w.Flush(); err != nil {
		return 0, err
	}
	return f.r.Read(p)
}

func bodyAllowed(status int) bool {
	return status >= 200 && status != http.StatusNoContent && status != http.StatusNotModified
}

func pathOnly(target string) string {
	path, _, _ := strings.Cut(target, "?")
	return path
}

// allowedMethods are the methods a terminated connection accepts, in exact
// uppercase (D79): a method-case differential could slip past the gate.
var allowedMethods = map[string]bool{
	http.MethodGet: true, http.MethodHead: true, http.MethodPost: true, http.MethodPut: true,
	http.MethodPatch: true, http.MethodDelete: true, http.MethodOptions: true,
}

// handshakeTimeout bounds a client's TLS handshake, and reading its
// ClientHello on a blind tunnel.
var handshakeTimeout = 10 * time.Second

// upgradeResponseTimeout bounds writing the handshake and reading the HTTP
// response headers for an own-login Upgrade on an unlisted Google host.
var upgradeResponseTimeout = 30 * time.Second

// serveRequest handles one request on a terminated connection and reports
// whether the connection may serve another.
func (p *Proxy) serveRequest(ctx context.Context, bw *bufio.Writer, req *http.Request, s *session) bool {
	l := requestLog{method: req.Method, host: s.host, path: pathOnly(req.RequestURI), agent: s.agentID}
	if p.isStopping() {
		return p.reject(bw, req, s, refRestarting, "", &l)
	}
	if !allowedMethods[req.Method] {
		return p.reject(bw, req, s, refMethod, "", &l)
	}
	if !strings.HasPrefix(req.RequestURI, "/") {
		l.path = ""
		return p.reject(bw, nil, s, refTargetForm, "", &l)
	}
	if s.misnamed {
		return p.reject(bw, req, s, refServerName, "", &l)
	}
	if h, err := allowlist.CanonicalHost(undotted(req.Host)); err != nil || h != s.host {
		return p.reject(bw, req, s, refHostMismatch, "", &l)
	}
	if e := req.Header.Values("Expect"); len(e) > 1 || len(e) == 1 && !strings.EqualFold(e[0], "100-continue") {
		return p.reject(bw, req, s, refExpect, "", &l)
	}
	if s.route == routeExchange {
		return p.serveExchange(ctx, bw, req, s)
	}
	if s.route == routeEnroll {
		return p.serveEnroll(ctx, bw, req, s)
	}
	// Check decrypted auth headers for enrolled placeholder decoys BEFORE
	// carriesOwnLogin, match, byPlaceholder, single-candidate, or oneGroup
	// shortcuts and before /v1/authorize or OpenCredential. Works while locked.
	if s.route == routeCredentialed && p.checkPlaceholderDecoy(bw, req, s, &l) {
		return false
	}
	// Machine-key-authenticated forwarder canary lifecycle and report routes
	// remain reachable while the vault is locked so alerts never drop.
	if s.route == routeAgent && isForwarderCanaryPath(req.RequestURI) {
		tok, err := p.sessionToken(s, false)
		if expired, ok := errors.AsType[tokenExpiredError](err); ok {
			return p.rejectWith(bw, req, s, refTokenExpired, expiredMessage(expired.at), "", &l)
		}
		if err != nil {
			return p.reject(bw, req, s, refTokenInvalid, err.Error(), &l)
		}
		l.agent = tok.CanonicalAgentID()
		return p.serveForwarderCanary(bw, req, s, tok, l)
	}
	// Leg 1 /token on an enroll-intent or MCP OAuth host returns HTTP 503
	// (never 401) while the vault is locked so harnesses keep their OAuth state.
	// While unlocked, /token passes through verifiedToken and blockFault below.
	if (s.route == routeMCPEnroll || (s.route == routeCredentialed && s.mcpOAuth)) && pathOnly(req.RequestURI) == mcpTokenPath && !p.cfg.Vault.Unlocked() {
		tok, err := p.sessionToken(s, false)
		if expired, ok := errors.AsType[tokenExpiredError](err); ok {
			return p.rejectWith(bw, req, s, refTokenExpired, expiredMessage(expired.at), "", &l)
		}
		if err != nil {
			return p.reject(bw, req, s, refTokenInvalid, err.Error(), &l)
		}
		return p.serveMCPOAuth(ctx, bw, req, s, tok, l)
	}
	// A login of the agent machine's own on a host scro does not gate goes
	// upstream with its own headers, locked or not: it opens no credential.
	if s.route == routeCredentialed && !isUpgrade(req) && p.carriesOwnLogin(req, s.host) {
		return p.serveOwnLogin(ctx, bw, req, s, l)
	}
	// So does a public read of a package registry.
	if s.route == routeCredentialed && !isUpgrade(req) && publicRegistryRead(req, s.urlHost) {
		return p.servePublicRegistryRead(ctx, bw, req, s, l)
	}
	// A Key Vault no credential of the token names is another login's to reach:
	// only a placeholder, which would earn an opaque 401 there, is refused.
	if s.unnamedVault && !isUpgrade(req) && !p.carriesPlaceholder(req.Header) {
		return p.serveOwnLogin(ctx, bw, req, s, l)
	}
	// A *.googleapis.com host no credential of the token names is another
	// login's or an anonymous client's to reach: only a gcp placeholder, which
	// would earn an opaque 401 from Google, is refused. Non-placeholder
	// upgrades (such as WebSockets) are relayed upstream as well.
	if s.unlistedGoogle && !p.carriesGCPPlaceholder(req) {
		if isUpgrade(req) {
			return p.serveOwnUpgrade(ctx, bw, req, s, l)
		}
		return p.serveOwnLogin(ctx, bw, req, s, l)
	}
	// Public GitHub release asset downloads go upstream anonymously without a
	// vaulted credential, client Authorization, or Cookie, returning only a
	// validated HTTPS 302/307 redirect to release-assets.githubusercontent.com.
	if isPublicGitHubReleaseRequest(s, req) {
		return p.servePublicGitHubRelease(ctx, bw, req, s, l)
	}
	// D48: nothing else on a terminated connection runs with a locked vault.
	s.window = p.window.Load()
	tok, err := p.verifiedToken(s)
	if err != nil {
		return p.refuseToken(bw, req, s, err, l)
	}
	l.agent = tok.CanonicalAgentID()
	// A block refuses what would use a credential (and MCP OAuth enrollment/token
	// routes); the agent host still answers, so the agent can read why.
	if s.route == routeCredentialed || s.route == routeMCPEnroll {
		if f := p.blockFault(s, tok); f != nil {
			return p.rejectFault(bw, req, s, *f, &l)
		}
	}
	// A placeholder-bearing request (including an Upgrade) on an unlisted
	// *.googleapis.com host gets the unlisted-host refusal rather than a socket
	// refusal.
	if s.unlistedGoogle {
		return p.refuseUnlistedGoogle(bw, req, s, tok, l)
	}
	// An upgrade never reaches a route that would send it as a plain request.
	if isUpgrade(req) {
		return p.serveUpgrade(ctx, bw, req, s, tok, l)
	}
	if s.route == routeAgent && isIntakePath(req.RequestURI) {
		if s.ephemeral || s.isSubsession {
			p.logRequest(l, "intake", http.StatusForbidden, "scoped session refused on intake")
			code := "ephemeral_token_forbidden"
			msg := "ephemeral tokens cannot use intake routes"
			if s.isSubsession && !s.ephemeral {
				code = "subsession_forbidden"
				msg = "scoped forwarder sessions cannot use intake routes"
			}
			writeIntakeJSON(bw, req, http.StatusForbidden, map[string]string{"error": code, "message": msg}, false)
			return false
		}
		return p.serveIntake(bw, req, s, tok, l)
	}
	if s.route == routeAgent && isKeyPath(req.RequestURI) {
		if (s.ephemeral || s.isSubsession) && req.Method != http.MethodGet {
			p.logRequest(l, "keys", http.StatusForbidden, "scoped session refused on a machine token onboarding route")
			code := "ephemeral_token_forbidden"
			msg := "ephemeral tokens cannot use key onboarding routes; a machine token from token.mint can"
			if s.isSubsession && !s.ephemeral {
				code = "subsession_forbidden"
				msg = "scoped forwarder sessions cannot modify the machine token's credentials or offers"
			}
			writeIntakeJSON(bw, req, http.StatusForbidden, map[string]string{"error": code, "message": msg}, false)
			return false
		}
		return p.serveKeys(bw, req, s, tok, l)
	}
	if s.route == routeAgent && req.Method == http.MethodDelete && pathOnly(req.RequestURI) == oidcExchangePath {
		return p.serveExchangeRevoke(bw, req, s, l)
	}
	if s.route == routePG {
		return p.servePG(ctx, bw, req, s, tok, l)
	}
	if s.route == routeSSH {
		return p.serveSSH(ctx, bw, req, s, tok, l)
	}
	if s.route == routeAgent {
		return p.serveAgent(ctx, bw, req, s, tok, l)
	}
	if s.route == routeMCPEnroll {
		return p.serveMCPOAuth(ctx, bw, req, s, tok, l)
	}
	return p.serveCredentialed(ctx, bw, req, s, tok, l)
}

// match returns the candidate credentials for a request among those tok may
// use whose deny rules do not match and whose allow rules do: exactly one,
// several GitHub credentials that share one credential group, sorted by id
// (D15, D106), or, of several on any other gate or ungated host, the one whose
// placeholder header carries (byPlaceholder). Otherwise it returns the refusal
// and a detail for the log.
// encodedSlash lets a %2F through inside one path segment, as on the
// rest-json rows of the sigv4 host table (docs/design/aws-proxy.md §4). On a
// host with a service-specific picker, pick narrows the hits first (hitPick).
func (p *Proxy) match(tok store.Token, req *http.Request, host string, encodedSlash bool, pick hitPick) ([]store.Credential, refusal, string) {
	header := req.Header
	alReq := matchRequest(req, host, encodedSlash)
	var hits []store.Credential
	var awsCredentials []store.Credential
	var reasons []string
	denied := false
	for _, c := range p.cfg.Credentials.Credentials() {
		if !tok.MayUse(c.ID) || pick == pickNotWorkspace && c.Gate == workspace.Gate {
			continue
		}
		if pick == pickAWS && c.Gate == sigv4.Gate {
			awsCredentials = append(awsCredentials, c)
		}
		d := allowlist.MatchWithAsk(alReq, c.Allow, c.Ask, c.Deny)
		if d.Allowed {
			hits = append(hits, c)
		} else {
			denied = denied || d.DenyRule
			reasons = append(reasons, c.ID+": "+d.Reason)
		}
	}
	slices.SortFunc(hits, func(a, b store.Credential) int { return strings.Compare(a.ID, b.ID) })
	switch pick {
	case pickGoogleBearer, pickWorkspaceBearer, pickAzureBearer:
		// The bearer token names the one credential (docs/design/google-cloud.md §3 item 1).
		if len(hits) > 0 {
			gate, kind := gcp.Gate, refGoogleBearer
			switch pick {
			case pickWorkspaceBearer:
				gate, kind = workspace.Gate, refWorkspaceBearer
			case pickAzureBearer:
				gate, kind = azure.Gate, refAzureBearer
			}
			if c, ok := byBearer(hits, gate, header); ok {
				return []store.Credential{c}, 0, ""
			}
			return nil, kind, ""
		}
	case pickSearchConsole:
		if len(hits) > 0 {
			if c, ok := byBearer(hits, "", header); ok {
				return []store.Credential{c}, 0, ""
			}
			return nil, refSearchConsoleBearer, ""
		}
	case pickGoogleAll:
		if len(hits) > 0 && !slices.ContainsFunc(hits, func(c store.Credential) bool { return !sealsGoogleRoot(c) }) {
			return hits, 0, ""
		}
	case pickAzureAll:
		if len(hits) > 0 && !slices.ContainsFunc(hits, func(c store.Credential) bool { return c.Gate != azure.Gate }) {
			return hits, 0, ""
		}
	case pickAWS:
		if len(hits) > 1 || len(hits) == 1 && awsSeparateNames(hits[0], awsCredentials) {
			// A stored credential may predate the AWS host checks. Keep
			// the usual refusal for hits that do not all fit the host.
			if slices.ContainsFunc(hits, func(c store.Credential) bool { return !FitsHost(c, true) }) {
				break
			}
			if c, ok := byAWSPlaceholder(awsCredentials, header); ok && slices.ContainsFunc(hits, func(hit store.Credential) bool { return hit.ID == c.ID }) {
				return []store.Credential{c}, 0, ""
			}
			return nil, refAWSCredentials, strings.Join(credentialIDs(hits), ", ")
		}
	case pickRailway:
		// One match is the candidate whatever the request carries (C93). Of
		// several, a credential group's too, the placeholder the CLI sends
		// in Authorization or project-access-token picks one, and a request
		// with neither header, as the CLI's public reads, gets the one under
		// the CLI's own name, so the gate railway decides it with one
		// candidate (docs/design/railway.md §7.1).
		if len(hits) > 1 {
			if c, ok := byPlaceholder(hits, host, req); ok {
				return []store.Credential{c}, 0, ""
			}
			if len(header.Values("Authorization")) == 0 && len(header.Values(railway.ProjectTokenHeader)) == 0 {
				if c, ok := railwayDefault(hits); ok {
					return []store.Credential{c}, 0, ""
				}
			}
			return nil, refRailwayCredentials, strings.Join(credentialIDs(hits), ", ")
		}
	}
	switch {
	case len(hits) == 1 || len(hits) > 1 && oneGroup(hits):
		return hits, 0, ""
	case len(hits) > 1:
		if c, ok := byPlaceholder(hits, host, req); ok {
			return []store.Credential{c}, 0, ""
		}
		return nil, refSeveralCredentials, strings.Join(credentialIDs(hits), ", ")
	case denied:
		return nil, refDenyRule, strings.Join(reasons, "; ")
	}
	return nil, refNotAllowed, strings.Join(reasons, "; ")
}

// denyNoteFor is the deny rule refusal of req with a preset's deny note: for
// the first credential tok may use whose deny rule refuses req, when that
// rule is one its preset (presets.PresetOf) notes. "" when none is.
func (p *Proxy) denyNoteFor(tok store.Token, req *http.Request, host string, encodedSlash bool) string {
	alReq := matchRequest(req, host, encodedSlash)
	for _, c := range p.cfg.Credentials.Credentials() {
		if !tok.MayUse(c.ID) {
			continue
		}
		d := allowlist.MatchWithAsk(alReq, c.Allow, c.Ask, c.Deny)
		if !d.DenyRule || d.MatchedRule == nil {
			continue
		}
		preset, ok := presets.Named(presets.PresetOf(c))
		if !ok {
			continue
		}
		if n, ok := preset.DenyNoteFor(*d.MatchedRule); ok {
			return denyNoteMessage(req.Method+" "+pathOnly(req.RequestURI), n)
		}
	}
	return ""
}

// matchRequest is req on host as the allowlist reads it. An upgrade sets
// WebSocket, so only an allow rule that names WEBSOCKET lets it through, and
// a request that is not one never matches that method
// (docs/design/websocket.md §3).
func matchRequest(req *http.Request, host string, encodedSlash bool) allowlist.Request {
	return allowlist.Request{
		Method:            req.Method,
		Host:              host,
		Path:              req.RequestURI,
		EncodedSlash:      encodedSlash,
		EncodedURLSegment: encodedSlash && gcp.IsSearchConsole(host),
		WebSocket:         isUpgrade(req),
	}
}

// byPlaceholder returns the one credential of hits whose placeholder req
// carries where that credential's injection on host would put its secret.
// It declines when any hit carries the gate github, whose credentials are
// selected by repository owner inside a credential group (D106). Every other
// gate and ungated credential picks by placeholder. For SchemeMCPOAuth, the
// harness carries mcpoauth.PlaceholderFor(c.ID) as its bearer token. The agent
// picks only among credentials its token holds that all match the request, so
// it gains nothing. The placeholder is compared and never logged; the upstream
// request carries only the forwarded headers and the injection.
func byPlaceholder(hits []store.Credential, host string, req *http.Request) (store.Credential, bool) {
	var picked []store.Credential
	for _, c := range hits {
		if c.Gate == "github" {
			return store.Credential{}, false
		}
		inj, err := InjectionFor(c, host)
		if err != nil {
			continue
		}
		if inj.Scheme == store.SchemeFields {
			if carriesFields(req, c, inj) {
				picked = append(picked, c)
			}
			continue
		}
		v, ok := carried(req.Header, inj)
		// An R2 client sends its placeholder as SigV4's access key ID.
		if inj.Scheme == store.SchemeSigV4 && c.Gate == cloudflare.Gate {
			v = sigV4Placeholder(req.Header)
			ok = v != ""
		}
		if !ok {
			continue
		}
		if c.Placeholder != "" && v == c.Placeholder || inj.Scheme == store.SchemeMCPOAuth && v == mcpoauth.PlaceholderFor(c.ID) {
			picked = append(picked, c)
		}
	}
	if len(picked) != 1 {
		return store.Credential{}, false
	}
	return picked[0], true
}

// awsSeparateNames reports whether hit and another AWS credential have
// access-key placeholder names and share none.
func awsSeparateNames(hit store.Credential, credentials []store.Credential) bool {
	if hit.Gate != sigv4.Gate || !slices.ContainsFunc(hit.Env, awsAccessKeyName) {
		return false
	}
	for _, c := range credentials {
		if c.ID == hit.ID || !slices.ContainsFunc(c.Env, awsAccessKeyName) {
			continue
		}
		if !slices.ContainsFunc(hit.Env, func(name string) bool {
			return awsAccessKeyName(name) && slices.Contains(c.Env, name)
		}) {
			return true
		}
	}
	return false
}

// awsAccessKeyName treats custom names as access-key aliases because the
// credential stores the same placeholder for each name.
func awsAccessKeyName(name string) bool {
	return name != "AWS_SECRET_ACCESS_KEY" && name != "AWS_SESSION_TOKEN"
}

// byAWSPlaceholder finds the one credential the client named before any
// route filtering, since a sibling's placeholder cannot select a different
// credential when the sibling's rules refuse the request.
func byAWSPlaceholder(credentials []store.Credential, header http.Header) (store.Credential, bool) {
	placeholder := sigV4Placeholder(header)
	if placeholder == "" {
		return store.Credential{}, false
	}
	var picked []store.Credential
	for _, c := range credentials {
		if placeholder == presets.PlaceholderOf(c) {
			picked = append(picked, c)
		}
	}
	if len(picked) != 1 {
		return store.Credential{}, false
	}
	return picked[0], true
}

// hitPick is how match narrows its hits on hosts with a service-specific picker.
type hitPick int

const (
	// pickNone: any other host.
	pickNone hitPick = iota
	// pickGoogleBearer: a host of the Google host table, where the request's
	// bearer token must be one hit's placeholder.
	pickGoogleBearer
	// pickWorkspaceBearer: the same on a Google Workspace host.
	pickWorkspaceBearer
	// pickNotWorkspace: a request on a Google Workspace host that is not
	// workspaceRequest, which a credential with gate googleworkspace never
	// serves.
	pickNotWorkspace
	// pickSearchConsole: searchconsole.googleapis.com, where the request's
	// bearer token must match an ungated google-search-console credential's
	// placeholder.
	pickSearchConsole
	// pickGoogleAll: Google's token host, where every hit that seals a Google
	// root (gcp, googleworkspace, or google-search-console) is a candidate and
	// the caller picks.
	pickGoogleAll
	// pickAzureBearer and pickAzureAll: the same on a host of the Azure host
	// table and on Entra's token host, with gate azure.
	pickAzureBearer
	pickAzureAll
	// pickAWS: on the sigv4 host table, the request's access key ID picks
	// among several credentials unless a route picks one with shared names.
	pickAWS
	// pickRailway: backboard.railway.com, where one hit is the candidate
	// and, of several, the one whose placeholder the request carries (with a
	// CLI-name default for unauthenticated public GraphQL reads).
	pickRailway
)

// railwayCLINames are the names the Railway CLI reads a token from, in the
// order it prefers them (GQLClient::new_authorized).
var railwayCLINames = []string{"RAILWAY_TOKEN", "RAILWAY_API_TOKEN"}

// railwayDefault returns the one credential of hits whose placeholder names
// hold the first of railwayCLINames that one of them holds.
func railwayDefault(hits []store.Credential) (store.Credential, bool) {
	for _, name := range railwayCLINames {
		var named []store.Credential
		for _, c := range hits {
			if slices.Contains(c.Env, name) {
				named = append(named, c)
			}
		}
		if len(named) == 1 {
			return named[0], true
		}
		if len(named) > 1 {
			return store.Credential{}, false
		}
	}
	return store.Credential{}, false
}

// workspaceRequest reports whether the gate googleworkspace's credentials
// serve req on the canonical host: tok may use one there, and req either
// carries one's placeholder or matches no allow, ask or deny rule of another
// credential tok may use. Such a credential, stored on www.googleapis.com for
// another Google API, attaches as it does on any host.
func (p *Proxy) workspaceRequest(tok store.Token, req *http.Request, host string) bool {
	bearer, _ := gcp.Bearer(req.Header)
	alReq := matchRequest(req, host, false)
	held, other := false, false
	for _, c := range p.namingHost(host) {
		switch {
		case !tok.MayUse(c.ID):
		case c.Gate == workspace.Gate:
			if c.Placeholder != "" && c.Placeholder == bearer {
				return true
			}
			held = true
		default:
			d := allowlist.MatchWithAsk(alReq, c.Allow, c.Ask, c.Deny)
			other = other || d.Allowed || d.DenyRule
		}
	}
	return held && !other
}

// byBearer returns the one credential of hits with gate whose
// placeholder the request carries as its bearer token. The placeholder is
// compared and never logged.
func byBearer(hits []store.Credential, gate string, header http.Header) (store.Credential, bool) {
	bearer, ok := gcp.Bearer(header)
	if !ok {
		return store.Credential{}, false
	}
	var picked []store.Credential
	for _, c := range hits {
		if c.Gate == gate && c.Placeholder != "" && c.Placeholder == bearer {
			picked = append(picked, c)
		}
	}
	if len(picked) != 1 {
		return store.Credential{}, false
	}
	return picked[0], true
}

// oneGroup reports whether every credential in creds names the same non-empty
// group and carries the gate github, the only gate that selects among several
// candidates by repository owner rather than by placeholder.
func oneGroup(creds []store.Credential) bool {
	for _, c := range creds {
		if c.Group == "" || c.Group != creds[0].Group || c.Gate != "github" {
			return false
		}
	}
	return true
}

func credentialIDs(creds []store.Credential) []string {
	ids := make([]string, len(creds))
	for i, c := range creds {
		ids[i] = c.ID
	}
	return ids
}

// exactURL builds scheme://authority{target} and checks that the client
// writes exactly target as the request-target.
// countHeaderValues counts all values whose header key matches lowerName
// case-insensitively, matching sigv4's header lookup behavior.
func countHeaderValues(h http.Header, lowerName string) int {
	n := 0
	for k, vals := range h {
		if strings.EqualFold(k, lowerName) {
			n += len(vals)
		}
	}
	return n
}

func exactURL(scheme, authority, target string) (*url.URL, error) {
	u, err := url.Parse(scheme + "://" + authority + target)
	if err != nil || u.Host != authority || u.User != nil || u.Fragment != "" || u.RequestURI() != target {
		return nil, errors.New("request target cannot be reproduced exactly")
	}
	return u, nil
}

// readBody buffers the full request body inside the body budget and returns
// it with the room it holds, which the caller gives back when the request
// ends. It takes room for at most bodyFirstRead bytes, answers Expect:
// 100-continue, and reads them; a longer body then takes room for the rest of
// its length, or of MaxBodyBytes when it is chunked, which it gives back once
// read. Both takes together wait at most GateTimeout, counting time the
// machine sleeps. When a take fails, the client
// may be sending its body; readBody reads the rest into nothing, so the
// client reads the refusal instead of a reset connection.
func (p *Proxy) readBody(bw *bufio.Writer, req *http.Request) ([]byte, int64, refusal, error) {
	limit, length := p.cfg.MaxBodyBytes, req.ContentLength
	if length > limit {
		return nil, 0, refBodyTooLarge, errors.New("request body too large")
	}
	want := limit
	if length >= 0 {
		want = length
	}
	busy := func() ([]byte, int64, refusal, error) {
		_, _ = io.Copy(io.Discard, io.LimitReader(req.Body, limit))
		return nil, 0, refBodyBudget, errors.New("no room in the body budget")
	}
	ctx, cancel := vault.WithSuspendTimeout(p.closeCtx, p.clock, p.cfg.GateTimeout)
	defer cancel()
	stopCtx, cancelStop := p.stopContext(ctx, nil)
	defer cancelStop()
	first := min(want, bodyFirstRead)
	if !p.bodies.take(stopCtx, first, 0) {
		if p.isStopping() {
			return nil, 0, refRestarting, errors.New("proxy process is restarting")
		}
		// A client that asked for 100 Continue sends nothing before it.
		if req.Header.Get("Expect") != "" {
			return nil, 0, refBodyBudget, errors.New("no room in the body budget")
		}
		return busy()
	}
	held := first
	fail := func(kind refusal, msg string) ([]byte, int64, refusal, error) {
		p.bodies.give(held)
		return nil, 0, kind, errors.New(msg)
	}
	unread := func(err error) ([]byte, int64, refusal, error) {
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return fail(refBodyStalled, "request body stopped arriving")
		}
		return fail(refMalformedBody, "malformed request body")
	}
	if req.Header.Get("Expect") != "" {
		if _, err := bw.WriteString("HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
			return fail(refMalformedBody, err.Error())
		}
		if err := bw.Flush(); err != nil {
			return fail(refMalformedBody, err.Error())
		}
	}
	head, err := io.ReadAll(io.LimitReader(req.Body, first))
	if err != nil || length >= 0 && int64(len(head)) < first {
		return unread(err)
	}
	if length == first || length < 0 && int64(len(head)) < first {
		p.bodies.give(held - int64(len(head)))
		return head, int64(len(head)), 0, nil
	}
	if !p.bodies.take(stopCtx, want-first, held) {
		p.bodies.give(held)
		if p.isStopping() {
			return nil, 0, refRestarting, errors.New("proxy process is restarting")
		}
		return busy()
	}
	held = want
	if length >= 0 {
		body := make([]byte, length)
		copy(body, head)
		if _, err := io.ReadFull(req.Body, body[first:]); err != nil {
			return unread(err)
		}
		return body, held, 0, nil
	}
	body, err := io.ReadAll(io.MultiReader(bytes.NewReader(head), io.LimitReader(req.Body, limit-first+1)))
	if err != nil {
		return unread(err)
	}
	if int64(len(body)) > limit {
		return fail(refBodyTooLarge, "request body too large")
	}
	p.bodies.give(held - int64(len(body)))
	return body, int64(len(body)), 0, nil
}

func newRequestID() string {
	return "req_" + randomID()
}

// upstreamError describes a transport error without the URL it carries.
func upstreamError(err error, red *redact.Redactor) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	return "upstream request failed: " + red.RedactString(err.Error())
}

func (p *Proxy) serveCredentialed(ctx context.Context, bw *bufio.Writer, req *http.Request, s *session, tok store.Token, l requestLog) bool {
	if s.googleToken {
		return p.serveGoogleToken(bw, req, s, tok, l)
	}
	if s.azureToken {
		return p.serveAzureToken(ctx, bw, req, s, tok, l)
	}
	if s.unnamedVault {
		return p.refuseUnnamedVault(bw, req, s, tok, l)
	}
	if s.mcpOAuth && isMCPOAuthPath(req.RequestURI) {
		return p.serveMCPOAuth(ctx, bw, req, s, tok, l)
	}
	onWorkspaceHost := workspace.IsHost(s.urlHost)
	onWorkspace := onWorkspaceHost && p.workspaceRequest(tok, req, s.host)
	// A pass route carries what the client holds, for a token that may use a
	// credential on the host (internal/passroute). The rows of a Google
	// Workspace host are the gate googleworkspace's.
	if u, err := exactURL("https", s.urlHost, req.RequestURI); err == nil && onWorkspace == onWorkspaceHost {
		if r, ok := passroute.Lookup(req.Method, u); ok && p.tokenReaches(tok, s.host) {
			return p.forwardUncredentialed(ctx, bw, req, s, l, r.Headers, r.Name)
		}
	}
	pick := pickNone
	if s.aws != nil {
		pick = pickAWS
	}
	if s.gcp != nil {
		pick = pickGoogleBearer
		// A request with no Authorization goes as a blind tunnel would send
		// it, such as a download of a public object (§3 item 1).
		if len(req.Header.Values("Authorization")) == 0 {
			return p.forwardUncredentialed(ctx, bw, req, s, l, gcp.DeclaredNames, "no credential")
		}
	}
	if onWorkspaceHost && !onWorkspace {
		pick = pickNotWorkspace
	}
	if onWorkspace {
		pick = pickWorkspaceBearer
		if u, err := exactURL("https", s.urlHost, req.RequestURI); err == nil {
			if r := workspace.CheckRoute(u); r != workspace.RouteOK {
				return p.reject(bw, req, s, workspaceRefusal[r], "", &l)
			}
			// www.googleapis.com serves public documents too, such as API
			// descriptions, which clients read with no Authorization.
			if len(req.Header.Values("Authorization")) == 0 {
				return p.forwardUncredentialed(ctx, bw, req, s, l, workspace.DeclaredNames, "no credential")
			}
			if !workspace.Attaches(u) {
				return p.reject(bw, req, s, refWorkspacePath, "", &l)
			}
		}
	}
	if s.azure != nil {
		pick = pickAzureBearer
		// Judged before a request with no Authorization goes as a blind
		// tunnel would send it, so none loses a header or a parameter in
		// silence.
		u, err := exactURL("https", s.urlHost, req.RequestURI)
		if err != nil {
			return p.reject(bw, req, s, refTargetNotExact, "", &l)
		}
		if r, name := azure.Check(u, req.Header); r != azure.RefNone {
			return p.reject(bw, req, s, azureRefusal[r], name, &l)
		}
		// Key Vault clients send a first request with no token, to read the
		// challenge that names the tenant.
		if len(req.Header.Values("Authorization")) == 0 {
			return p.forwardUncredentialed(ctx, bw, req, s, l, azure.DeclaredNames, "no credential")
		}
	}
	if s.searchConsole {
		pick = pickSearchConsole
	}
	if s.railway {
		pick = pickRailway
	}
	// Every other gated or ungated host (Cloudflare, Fly.io, Hetzner Cloud,
	// Slack, LLM, MCP, generic ask rules, and future gates) picks among
	// several matching credentials by placeholder in match's default path;
	// only GitHub groups send multiple candidates to the gate.
	// A %2F inside one path segment passes on the rest-json rows of the
	// sigv4 host table, on Cloud Storage, whose object names hold "/" and
	// travel encoded in one segment (C336), on api.cloudflare.com, whose
	// KV key names do, on searchconsole.googleapis.com, whose siteUrl and
	// feedpath parameters carry percent-encoded URLs, and on
	// registry.npmjs.org, whose scoped package names do.
	encodedSlash := s.aws != nil && s.aws.Protocol == sigv4.ProtocolRestJSON || s.gcp != nil && s.gcp.API == gcp.APIStorage || s.cloudflare || s.searchConsole || s.npm
	candidates, kind, detail := p.match(tok, req, s.host, encodedSlash, pick)
	if candidates == nil {
		msg := ""
		switch kind {
		case refNotAllowed:
			msg = p.releasedMatchMessage(tok, req, s.host, encodedSlash)
		case refDenyRule:
			msg = p.denyNoteFor(tok, req, s.host, encodedSlash)
		}
		if msg != "" {
			return p.rejectWith(bw, req, s, kind, msg, detail, &l)
		}
		return p.reject(bw, req, s, kind, detail, &l)
	}
	ids := credentialIDs(candidates)
	l.credential = strings.Join(ids, ",")
	injections := map[string]store.Injection{}
	// The attach below opens these same records, so each stamp is that of
	// the secret the gate's pick would attach.
	stamps := map[string]string{}
	for _, c := range candidates {
		stamps[c.ID] = c.Stamp()
		inj, err := InjectionFor(c, s.host)
		if err != nil {
			return p.reject(bw, req, s, refNoInjection, c.ID, &l)
		}
		injections[c.ID] = inj
		// The put checks hold this for every credential stored since C33;
		// one stored before them must not reach the gate either.
		if !FitsHost(c, s.aws != nil) {
			return p.reject(bw, req, s, refNotAWSCredential, c.ID, &l)
		}
		if s.r2 != nil && !fitsR2(c) {
			return p.reject(bw, req, s, refR2Credential, c.ID, &l)
		}
		if !onWorkspace && !fitsGoogle(c, s.gcp != nil) {
			return p.reject(bw, req, s, refNotGoogleCredential, c.ID, &l)
		}
		if !fitsWorkspace(c, onWorkspace) {
			return p.reject(bw, req, s, refNotWorkspaceCredential, c.ID, &l)
		}
		if !fitsSearchConsole(c, s.searchConsole) {
			return p.reject(bw, req, s, refNotSearchConsoleCredential, c.ID, &l)
		}
		if !fitsAzure(c, s.azure != nil) {
			return p.reject(bw, req, s, refNotAzureCredential, c.ID, &l)
		}
	}
	if !p.cfg.Vault.Unlocked() {
		return p.reject(bw, req, s, p.lockedRefusal(), "", &l)
	}
	// match returns several candidates only when they share one gate. The
	// gate process runs every gate; without one, a credential with a gate
	// fails closed.
	cred := candidates[0]
	effectiveGate := cred.Gate
	askRule := ""
	if effectiveGate == "" && len(cred.Ask) > 0 {
		if d := allowlist.MatchWithAsk(matchRequest(req, s.host, encodedSlash), cred.Allow, cred.Ask, cred.Deny); d.AskRule && d.MatchedRule != nil {
			effectiveGate = routegate.Gate
			askRule = allowlist.FormatRule(*d.MatchedRule)
		}
	}
	if effectiveGate != "" && p.gate == nil {
		return p.reject(bw, req, s, refGateNotConfigured, effectiveGate, &l)
	}
	u, err := exactURL("https", s.urlHost, req.RequestURI)
	if err != nil {
		return p.reject(bw, req, s, refTargetNotExact, "", &l)
	}
	// On a table host, refuse what the proxy process would not sign as given,
	// judged on the URL it would send, before it reads the body or asks the
	// gate (docs/design/aws-proxy.md §4).
	if s.aws != nil {
		if r, name := sigv4.Check(*s.aws, u, req.Header); r != 0 {
			if r == sigv4.RefuseUnsupportedProtocol {
				if (name == "accept" || name == "content-type") && sigv4.HeaderMediaType(req.Header, name) == sigv4.MediaTypeInvalid {
					if name == "content-type" && countHeaderValues(req.Header, name) > 1 {
						return p.reject(bw, req, s, refDuplicateHeader, "", &l)
					}
					return p.rejectWith(bw, req, s, refAWSProtocol, awsInvalidMediaTypeMessage(name), name, &l)
				}
				return p.rejectWith(bw, req, s, refAWSProtocol, awsProtocolMessage(*s.aws), name, &l)
			}
			return p.reject(bw, req, s, awsRefusal[r], name, &l)
		}
	}
	if s.gcp != nil || onWorkspace || s.searchConsole {
		if r, name := gcp.Check(u, req.Header); r != gcp.RefNone {
			return p.reject(bw, req, s, googleRefusal[r], name, &l)
		}
	}
	if s.cloudflare {
		if r, name := cloudflare.Check(req.Method, u, req.Header); r != cloudflare.RefNone {
			return p.reject(bw, req, s, cloudflareRefusal[r], name, &l)
		}
	}
	if s.r2 != nil {
		if r, name := cloudflare.CheckR2(req.Header); r != cloudflare.RefNone {
			return p.reject(bw, req, s, cloudflareRefusal[r], name, &l)
		}
		if r, name := sigv4.CheckR2(u, req.Header); r != 0 {
			return p.reject(bw, req, s, awsRefusal[r], name, &l)
		}
	}
	fwd, err := forwarded(req.Header, extraHeaders(cred.Gate, s.cloudflare, s.r2 != nil, s.npm))
	if err != nil {
		return p.reject(bw, req, s, headerRefusal(err), "", &l)
	}
	if (s.aws != nil || s.r2 != nil) && !sigv4.CheckHeaderValues(fwd) {
		return p.reject(bw, req, s, refNoCanonicalForm, "a header value outside printable ASCII", &l)
	}
	urlStr := "https://" + s.urlHost + req.RequestURI
	// A stream route's body streams upstream after the gate decides the
	// request without it (internal/streamroute, docs/design/fly.md §7). Every
	// credential on its host carries the gate fly.
	_, streamed := streamroute.Lookup(req.Method, u)
	streamed = streamed && cred.Gate != ""
	// An R2 object put that declares its body's SHA-256 streams too: the gate
	// and the request hash take the declared digest, and the body never ends
	// upstream unless its bytes hash to it (docs/design/cloudflare.md §7.8).
	var digest string
	if s.r2 != nil {
		delete(fwd, "x-amz-content-sha256")
		if sigv4.R2ObjectPut(req.Method, u) && req.ContentLength > 0 {
			if digest, err = sigv4.DeclaredSHA256(req.Header); err != nil {
				return p.reject(bw, req, s, refR2Digest, err.Error(), &l)
			}
		}
		if digest != "" {
			fwd["x-amz-content-sha256"] = digest
			streamed = true
		}
	}
	var body []byte
	if !streamed {
		var held int64
		body, held, kind, err = p.readBody(bw, req)
		if err != nil {
			if onWorkspace && kind == refBodyTooLarge {
				kind = refWorkspaceBodyTooLarge
			}
			if s.r2 != nil && kind == refBodyTooLarge {
				kind = refR2BodyTooLarge
			}
			return p.reject(bw, req, s, kind, "", &l)
		}
		defer p.bodies.give(held)
		// The token may have ended while the body arrived. The person is not
		// asked about a request that is refused either way.
		if _, err := p.verifiedToken(s); err != nil {
			return p.refuseToken(bw, req, s, err, l)
		}
	}
	// A route that mints a client secret takes only a lifetime within the
	// lifetime cap, whatever the credential (docs/design/websocket.md §8.1).
	if r, ok := lifetimecap.Lookup(req.Method, u); ok {
		if msg, why := lifetimeCapMessage(req, r, body); msg != "" {
			spec := refusals[refLifetimeCap]
			p.logRequest(l, spec.logAs, spec.status, why)
			p.writeRefusal(bw, req, refLifetimeCap, msg, s)
			return false
		}
	}
	// A route whose body may place a phone call over SIP takes only another
	// transport, whatever the credential (internal/sipcall).
	if r, ok := sipcall.Lookup(req.Method, u); ok {
		if msg, why := sipCallMessage(req, r, body); msg != "" {
			spec := refusals[refSIPCall]
			p.logRequest(l, spec.logAs, spec.status, why)
			p.writeRefusal(bw, req, refSIPCall, msg, s)
			return false
		}
	}
	// E2B sandbox creation refuses workload identity (iam), egress credential
	// transforms (network.rules) and upstream SOCKS5 proxies
	// (network.egressProxy), whatever the credential (internal/e2b).
	if r, ok := e2b.LookupCreate(req.Method, u); ok {
		if msg, why := e2bCreateMessage(req, r, body); msg != "" {
			spec := refusals[refE2BSandboxCreate]
			p.logRequest(l, spec.logAs, spec.status, why)
			p.writeRefusal(bw, req, refE2BSandboxCreate, msg, s)
			return false
		}
	}
	// The gate and the person decide a message from its mail preview, so one
	// the proxy process cannot read is refused before either is asked.
	var mail *workspace.Mail
	if onWorkspace && workspace.CarriesMail(req.Method, u) {
		if mail, err = workspace.ParseMail(req.Method, u, req.Header.Get("Content-Type"), body); err != nil {
			return p.rejectWith(bw, req, s, refWorkspaceMail, refWorkspaceMail.messageWith(req, "{what}", err.Error()), "mail refused", &l)
		}
	}
	googleAccount := ""
	if onWorkspace {
		googleAccount = cred.GoogleGrant.Account
	}
	keep := !req.Close && req.ProtoAtLeast(1, 1)
	upCtx := ctx
	ctx = s.watch.start(ctx)
	requestID := newRequestID()
	// Set when the gate process tracks what this create makes.
	var createdIDPath []string
	hetznerCreate := s.hetzner && effectiveGate != "" && req.Method == http.MethodPost && u.Path == "/v1/servers"
	var (
		bodyPreview      []byte
		bodyPreviewLimit int
		mcpTrimmedFields []mcp.TrimmedField
		mcpSchemaSHA256  string
		mcpObserve       bool
	)
	if effectiveGate != "" {
		if effectiveGate == mcp.Gate {
			var toolName string
			bodyPreviewLimit = p.previewLimit(mcp.Gate)
			if req.Method == http.MethodPost && len(body) > bodyPreviewLimit {
				prep, err := mcp.PreparePreview(body, bodyPreviewLimit)
				if err != nil {
					status, respBody := mcp.RefusalBody(http.StatusForbidden, "scro: "+err.Error())
					p.logRequest(l, "deny", status, "mcp preview refused")
					_ = writeSimple(bw, req, status, "application/json", respBody, true)
					return false
				}
				if len(prep.Trimmed) > 0 {
					bodyPreview = prep.Preview
					mcpTrimmedFields = prep.Trimmed
				}
				toolName = prep.ToolName
				mcpObserve = prep.Method == "tools/list"
			} else if req.Method == http.MethodPost {
				toolName, _ = mcp.ExtractToolCallName(body)
				mcpObserve = mcp.IsToolsListRequest(body)
			} else if req.Method == http.MethodGet {
				mcpObserve = true
			}
			if len(candidates) == 1 && toolName != "" {
				mcpSchemaSHA256 = p.mcpSchemas.Lookup(cred.ID, cred.Stamp(), toolName)
			}
		}
		// The gate spends no approval on a call that was cancelled.
		gateCtx, cancelGate := p.stopContext(ctx, s.window.closed)
		d, err := p.gate.Authorize(gateCtx, gate.Request{
			RequestID: requestID, Gate: effectiveGate, AgentID: tok.CanonicalAgentID(), InstanceID: s.instanceID, DisplayHint: s.displayHint, AgentAddr: s.agentAddr(), CredentialIDs: ids,
			CredentialStamps: stamps, Method: req.Method, URL: urlStr, Headers: fwd, Body: body, BodyPreview: bodyPreview, BodyPreviewLimit: bodyPreviewLimit, BodyStreamed: streamed, SigV4: s.aws, AskRule: askRule, MCPSchemaSHA256: mcpSchemaSHA256, MCPTrimmedFields: mcpTrimmedFields, GoogleAccount: googleAccount, Mail: mail,
			HoldMillis: s.reqOpts.holdMillis, ReplyTimeoutMillis: s.reqOpts.replyTimeoutMillis, AgentNote: s.reqOpts.agentNote,
		})
		cancelGate()
		// D120: an allow that arrives for a client that left is never forwarded.
		if clientGone(ctx) {
			p.logRequest(l, "abandoned", 0, errClientGone.Error())
			return false
		}
		if streamed {
			// The body is read from here on, which the watch's peek would
			// race; stopping it cancels ctx, so the upstream request takes
			// the connection's own.
			s.watch.stop()
			ctx = upCtx
		}
		if err != nil {
			if p.isStopping() {
				if streamed {
					p.drainUnasked(req)
				}
				return p.reject(bw, req, s, refRestarting, "", &l)
			}
			if _, ended := p.verifiedToken(s); ended != nil {
				if streamed {
					p.drainUnasked(req)
				}
				return p.rejectFault(bw, req, s, p.tokenFault(req, ended), &l)
			}
			return p.reject(bw, req, s, refGateUnavailable, err.Error(), &l)
		}
		if !d.Allow {
			p.logRequest(l, "deny", d.Status, "gate denied")
			if streamed {
				// The client may be sending the body it was not asked to hold:
				// read it into nothing, as readBody does for a refusal, and
				// close, so it reads the deny.
				p.drainUnasked(req)
				keep = false
			}
			if d.PendingApproval && effectiveGate == mcp.Gate {
				h := http.Header{}
				if d.ContentType != "" {
					h.Set("Content-Type", d.ContentType)
				}
				if m := approvalIDRegexp.FindSubmatch(d.Body); len(m) == 2 {
					h.Set("Scro-Approval-Id", string(m[1]))
				}
				if m := approvalURLRegexp.FindSubmatch(d.Body); len(m) == 1 {
					h.Set("Scro-Approval-Url", string(m[0]))
				}
				resp := &http.Response{
					StatusCode: d.Status, ProtoMajor: 1, ProtoMinor: 1, Header: h, Request: req,
					Body: io.NopCloser(bytes.NewReader(d.Body)), ContentLength: int64(len(d.Body)), Close: !keep,
				}
				if req != nil && req.Method == http.MethodHead {
					resp.Body = http.NoBody
				}
				return resp.Write(bw) == nil && keep
			}
			answer := d.Body
			if s.npm {
				answer = npm.GateRefusal(answer)
			}
			return writeSimple(bw, req, d.Status, d.ContentType, answer, !keep) == nil && keep
		}
		i := slices.IndexFunc(candidates, func(c store.Credential) bool { return c.ID == d.CredentialID })
		if i < 0 {
			// Authorize returns an allow only for a candidate; this guards the attach.
			return p.reject(bw, req, s, refGateUnavailable, "the gate chose a credential that is not a candidate", &l)
		}
		cred = candidates[i]
		l.credential = cred.ID
		createdIDPath = d.CreatedIDPath
	} else if len(candidates) != 1 {
		return p.reject(bw, req, s, refSeveralCredentials, "several candidates and no gate", &l)
	}
	if p.isStopping() {
		if streamed {
			p.drainUnasked(req)
		}
		return p.reject(bw, req, s, refRestarting, "", &l)
	}
	check := func() *fault { return p.attachFault(s, req, cred, encodedSlash) }
	if f := check(); f != nil {
		if streamed {
			p.drainUnasked(req)
		}
		return p.rejectFault(bw, req, s, *f, &l)
	}
	inj := injections[cred.ID]
	secret, err := p.cfg.Vault.OpenSecret(cred)
	defer clear(secret)
	if err != nil {
		kind := refCredentialUnavailable
		if errors.Is(err, ErrVaultLocked) {
			kind = p.lockedRefusal()
		}
		return p.reject(bw, req, s, kind, "", &l)
	}
	outCtx, ended, cancel := checkAtSend(ctx, check)
	defer cancel()
	var upBody io.Reader = bytes.NewReader(body)
	var stream *streamedBody
	if streamed && req.ContentLength != 0 {
		stream = newStreamedBody(req.Body)
		stream.check, stream.every, stream.ended = check, p.streamRecheck, ended
		if digest != "" {
			stream.digest = &bodyDigest{sum: digest, left: req.ContentLength, hash: sha256.New(), fault: fault{kind: refR2Digest, msg: refR2Digest.message(req)}}
		}
		upBody = stream
	}
	out, err := http.NewRequestWithContext(outCtx, req.Method, urlStr, upBody)
	if err != nil || out.URL.RequestURI() != u.RequestURI() {
		return p.reject(bw, req, s, refTargetNotExact, "", &l)
	}
	if streamed {
		out.ContentLength = req.ContentLength
		if req.ContentLength == 0 {
			out.Body = http.NoBody
		}
		if req.Header.Get("Expect") != "" {
			if _, err := bw.WriteString("HTTP/1.1 100 Continue\r\n\r\n"); err != nil || bw.Flush() != nil {
				p.logRequest(l, "abandoned", 0, errClientGone.Error())
				return false
			}
		}
	}
	out.Header = headerFrom(fwd)
	sent, rootSecrets := secret, [][]byte(nil)
	googleCacheKey := ""
	if inj.Scheme == store.SchemeGoogleOAuth {
		token, secrets, cacheKey, kind := p.googleTokenFor(ctx, cred, secret, req.Method, s.searchConsole)
		if token == nil {
			return p.rejectWith(bw, req, s, kind, kind.messageWith(req, "{credential}", cred.ID), "", &l)
		}
		defer clear(token)
		defer clearAll(secrets)
		sent, rootSecrets, googleCacheKey = token, secrets, cacheKey
	}
	if inj.Scheme == store.SchemeAzureOAuth {
		token, secrets, kind := p.azureToken(ctx, cred, s.urlHost, secret)
		if token == nil {
			return p.rejectWith(bw, req, s, kind, kind.messageWith(req, "{credential}", cred.ID), "", &l)
		}
		defer clear(token)
		defer clearAll(secrets)
		sent, rootSecrets = token, secrets
	}
	if inj.Scheme == store.SchemeMCPOAuth {
		token, secrets, kind := p.mcpOAuthToken(ctx, cred, secret)
		if token == nil {
			return p.reject(bw, req, s, kind, "", &l)
		}
		defer clear(token)
		defer clearAll(secrets)
		sent, rootSecrets = token, secrets
	}
	var windowEnd <-chan struct{}
	if s.window != nil {
		windowEnd = s.window.closed
	}
	var (
		forms        [][]byte
		spec         redact.Spec
		red          *redact.Redactor
		releaseRed   func()
		cached       bool
		cacheKey     redactorCacheKey
		cacheGen     uint64
		cacheCredGen uint64
	)
	cacheable := len(rootSecrets) == 0 && isCacheableRedactorScheme(inj.Scheme)
	if cacheable {
		cacheGen, cacheCredGen = p.redactorCache.generation(cred.ID)
		cacheKey = redactorKeyFor(cred, inj)
		red, releaseRed, cached = p.redactorCache.get(p.redactors, cacheKey, cacheGen, cacheCredGen)
	}
	forms, spec, err = attachWithOptions(out, cred, inj, sent, p.cfg.Now(), cached)
	if err != nil {
		if releaseRed != nil {
			releaseRed()
		}
		return p.reject(bw, req, s, refInjectionFailed, err.Error(), &l)
	}
	if len(rootSecrets) > 0 {
		spec.Seeds = append(spec.Seeds, rootSecrets...)
		forms = append(forms, rootSecrets...)
	}
	defer clearAll(forms)
	if !cached {
		red, releaseRed, err = p.compileRedactor(ctx, spec, windowEnd)
		if err != nil {
			if clientGone(ctx) {
				p.logRequest(l, "abandoned", 0, errClientGone.Error())
				return false
			}
			if p.isStopping() {
				return p.reject(bw, req, s, refRestarting, "", &l)
			}
			if s.window != nil && s.window.isClosed() {
				return p.reject(bw, req, s, p.lockedRefusal(), "", &l)
			}
			return p.rejectWith(bw, req, s, refBodyBudget, redactorBudgetMessage, err.Error(), &l)
		}
		if cacheable {
			if s.window != nil && s.window.isClosed() {
				releaseRed()
				return p.reject(bw, req, s, p.lockedRefusal(), "", &l)
			}
			red, releaseRed = p.redactorCache.store(p.redactors, cacheKey, cacheGen, cacheCredGen, red, releaseRed)
		}
	}
	defer releaseRed()
	client := p.upstream
	if s.aws != nil && s.aws.IsS3() || s.r2 != nil {
		client = p.s3Upstream
	}
	resp, err := client.Do(out)
	if clientGone(ctx) {
		if err == nil {
			resp.Body.Close()
		}
		if len(createdIDPath) > 0 {
			p.reportNotCreated(ctx, requestID, 0)
		} else if hetznerCreate && p.gate != nil {
			reportCtx, cancelReport := context.WithTimeout(context.Background(), 2*time.Second)
			_ = p.gate.ReportHetznerCreateOutcome(reportCtx, gate.HetznerCreateOutcome{RequestID: requestID, Status: 0, Ambiguous: true})
			cancelReport()
		}
		p.logRequest(l, "abandoned", 0, errClientGone.Error())
		return false
	}
	if err != nil {
		if len(createdIDPath) > 0 {
			p.reportNotCreated(ctx, requestID, 0)
		} else if hetznerCreate && p.gate != nil {
			reportCtx, cancelReport := context.WithTimeout(context.Background(), 2*time.Second)
			_ = p.gate.ReportHetznerCreateOutcome(reportCtx, gate.HetznerCreateOutcome{RequestID: requestID, Status: 0, Ambiguous: true})
			cancelReport()
		}
		if f := ended.Load(); f != nil {
			clear(secret)
			releaseRed()
			clearAll(forms)
			p.rejectFault(bw, req, s, *f, &l)
			// The client reads the refusal while it still sends.
			if stream != nil && f.kind != refBodyStalled && bw.Flush() == nil && stream.released(streamBodyCloseWait) {
				p.drain(req)
			}
			return false
		}
		return p.reject(bw, req, s, refUpstreamFailed, upstreamError(err, red), &l)
	}
	defer resp.Body.Close()
	p.RecordUpstreamDetail(cred.ID, cred.Stamp(), resp.StatusCode, elevenLabsMissingPermission(req, u.Hostname(), resp))
	// A changed password or revoked grant ends the access token with the sign-in.
	// The next request exchanges the root and gets the refusal that says so.
	if (onWorkspace || s.searchConsole) && resp.StatusCode == http.StatusUnauthorized {
		p.google.Forget(googleCacheKey, sent)
	}
	// The mint guard (docs/design/aws-proxy.md §8): no byte of an IAM, STS or
	// SSM answer that carries a new credential leaves, whatever the gate
	// decided. 403, since the SDK retries a 5xx, and a retry would mint again.
	// It reads only whole answers: a slice can hold a credential's value
	// without the marker before it (C64).
	guarded := s.aws != nil && s.aws.MintGuarded() || s.gcp != nil && s.gcp.MintGuarded(u.Path) ||
		s.azure != nil && s.azure.MintGuarded(req.Method, u.Path)
	if guarded && (resp.StatusCode == http.StatusPartialContent || len(resp.Header.Values("Content-Range")) > 0) {
		return p.reject(bw, req, s, refMintGuardPartial, "partial answer, upstream status "+strconv.Itoa(resp.StatusCode), &l)
	}
	// An object read's encoded answer is the stored object: AWS never writes
	// the credential into it, and a redaction would corrupt the object and its
	// checksum (C63).
	if s.aws != nil && sigv4.ObjectRead(req.Method, u) && resp.StatusCode < 300 && undecodedEncoding(req, resp) {
		p.logRequest(l, "allow", resp.StatusCode, "")
		return writeObject(bw, req, resp, red) == nil && keep
	}
	if undecodedEncoding(req, resp) {
		if len(createdIDPath) > 0 {
			p.reportNotCreated(ctx, requestID, resp.StatusCode)
		} else if hetznerCreate && p.gate != nil {
			_ = p.gate.ReportHetznerCreateOutcome(ctx, gate.HetznerCreateOutcome{RequestID: requestID, Status: resp.StatusCode, Ambiguous: true})
		}
		return p.reject(bw, req, s, refUpstreamEncoding, "", &l)
	}
	if len(createdIDPath) > 0 {
		p.reportCreated(ctx, requestID, createdIDPath, resp)
	} else if hetznerCreate && p.gate != nil {
		p.reportHetznerCreate(ctx, requestID, resp)
	}
	if guarded {
		data, err := io.ReadAll(io.LimitReader(resp.Body, MintGuardMaxBytes+1))
		if err != nil {
			return p.reject(bw, req, s, refUpstreamFailed, upstreamError(err, red), &l)
		}
		if len(data) > MintGuardMaxBytes {
			return p.reject(bw, req, s, refMintGuardTooLarge, "", &l)
		}
		if s.azure != nil {
			if m := azure.MintMember(data); m != "" {
				clear(data)
				return p.rejectWith(bw, req, s, refAzureMintGuard, refAzureMintGuard.messageWith(req, "{member}", m), "", &l)
			}
		}
		m := ""
		switch {
		case s.aws != nil:
			m = sigv4.MintMarker(data)
		case s.gcp != nil:
			m = s.gcp.MintMarker(u.Path, data)
		}
		if m != "" {
			clear(data)
			return p.reject(bw, req, s, refMintGuard, "marker "+m, &l)
		}
		resp.Body = io.NopCloser(bytes.NewReader(data))
	}
	if perms, ok := githubMissingPermission(req, cred, resp); ok {
		msg := refGitHubTokenPermission.messageWith(req, "{credential}", cred.ID, "{permissions}", perms)
		spec := refusals[refGitHubTokenPermission]
		p.logRequest(l, spec.logAs, spec.status, "github token missing permission")
		p.writeRefusal(bw, req, refGitHubTokenPermission, msg, s)
		return false
	}
	if effectiveGate == mcp.Gate && mcpObserve && resp.StatusCode == http.StatusOK && len(candidates) == 1 {
		resp.Body = mcp.NewObserver(resp.Body, p.mcpSchemas, cred.ID, cred.Stamp(), resp.Header.Get("Content-Type"))
	}
	p.logRequest(l, "allow", resp.StatusCode, "")
	if writeUpstream(bw, req, resp, red) != nil || !keep || p.isStopping() {
		return false
	}
	// A streamed body the transport has not closed after reading to its end
	// may still be in use or leave unread bytes on the connection.
	if stream != nil {
		if bw.Flush() != nil {
			return false
		}
		return stream.done(streamBodyCloseWait)
	}
	return true
}

// drainUnasked reads into nothing the body of a stream route request the
// gate refused, at most MaxBodyBytes, unless the client waits for 100
// Continue and so sends none: a client still sending reads the refusal
// instead of a reset connection.
func (p *Proxy) drainUnasked(req *http.Request) {
	if req.Header.Get("Expect") == "" {
		p.drain(req)
	}
}

// drain reads req's body into nothing, up to MaxBodyBytes of it and for
// about bodyIdle.
func (p *Proxy) drain(req *http.Request) {
	end, buf := time.Now().Add(p.bodyIdle), make([]byte, 32<<10)
	for left := p.cfg.MaxBodyBytes; left > 0 && time.Now().Before(end); {
		n, err := req.Body.Read(buf)
		if err != nil {
			return
		}
		left -= int64(n)
	}
}

// streamedBody is a stream route request's body as the upstream request
// reads it. Close leaves the client connection open so the next request can
// read on after it, and signals that the transport has stopped reading.
type streamedBody struct {
	r io.Reader
	// check, when set, is run at the first Read, then every every, and at the
	// body's end: the request ends with the fault it returns, kept in ended,
	// and upstream never gets the body's end.
	check   func() *fault
	every   time.Duration
	checked time.Time
	ended   *atomic.Pointer[fault]
	// digest, when set, is checked before the body's last bytes go on.
	digest *bodyDigest

	eof    atomic.Bool
	closed chan struct{}
	once   sync.Once
}

// bodyDigest is the SHA-256 a streamed body of a known length must have.
// While the bytes do not hash to sum, the last read of them returns an error
// in place of its bytes, so upstream gets a body shorter than its
// Content-Length and stores nothing.
type bodyDigest struct {
	sum   string
	left  int64
	hash  hash.Hash
	fault fault
}

// take adds b, the next bytes of the body, and reports whether they may go on.
func (d *bodyDigest) take(b []byte) bool {
	d.hash.Write(b)
	d.left -= int64(len(b))
	return d.left > 0 || d.left == 0 && hex.EncodeToString(d.hash.Sum(nil)) == d.sum
}

func newStreamedBody(r io.Reader) *streamedBody {
	return &streamedBody{r: r, closed: make(chan struct{})}
}

func (b *streamedBody) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		b.ended.Store(&fault{kind: refBodyStalled, msg: refBodyStalled.message(nil)})
	}
	last := errors.Is(err, io.EOF)
	if b.digest != nil && n > 0 {
		if !b.digest.take(p[:n]) {
			b.ended.Store(&b.digest.fault)
			return 0, errEnded
		}
		last = last || b.digest.left == 0
	}
	if b.check != nil && (time.Since(b.checked) >= b.every || last) {
		if f := b.check(); f != nil {
			b.ended.Store(f)
			return 0, errEnded
		}
		b.checked = time.Now()
	}
	if errors.Is(err, io.EOF) {
		b.eof.Store(true)
	}
	return n, err
}

func (b *streamedBody) Close() error {
	b.once.Do(func() { close(b.closed) })
	return nil
}

// done waits up to wait for the transport to close the body, then reports
// whether the body was read to its end.
func (b *streamedBody) done(wait time.Duration) bool {
	return b.released(wait) && b.eof.Load()
}

// released waits up to wait for the transport to close the body, and reports
// whether it did.
func (b *streamedBody) released(wait time.Duration) bool {
	select {
	case <-b.closed:
		return true
	default:
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-b.closed:
		return true
	case <-t.C:
		return false
	}
}

// MintGuardMaxBytes bounds the answer the mint guard buffers: the fetch
// listener's bound, fetch.DefaultMaxResponseBytes, to which a test in
// internal/fetch pins it, since that package imports this one.
const MintGuardMaxBytes = 8 << 20

// FitsHost reports whether c fits a host on the sigv4 host table (onTable) or
// off it: on the table, c carries the gate aws and every injection of c is
// sigv4; off it, c carries another gate or none.
func FitsHost(c store.Credential, onTable bool) bool {
	if !onTable {
		return c.Gate != sigv4.Gate
	}
	return c.Gate == sigv4.Gate && len(c.Inject) > 0 &&
		!slices.ContainsFunc(c.Inject, func(i store.Injection) bool { return i.Scheme != store.SchemeSigV4 })
}

// fitsR2 reports whether c fits an R2 S3 host: it carries the gate cloudflare
// and every injection of c is sigv4.
func fitsR2(c store.Credential) bool {
	return c.Gate == cloudflare.Gate && len(c.Inject) > 0 &&
		!slices.ContainsFunc(c.Inject, func(i store.Injection) bool { return i.Scheme != store.SchemeSigV4 })
}

// fitsGoogle reports whether c fits a host on the Google host table (onTable)
// or off it: on the table, c carries the gate gcp and every injection of c is
// google_oauth; off it, c carries another gate or none. Google's token host is
// served before this check (serveGoogleToken).
func fitsGoogle(c store.Credential, onTable bool) bool {
	if !onTable {
		return c.Gate != gcp.Gate
	}
	return c.Gate == gcp.Gate && onlyGoogleOAuth(c)
}

// fitsWorkspace is fitsGoogle for a Google Workspace host (onHost) and the
// gate googleworkspace, whose credential also holds its Google grant.
func fitsWorkspace(c store.Credential, onHost bool) bool {
	if !onHost {
		return c.Gate != workspace.Gate
	}
	return c.Gate == workspace.Gate && c.GoogleGrant != nil && onlyGoogleOAuth(c)
}

// fitsSearchConsole reports whether c fits searchconsole.googleapis.com
// (onHost) or another host: on Search Console, c carries no gate and every
// injection is google_oauth; off it (outside Google's token host, served
// earlier), an ungated google_oauth credential never attaches.
func fitsSearchConsole(c store.Credential, onHost bool) bool {
	if !onHost {
		return !(c.Gate == "" && onlyGoogleOAuth(c))
	}
	return c.Gate == "" && onlyGoogleOAuth(c)
}

func onlyGoogleOAuth(c store.Credential) bool {
	return len(c.Inject) > 0 && !slices.ContainsFunc(c.Inject, func(i store.Injection) bool { return i.Scheme != store.SchemeGoogleOAuth })
}

func sealsGoogleRoot(c store.Credential) bool {
	return workspace.SealsRoot(c.Gate) || (c.Gate == "" && onlyGoogleOAuth(c))
}

// googleTokenKey names cred and its stamp to the exchanger.
func googleTokenKey(cred store.Credential) string { return cred.ID + ":" + cred.Stamp() }

// googleToken returns the Google access token for cred, whose secret is its
// Google root, and the root's secret members for the scrub; or nil and the
// refusal (docs/design/google-cloud.md §2.2). The caller clears the token.
func (p *Proxy) googleToken(ctx context.Context, cred store.Credential, secret []byte) ([]byte, [][]byte, refusal) {
	token, secrets, _, kind := p.googleTokenFor(ctx, cred, secret, "", false)
	return token, secrets, kind
}

// googleTokenFor is googleToken with Search Console scope selection: for a
// service account on searchconsole.googleapis.com, read queries (GET, HEAD,
// POST) request webmasters.readonly and passkey-approved writes (PUT, DELETE)
// request webmasters, cached under separate keys.
func (p *Proxy) googleTokenFor(ctx context.Context, cred store.Credential, secret []byte, method string, searchConsole bool) ([]byte, [][]byte, string, refusal) {
	root, err := gcp.ParseRoot(secret)
	if err != nil {
		return nil, nil, "", refCredentialUnavailable
	}
	var scopes []string
	cacheKey, mode := googleTokenKey(cred), ""
	if searchConsole && root.Kind == gcp.KindAuthorizedUser {
		mode = counters.SearchConsoleAuthorizedUser
	}
	switch {
	case cred.Gate == workspace.Gate:
		if cred.GoogleGrant == nil {
			return nil, nil, "", refCredentialUnavailable
		}
		scopes = cred.GoogleGrant.Scopes
	case searchConsole && root.Kind == gcp.KindServiceAccount:
		switch method {
		case http.MethodGet, http.MethodHead, http.MethodPost:
			scopes = []string{gcp.ScopeWebmastersReadOnly}
			cacheKey += ":webmasters.readonly"
			mode = counters.SearchConsoleRead
		default:
			scopes = []string{gcp.ScopeWebmasters}
			cacheKey += ":webmasters"
			mode = counters.SearchConsoleWrite
		}
	}
	token, err := p.google.CountedToken(ctx, cacheKey, root, scopes, func() { p.cfg.Counters.SearchConsoleToken(mode) })
	switch {
	case errors.Is(err, gcp.ErrRootRefused) && cred.Gate == workspace.Gate:
		return nil, nil, "", refWorkspaceRootRefused
	case errors.Is(err, gcp.ErrRootRefused):
		return nil, nil, "", refGoogleRootRefused
	case errors.Is(err, gcp.ErrCleared):
		return nil, nil, "", p.lockedRefusal()
	case err != nil:
		return nil, nil, "", refGoogleExchange
	}
	return token, root.Secrets(), cacheKey, 0
}

// serveGoogleToken answers a request on Google's token host itself and
// forwards nothing: the refresh of one of the token's placeholders of the
// gates gcp and googleworkspace gets
// the token endpoint answer, anything else refGoogleToken
// (docs/design/google-cloud.md §2.3).
func (p *Proxy) serveGoogleToken(bw *bufio.Writer, req *http.Request, s *session, tok store.Token, l requestLog) bool {
	candidates, kind, detail := p.match(tok, req, s.host, false, pickGoogleAll)
	if candidates == nil {
		return p.reject(bw, req, s, kind, detail, &l)
	}
	if req.Method != http.MethodPost || req.RequestURI != "/token" {
		return p.reject(bw, req, s, refGoogleToken, "", &l)
	}
	body, held, kind, err := p.readBody(bw, req)
	if err != nil {
		return p.reject(bw, req, s, kind, "", &l)
	}
	defer p.bodies.give(held)
	// C7's one parse of a body bound upstream: the refresh token is compared
	// and never logged, and the body is zeroed. A real refresh token, from
	// an ADC file left on the machine, lives on in Go strings until the
	// collector takes them.
	placeholder, ok := gcp.RefreshPlaceholder(req.Header, body)
	clear(body)
	if !ok {
		return p.reject(bw, req, s, refGoogleToken, "", &l)
	}
	i := slices.IndexFunc(candidates, func(c store.Credential) bool {
		return sealsGoogleRoot(c) && c.Placeholder != "" && c.Placeholder == placeholder
	})
	if i < 0 {
		return p.reject(bw, req, s, refGoogleRealRefresh, "", &l)
	}
	if !p.cfg.Vault.Unlocked() {
		return p.reject(bw, req, s, p.lockedRefusal(), "", &l)
	}
	l.credential = candidates[i].ID
	p.logRequest(l, "allow", http.StatusOK, "token endpoint answer")
	keep := !req.Close && req.ProtoAtLeast(1, 1)
	return writeSimple(bw, req, http.StatusOK, "application/json", gcp.TokenAnswer(placeholder), !keep) == nil && keep
}

// fitsAzure is fitsGoogle for a host on the Azure host table, the gate azure
// and azure_oauth.
func fitsAzure(c store.Credential, onTable bool) bool {
	if !onTable {
		return c.Gate != azure.Gate
	}
	return c.Gate == azure.Gate && len(c.Inject) > 0 &&
		!slices.ContainsFunc(c.Inject, func(i store.Injection) bool { return i.Scheme != store.SchemeAzureOAuth })
}

// azureToken returns the Entra access token for cred on host's audience, and
// its root's secret members for the scrub; or nil and the refusal, whose
// reason may name {credential}. secret is cred's Azure root. The caller
// clears the token.
func (p *Proxy) azureToken(ctx context.Context, cred store.Credential, host string, secret []byte) ([]byte, [][]byte, refusal) {
	token, secrets, err := p.AzureToken(ctx, cred, host, secret)
	switch {
	case errors.Is(err, azure.ErrRoot):
		return nil, nil, refCredentialUnavailable
	case errors.Is(err, azure.ErrRootRefused):
		return nil, nil, refAzureRootRefused
	case errors.Is(err, ErrVaultLocked):
		return nil, nil, p.lockedRefusal()
	case err != nil:
		return nil, nil, refAzureExchange
	}
	return token, secrets, 0
}

// AzureToken is azureToken with an error, for the fetch listener, which shares
// the tokens held here (fetch.AzureTokens).
func (p *Proxy) AzureToken(ctx context.Context, cred store.Credential, host string, secret []byte) ([]byte, [][]byte, error) {
	row, ok := azure.Lookup(host)
	if !ok {
		return nil, nil, errors.New("not a host of the Azure host table")
	}
	root, err := azure.ParseRoot(secret)
	if err != nil {
		return nil, nil, err
	}
	token, err := p.azure.Token(ctx, cred.ID+":"+cred.Stamp(), row.Audience, root)
	if errors.Is(err, azure.ErrCleared) {
		return nil, nil, ErrVaultLocked
	}
	if err != nil {
		return nil, nil, err
	}
	return token, root.Secrets(), nil
}

// serveAzureToken answers a request on Entra's token host itself: a client
// credentials grant whose client secret is one of the token's azure
// placeholders, for a scope of the audience table, gets the token endpoint
// answer. Public discovery documents pass through with no credential, and
// anything else is refused.
func (p *Proxy) serveAzureToken(ctx context.Context, bw *bufio.Writer, req *http.Request, s *session, tok store.Token, l requestLog) bool {
	u, err := exactURL("https", s.urlHost, req.RequestURI)
	if err != nil {
		return p.reject(bw, req, s, refTargetNotExact, "", &l)
	}
	if azure.IsDiscovery(req.Method, u) {
		return p.forwardUncredentialed(ctx, bw, req, s, l, azure.DeclaredNames, "discovery document")
	}
	if !azure.IsTokenRequest(req.Method, u) {
		return p.reject(bw, req, s, refAzureToken, "", &l)
	}
	candidates, kind, detail := p.match(tok, req, s.host, false, pickAzureAll)
	if candidates == nil {
		return p.reject(bw, req, s, kind, detail, &l)
	}
	body, held, kind, err := p.readBody(bw, req)
	if err != nil {
		return p.reject(bw, req, s, kind, "", &l)
	}
	defer p.bodies.give(held)
	// As serveGoogleToken: the client secret is compared and never logged, and
	// the body is zeroed. A real one lives on in Go strings until the
	// collector takes them.
	grant, ok := azure.ParseGrant(req.Header, body)
	clear(body)
	if !ok {
		return p.reject(bw, req, s, refAzureToken, "", &l)
	}
	i := slices.IndexFunc(candidates, func(c store.Credential) bool {
		return c.Placeholder != "" && c.Placeholder == grant.ClientSecret
	})
	switch {
	case i < 0 && p.isPlaceholder(grant.ClientSecret):
		return p.reject(bw, req, s, refAzureToken, "a placeholder of no credential of this token", &l)
	case i < 0:
		return p.reject(bw, req, s, refAzureRealSecret, "", &l)
	case !azure.ScopeAllowed(grant.Scope):
		return p.reject(bw, req, s, refAzureScope, "", &l)
	case !p.cfg.Vault.Unlocked():
		return p.reject(bw, req, s, p.lockedRefusal(), "", &l)
	}
	l.credential = candidates[i].ID
	p.logRequest(l, "allow", http.StatusOK, "token endpoint answer")
	keep := !req.Close && req.ProtoAtLeast(1, 1)
	return writeSimple(bw, req, http.StatusOK, "application/json", azure.TokenAnswer(grant.ClientSecret), !keep) == nil && keep
}

// azureCredentials returns the stored credentials with gate azure that tok
// may use.
func (p *Proxy) azureCredentials(tok store.Token) []store.Credential {
	var out []store.Credential
	for _, c := range p.cfg.Credentials.Credentials() {
		if c.Gate == azure.Gate && tok.MayUse(c.ID) {
			out = append(out, c)
		}
	}
	return out
}

// gcpCredentials returns the stored credentials with gate gcp that tok may
// use, sorted by ID for deterministic refusal wording.
func (p *Proxy) gcpCredentials(tok store.Token) []store.Credential {
	var out []store.Credential
	for _, c := range p.cfg.Credentials.Credentials() {
		if c.Gate == gcp.Gate && tok.MayUse(c.ID) {
			out = append(out, c)
		}
	}
	slices.SortFunc(out, func(a, b store.Credential) int { return strings.Compare(a.ID, b.ID) })
	return out
}

// gcpTokenCandidates returns every trimmed auth value req carries in any
// Authorization header (under any scheme, with spaces or tabs, including Basic
// password decoding) or in an access_token or oauth_token query parameter.
func gcpTokenCandidates(req *http.Request) []string {
	var out []string
	for _, raw := range req.Header.Values("Authorization") {
		v := strings.TrimSpace(authorizationValue(raw))
		if v != "" {
			out = append(out, v)
		}
		trimmed := strings.TrimSpace(raw)
		if i := strings.IndexAny(trimmed, " \t"); i > 0 {
			word := trimmed[:i]
			rest := strings.TrimSpace(trimmed[i+1:])
			if rest != "" && rest != v {
				out = append(out, rest)
			}
			if strings.EqualFold(word, "Basic") && rest != "" {
				if pair, err := base64.StdEncoding.DecodeString(rest); err == nil {
					if _, pw, ok := strings.Cut(string(pair), ":"); ok {
						if pw = strings.TrimSpace(pw); pw != "" && pw != v {
							out = append(out, pw)
						}
					}
				}
			}
		}
	}
	if req.URL != nil && req.URL.RawQuery != "" {
		if q, err := url.ParseQuery(req.URL.RawQuery); err == nil {
			for k, vals := range q {
				name := strings.TrimPrefix(k, "$")
				if name != "access_token" && name != "oauth_token" {
					continue
				}
				for _, v := range vals {
					if v = strings.TrimSpace(v); v != "" {
						out = append(out, v)
					}
				}
			}
		} else {
			// Malformed queries (e.g. containing ';') still fail closed by
			// scanning raw '&'/';'-separated pairs.
			for _, part := range strings.FieldsFunc(req.URL.RawQuery, func(r rune) bool { return r == '&' || r == ';' }) {
				k, v, ok := strings.Cut(part, "=")
				if !ok {
					continue
				}
				if dk, err := url.QueryUnescape(k); err == nil {
					k = dk
				}
				name := strings.TrimPrefix(k, "$")
				if name != "access_token" && name != "oauth_token" {
					continue
				}
				if dv, err := url.QueryUnescape(v); err == nil {
					v = dv
				}
				if v = strings.TrimSpace(v); v != "" {
					out = append(out, v)
				}
			}
		}
	}
	return out
}

// isGCPPlaceholderValue reports whether v is a gcp placeholder: prefixed with
// "scro-gcp-" or "cram-gcp-" (directly or as the third segment of a
// JWT-shaped placeholder), or equal to any stored gcp credential's
// placeholder.
func (p *Proxy) isGCPPlaceholderValue(v string) bool {
	if v == "" {
		return false
	}
	if strings.HasPrefix(v, "scro-gcp-") || strings.HasPrefix(v, "cram-gcp-") {
		return true
	}
	if tail, ok := store.JWTPlaceholderTail(v); ok && (strings.HasPrefix(tail, "scro-gcp-") || strings.HasPrefix(tail, "cram-gcp-")) {
		return true
	}
	return slices.ContainsFunc(p.cfg.Credentials.Credentials(), func(c store.Credential) bool {
		return c.Gate == gcp.Gate && c.Placeholder != "" && c.Placeholder == v
	})
}

// carriesGCPPlaceholder reports whether req carries a gcp placeholder in any
// Authorization header (under any scheme, with extra whitespace or duplicate
// headers) or in an access_token or oauth_token query parameter.
func (p *Proxy) carriesGCPPlaceholder(req *http.Request) bool {
	return slices.ContainsFunc(gcpTokenCandidates(req), p.isGCPPlaceholderValue)
}

// refuseUnlistedGoogle refuses a gcp placeholder sent to a *.googleapis.com
// host that no credential of tok names, so the placeholder never leaks
// upstream to Google for an opaque 401.
func (p *Proxy) refuseUnlistedGoogle(bw *bufio.Writer, req *http.Request, s *session, tok store.Token, l requestLog) bool {
	creds := p.gcpCredentials(tok)
	if len(creds) == 0 {
		return p.reject(bw, req, s, refNotAllowed, "", &l)
	}
	cred := creds[0]
	for _, cand := range gcpTokenCandidates(req) {
		if i := slices.IndexFunc(creds, func(c store.Credential) bool { return c.Placeholder != "" && c.Placeholder == cand }); i >= 0 {
			cred = creds[i]
			break
		}
	}
	if _, ok := gcp.Lookup(s.urlHost); ok {
		return p.rejectWith(bw, req, s, refGoogleUnnamedHost, refGoogleUnnamedHost.messageWith(req, "{host}", s.urlHost, "{credential}", cred.ID), "", &l)
	}
	return p.rejectWith(bw, req, s, refGoogleUnlistedHost, refGoogleUnlistedHost.messageWith(req, "{host}", s.urlHost), "", &l)
}

// carriesPlaceholder reports whether h carries a placeholder in Authorization.
func (p *Proxy) carriesPlaceholder(h http.Header) bool {
	return slices.ContainsFunc(h.Values("Authorization"), func(v string) bool { return p.isPlaceholder(authorizationValue(v)) })
}

// refuseUnnamedVault refuses a placeholder sent to a Key Vault that no
// credential of the token names. The reason names the vault and the credential
// to add it to: the one whose placeholder the request carries, else the
// token's first.
func (p *Proxy) refuseUnnamedVault(bw *bufio.Writer, req *http.Request, s *session, tok store.Token, l requestLog) bool {
	creds := p.azureCredentials(tok)
	if len(creds) == 0 {
		return p.reject(bw, req, s, refNotAllowed, "", &l)
	}
	cred := creds[0]
	if c, ok := byBearer(creds, azure.Gate, req.Header); ok {
		cred = c
	}
	return p.rejectWith(bw, req, s, refAzureUnnamedVault, refAzureUnnamedVault.messageWith(req, "{vault}", s.azure.Vault, "{credential}", cred.ID), "", &l)
}

// forwardUncredentialed sends a request upstream with no credential and no
// gate call, with the forwarded headers plus extra, as a blind tunnel would
// carry it: a pass route, which what the client holds authorizes, and on a
// host of the Google or the Azure host table a request with no Authorization
// (docs/design/google-cloud.md §3), whose session is terminated only for a
// token that may use a credential on the host (newSession), a public read of
// a package registry (publicRegistryRead), and a discovery document on Entra's
// token host.
func (p *Proxy) forwardUncredentialed(ctx context.Context, bw *bufio.Writer, req *http.Request, s *session, l requestLog, extra []string, why string) bool {
	fwd, err := forwarded(req.Header, headerSet{names: extra})
	if err != nil {
		return p.reject(bw, req, s, headerRefusal(err), "", &l)
	}
	return p.forwardBare(ctx, bw, req, s, l, headerFrom(fwd), why)
}

// carriesOwnLogin reports whether req carries a login of the agent machine's
// own on host, where scro gates nothing: credentials name host and none
// carries a gate or ask rules, and of the values req carries in Authorization
// and in each header a preset or a credential on host injects into, one is
// set to other than a credential's identifier. A placeholder (isPlaceholder)
// in one of those headers, or in a query parameter a credential on host
// fills, makes it none.
func (p *Proxy) carriesOwnLogin(req *http.Request, host string) bool {
	h := req.Header
	creds := p.namingHost(host)
	if len(creds) == 0 || slices.ContainsFunc(creds, gatesRequests) {
		return false
	}
	names := append([]string{"Authorization"}, presetKeyHeaders[host]...)
	var identifiers []string
	for _, c := range creds {
		if inj, err := InjectionFor(c, host); err == nil {
			if slices.ContainsFunc(placedInQuery(req, inj), p.isPlaceholder) {
				return false
			}
			names = append(names, inj.Headers()...)
			identifiers = append(identifiers, identifierValues(c, inj)...)
		}
	}
	own := false
	for _, name := range names {
		for _, v := range h.Values(name) {
			if strings.EqualFold(name, "Authorization") {
				var user string
				user, v = authorizationValues(v)
				if p.isPlaceholder(user) {
					return false
				}
			}
			if p.isPlaceholder(v) {
				return false
			}
			own = own || v != "" && !slices.Contains(identifiers, v)
		}
	}
	return own
}

// placeholderWord matches "scro", or "cram" in a placeholder made before the
// rename, as a word: with no letter or digit beside it, as in "token=scro".
// Every placeholder the vault page builds and every preset's holds one. A
// random token holds "scro" or "cram" somewhere about once in 90,000 (an
// estimate for 100 base64url characters), and as a word about a thousand
// times less often.
var placeholderWord = regexp.MustCompile(`(^|[^A-Za-z0-9])(scro|cram)($|[^A-Za-z0-9])`)

// isPlaceholder reports whether v stands for a credential: it holds
// placeholderWord, which a stale placeholder or one of another host's
// credential does too, or it is a stored credential's placeholder. It does not
// go by store.ValidatePlaceholder's shape, which a real token whose random
// part holds "scro" passes. A placeholder is compared and never logged.
func (p *Proxy) isPlaceholder(v string) bool {
	if placeholderWord.MatchString(v) {
		return true
	}
	return v != "" && slices.ContainsFunc(p.cfg.Credentials.Credentials(), func(c store.Credential) bool { return c.Placeholder == v })
}

// presetKeyHeaders maps each host a preset injects a header into to the
// names of those headers, where a client of the service sends a key of its
// own too, such as x-api-key on api.anthropic.com.
var presetKeyHeaders = func() map[string][]string {
	out := map[string][]string{}
	for _, pr := range presets.All() {
		for _, inj := range pr.Inject {
			if h, err := allowlist.CanonicalHost(inj.Host); err == nil && inj.Scheme == store.SchemeHeader {
				out[h] = append(out[h], inj.Name)
			}
		}
	}
	return out
}()

// authorizationValue is the secret an Authorization value carries: the
// password of Basic, what follows any other scheme word, or the whole value.
func authorizationValue(v string) string {
	_, value := authorizationValues(v)
	return value
}

// authorizationValues is the user and secret an Authorization value carries:
// the user and password of Basic, or "" and what follows any other scheme
// word (or the whole value).
func authorizationValues(v string) (string, string) {
	word, rest, ok := strings.Cut(v, " ")
	if !ok {
		return "", v
	}
	rest = strings.TrimLeft(rest, " ")
	if !strings.EqualFold(word, "Basic") {
		return "", rest
	}
	pair, err := base64.StdEncoding.DecodeString(rest)
	if err != nil {
		return "", rest
	}
	user, password, _ := strings.Cut(string(pair), ":")
	return user, password
}

// ownLoginReason is the request log reason of an own login sent upstream.
const ownLoginReason = "own login"

// serveOwnLogin sends a request that carries the agent machine's own login
// upstream with every header the client sent but those for this hop, and no
// credential and no gate call, as a blind tunnel would carry it. The token is
// checked as a CONNECT checks it, so the vault may be locked.
func (p *Proxy) serveOwnLogin(ctx context.Context, bw *bufio.Writer, req *http.Request, s *session, l requestLog) bool {
	tok, err := p.sessionToken(s, false)
	if expired, ok := errors.AsType[tokenExpiredError](err); ok {
		return p.rejectWith(bw, req, s, refTokenExpired, expiredMessage(expired.at), "", &l)
	}
	if err != nil {
		return p.reject(bw, req, s, refTokenInvalid, err.Error(), &l)
	}
	l.agent = tok.CanonicalAgentID()
	h := req.Header.Clone()
	for _, name := range connectionTokens(h.Values("Connection")) {
		h.Del(name)
	}
	// Accept-Encoding goes too: the transport asks for gzip and decodes it,
	// so no answer arrives encoded (D84). readBody answered Expect.
	for _, name := range []string{"Connection", "Keep-Alive", "Proxy-Authorization", "Proxy-Authenticate", "Proxy-Connection",
		"Te", "Trailer", "Transfer-Encoding", "Upgrade", "Expect", "Accept-Encoding", requestOptionsHeader} {
		h.Del(name)
	}
	if _, ok := h["User-Agent"]; !ok {
		h["User-Agent"] = []string{""}
	}
	return p.forwardBare(ctx, bw, req, s, l, h, ownLoginReason)
}

// serveOwnUpgrade relays a non-placeholder bodyless GET HTTP/1.1 Upgrade
// request (such as a WebSocket handshake on an unlisted *.googleapis.com host)
// upstream with the client's own headers and no credential, as a blind tunnel
// would carry it. Buffered client bytes are spliced upstream ONLY after
// upstream answers 101 Switching Protocols, so a pipelined placeholder request
// after a rejected Upgrade cannot slip through. The token is checked as
// CONNECT checks it, so the vault may be locked.
func (p *Proxy) serveOwnUpgrade(ctx context.Context, bw *bufio.Writer, req *http.Request, s *session, l requestLog) bool {
	tok, err := p.sessionToken(s, false)
	if expired, ok := errors.AsType[tokenExpiredError](err); ok {
		return p.rejectWith(bw, req, s, refTokenExpired, expiredMessage(expired.at), "", &l)
	}
	if err != nil {
		return p.reject(bw, req, s, refTokenInvalid, err.Error(), &l)
	}
	l.agent = tok.CanonicalAgentID()
	if req.Method != http.MethodGet || req.ContentLength > 0 || len(req.TransferEncoding) > 0 {
		return p.rejectWith(bw, req, s, refSocketMalformed, refSocketMalformed.messageWith(req, "{what}", "own-login upgrade must be a bodyless GET"), "", &l)
	}
	if p.isStopping() {
		return p.reject(bw, req, s, refRestarting, "", &l)
	}
	watchCtx := s.watch.start(ctx)
	reqCtx, cancelReq := p.stopContext(watchCtx, nil)
	defer cancelReq()
	raw, err := p.dialTunnel(reqCtx, s.name, s.host)
	if err != nil {
		s.watch.stop()
		if clientGone(watchCtx) {
			p.logRequest(l, "abandoned", 0, errClientGone.Error())
			return false
		}
		if p.isStopping() {
			return p.reject(bw, req, s, refRestarting, "", &l)
		}
		return p.reject(bw, req, s, refUpstreamFailed, upstreamError(err, nil), &l)
	}
	up := tls.Client(raw, &tls.Config{
		ServerName: s.name,
		RootCAs:    p.cfg.UpstreamRoots,
		NextProtos: []string{"http/1.1"},
		MinVersion: tls.VersionTLS12,
	})
	up.SetDeadline(time.Now().Add(handshakeTimeout))
	if err := up.HandshakeContext(reqCtx); err != nil {
		up.Close()
		s.watch.stop()
		if clientGone(watchCtx) {
			p.logRequest(l, "abandoned", 0, errClientGone.Error())
			return false
		}
		if p.isStopping() {
			return p.reject(bw, req, s, refRestarting, "", &l)
		}
		return p.reject(bw, req, s, refUpstreamFailed, upstreamError(err, nil), &l)
	}
	if !p.track(up, false) {
		up.Close()
		s.watch.stop()
		return p.reject(bw, req, s, refRestarting, "", &l)
	}
	defer p.untrack(up, false)
	defer up.Close()
	var head bytes.Buffer
	head.WriteString(req.Method + " " + req.RequestURI + " HTTP/1.1\r\n")
	host := req.Host
	if host == "" {
		host = s.urlHost
	}
	head.WriteString("Host: " + host + "\r\n")
	h := req.Header.Clone()
	for _, name := range []string{"Content-Length", "Expect", "Keep-Alive", "Proxy-Authorization", "Proxy-Authenticate", "Proxy-Connection", "Te", "Trailer", "Transfer-Encoding", requestOptionsHeader} {
		h.Del(name)
	}
	h.Write(&head)
	head.WriteString("\r\n")

	// Bound upstream write + response header read and cancel promptly on client
	// disconnect or proxy Shutdown.
	up.SetDeadline(time.Now().Add(upgradeResponseTimeout))
	readDone := make(chan struct{})
	cancelDone := make(chan struct{})
	go func() {
		defer close(cancelDone)
		select {
		case <-reqCtx.Done():
			_ = up.SetDeadline(time.Unix(1, 0))
			_ = up.Close()
		case <-readDone:
		}
	}()
	_, writeErr := up.Write(head.Bytes())
	var upBR *bufio.Reader
	var resp *http.Response
	var readErr error
	if writeErr == nil {
		upBR = bufio.NewReader(up)
		resp, readErr = http.ReadResponse(upBR, req)
	}
	close(readDone)
	<-cancelDone
	s.watch.stop()
	if clientGone(watchCtx) {
		if resp != nil {
			resp.Body.Close()
		}
		p.logRequest(l, "abandoned", 0, errClientGone.Error())
		return false
	}
	if p.isStopping() {
		if resp != nil {
			resp.Body.Close()
		}
		return p.reject(bw, req, s, refRestarting, "", &l)
	}
	if writeErr != nil {
		return p.reject(bw, req, s, refUpstreamFailed, upstreamError(writeErr, nil), &l)
	}
	if readErr != nil {
		return p.reject(bw, req, s, refUpstreamFailed, upstreamError(readErr, nil), &l)
	}
	resp.Header.Del("Scro-Approval-Id")
	resp.Header.Del("Scro-Approval-Url")
	p.cfg.Counters.OwnLoginRequest(presets.CounterNameOfHost(s.host))
	p.logRequest(l, "allow", resp.StatusCode, "own login upgrade")
	if resp.StatusCode != http.StatusSwitchingProtocols {
		defer resp.Body.Close()
		// Close without splicing buffered client bytes so a pipelined request
		// after a rejected Upgrade never reaches upstream uninspected.
		resp.Close = true
		_ = resp.Write(bw)
		return false
	}
	up.SetDeadline(time.Time{})
	var respHead bytes.Buffer
	respHead.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	resp.Header.Write(&respHead)
	respHead.WriteString("\r\n")
	if _, err := bw.Write(respHead.Bytes()); err != nil || bw.Flush() != nil {
		return false
	}
	var once sync.Once
	closeBoth := func() {
		once.Do(func() {
			_ = up.SetDeadline(time.Unix(1, 0))
			_ = s.watch.conn.SetDeadline(time.Unix(1, 0))
			up.Close()
			s.watch.conn.Close()
		})
	}
	done := make(chan struct{})
	stopDone := make(chan struct{})
	go func() {
		defer close(stopDone)
		select {
		case <-p.stopping:
			closeBoth()
		case <-done:
		}
	}()
	go func() {
		defer close(done)
		io.Copy(up, s.watch.br)
		closeBoth()
	}()
	io.Copy(s.watch.conn, upBR)
	closeBoth()
	<-done
	<-stopDone
	return false
}

// forwardBare sends req upstream with header and no credential, reading its
// body inside the body budget, and relays the answer.
func (p *Proxy) forwardBare(ctx context.Context, bw *bufio.Writer, req *http.Request, s *session, l requestLog, header http.Header, why string) bool {
	urlStr := "https://" + s.urlHost + req.RequestURI
	u, err := exactURL("https", s.urlHost, req.RequestURI)
	if err != nil {
		return p.reject(bw, req, s, refTargetNotExact, "", &l)
	}
	body, held, kind, err := p.readBody(bw, req)
	if err != nil {
		return p.reject(bw, req, s, kind, "", &l)
	}
	defer p.bodies.give(held)
	keep := !req.Close && req.ProtoAtLeast(1, 1)
	ctx = s.watch.start(ctx)
	if p.isStopping() {
		return p.reject(bw, req, s, refRestarting, "", &l)
	}
	out, err := http.NewRequestWithContext(ctx, req.Method, urlStr, bytes.NewReader(body))
	if err != nil || out.URL.RequestURI() != u.RequestURI() {
		return p.reject(bw, req, s, refTargetNotExact, "", &l)
	}
	out.Header = header
	client := p.upstream
	if s.unlistedGoogle {
		client = p.publicUpstream
	}
	resp, err := client.Do(out)
	if clientGone(ctx) {
		if err == nil {
			resp.Body.Close()
		}
		p.logRequest(l, "abandoned", 0, errClientGone.Error())
		return false
	}
	if err != nil {
		return p.reject(bw, req, s, refUpstreamFailed, upstreamError(err, nil), &l)
	}
	defer resp.Body.Close()
	if why == ownLoginReason {
		p.cfg.Counters.OwnLoginRequest(presets.CounterNameOfHost(s.host))
	}
	if undecodedEncoding(req, resp) {
		return p.reject(bw, req, s, refUpstreamEncoding, "", &l)
	}
	p.logRequest(l, "allow", resp.StatusCode, why)
	return writeUpstream(bw, req, resp, nil) == nil && keep && !p.isStopping()
}

// undecodedEncoding reports whether resp would relay a body that still carries
// a Content-Encoding: the transport decodes only the gzip it asked for, asks
// for none on a Range request, and on the S3 rows decodes nothing, so the
// scrub would see encoded bytes (D84).
func undecodedEncoding(req *http.Request, resp *http.Response) bool {
	return len(resp.Header.Values("Content-Encoding")) > 0 && req.Method != http.MethodHead && bodyAllowed(resp.StatusCode)
}

// serveAgent forwards a /v1/agent/ request to the gate process with a signed
// agent id (docs/ARCHITECTURE.md "Agent identity").
func (p *Proxy) serveAgent(ctx context.Context, bw *bufio.Writer, req *http.Request, s *session, tok store.Token, l requestLog) bool {
	prefix := allowlist.Rule{Host: s.host, Methods: []string{"*"}, Path: "/v1/agent/**"}
	if !strings.HasPrefix(req.RequestURI, "/v1/agent/") ||
		!allowlist.Match(matchRequest(req, s.host, false), []allowlist.Rule{prefix}, nil).Allowed {
		return p.reject(bw, req, s, refAgentPath, "", &l)
	}
	fwd, err := forwarded(req.Header, headerSet{})
	if err != nil {
		return p.reject(bw, req, s, headerRefusal(err), "", &l)
	}
	base := p.cfg.GateProcess.URL
	target := base.Path + req.RequestURI
	u, err := exactURL(base.Scheme, base.Host, target)
	if err != nil {
		return p.reject(bw, req, s, refTargetNotExact, "", &l)
	}
	body, held, kind, err := p.readBody(bw, req)
	if err != nil {
		return p.reject(bw, req, s, kind, "", &l)
	}
	defer p.bodies.give(held)
	// The token may have ended while the body arrived.
	if tok, err = p.verifiedToken(s); err != nil {
		return p.refuseToken(bw, req, s, err, l)
	}
	keep := !req.Close && req.ProtoAtLeast(1, 1)
	ctx = s.watch.start(ctx)
	if req.Method == http.MethodPost && pathOnly(req.RequestURI) == agentMcpAuthorizePath && p.gate != nil {
		return p.serveAgentMcpAuthorize(ctx, bw, req, s, tok, body, l, keep)
	}
	gateCtx, cancelGate := p.stopContext(ctx, nil)
	// Do returns with the headers. Keep the Gate request alive through the body relay.
	defer cancelGate()
	out, err := http.NewRequestWithContext(gateCtx, req.Method, u.String(), bytes.NewReader(body))
	if err != nil || out.URL.RequestURI() != target {
		return p.reject(bw, req, s, refTargetNotExact, "", &l)
	}
	out.Header = headerFrom(fwd)
	ts := strconv.FormatInt(p.cfg.Now().Unix(), 10)
	secret := p.cfg.GateProcess.SeamSecret.Reveal()
	red, releaseRed, err := p.compileRedactor(gateCtx, redact.Spec{Seeds: [][]byte{[]byte(secret)}}, nil)
	if err != nil {
		if clientGone(ctx) {
			p.logRequest(l, "abandoned", 0, errClientGone.Error())
			return false
		}
		if p.isStopping() {
			return p.reject(bw, req, s, refRestarting, "", &l)
		}
		return p.rejectWith(bw, req, s, refBodyBudget, redactorBudgetMessage, err.Error(), &l)
	}
	defer releaseRed()
	agentAddr := s.agentAddr()
	agentCreds := AgentCredentials(tok, p.cfg.Credentials.Credentials())
	agentID := tok.CanonicalAgentID()
	out.Header.Set("X-Scro-Agent-Id", agentID)
	out.Header.Set("X-Scro-Agent-Addr", agentAddr)
	out.Header.Set("X-Scro-Agent-Credentials", agentCreds)
	if s.instanceID != "" {
		out.Header.Set("X-Scro-Instance-Id", s.instanceID)
	}
	out.Header.Set("X-Scro-Timestamp", ts)
	out.Header.Set("X-Scro-Signature", AgentSignature(secret, agentID, s.instanceID, agentAddr, agentCreds, ts, req.Method, target, body))
	resp, err := p.agentHTTP.Do(out)
	if clientGone(ctx) {
		if err == nil {
			resp.Body.Close()
		}
		p.logRequest(l, "abandoned", 0, errClientGone.Error())
		return false
	}
	if err != nil {
		if p.isStopping() {
			return p.reject(bw, req, s, refRestarting, "", &l)
		}
		return p.reject(bw, req, s, refAgentUnavailable, upstreamError(err, red), &l)
	}
	defer resp.Body.Close()
	if undecodedEncoding(req, resp) {
		return p.reject(bw, req, s, refAgentEncoding, "", &l)
	}
	p.logRequest(l, "agent", resp.StatusCode, "")
	return writeUpstream(bw, req, resp, red) == nil && keep
}
