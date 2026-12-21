package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"reflect"
	"slices"
	"sync/atomic"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/store"
)

const (
	// bodyIdle bounds how long a client may send nothing of a request's body.
	bodyIdle = 2 * time.Minute
	// streamRecheck is how often a streamed body runs attachFault again.
	streamRecheck = time.Second
)

// fault is why a request is refused: the refusal, its message to the agent
// and a detail for the log.
type fault struct {
	kind        refusal
	msg, detail string
}

func (p *Proxy) rejectFault(bw *bufio.Writer, req *http.Request, s *session, f fault, l *requestLog) bool {
	return p.rejectWith(bw, req, s, f.kind, f.msg, f.detail, l)
}

// tokenFault is the fault of a request whose token verifiedToken refused
// with err.
func (p *Proxy) tokenFault(req *http.Request, err error) fault {
	if errors.Is(err, ErrVaultLocked) {
		kind := p.lockedRefusal()
		return fault{kind: kind, msg: kind.message(req)}
	}
	if expired, ok := errors.AsType[tokenExpiredError](err); ok {
		return fault{kind: refTokenExpired, msg: expiredMessage(expired.at)}
	}
	return fault{kind: refTokenInvalid, msg: refTokenInvalid.message(req), detail: err.Error()}
}

// blockFault is the fault of a request under tok while the person blocks its
// machine, its cloud job, its run, its session group, or any ancestor session
// it spawned from; nil while none is blocked.
func (p *Proxy) blockFault(s *session, tok store.Token) *fault {
	if p.cfg.Blocks == nil {
		return nil
	}
	until, ok := p.sessionBlockedUntil(tok.CanonicalAgentID(), s)
	if !ok {
		return nil
	}
	return &fault{kind: refBlocked, msg: untilMessage(refBlocked, until)}
}

// refuseToken refuses a request whose token verifiedToken refused with err.
func (p *Proxy) refuseToken(bw *bufio.Writer, req *http.Request, s *session, err error, l requestLog) bool {
	if errors.Is(err, ErrVaultLocked) && !p.cfg.Vault.Unlocked() && s.route == routeAgent && !s.ephemeral && pathOnly(req.RequestURI) == releasesPath {
		msg := "scro: the vault is locked, so nothing attaches now, but the token still lists its credentials. Run this again once the person unlocks it"
		p.logRequest(l, "keys", http.StatusConflict, "vault locked")
		writeIntakeJSON(bw, req, http.StatusConflict, map[string]string{"error": "vault_locked", "message": msg}, true)
		return false
	}
	return p.rejectFault(bw, req, s, p.tokenFault(req, err), &l)
}

// attachFault checks the token, the blocks and cred again right before the proxy process
// attaches cred, since the request waited for its body or the gate. It
// returns nil while the token stands, is not blocked, may still use cred, and
// cred attaches what was matched.
func (p *Proxy) attachFault(s *session, req *http.Request, cred store.Credential, encodedSlash bool) *fault {
	tok, err := p.verifiedToken(s)
	if err != nil {
		f := p.tokenFault(req, err)
		return &f
	}
	if f := p.blockFault(s, tok); f != nil {
		return f
	}
	stored := p.cfg.Credentials.Credentials()
	i := slices.IndexFunc(stored, func(c store.Credential) bool { return c.ID == cred.ID })
	if i < 0 || !tok.MayUse(cred.ID) {
		msg := p.releasedMatchMessage(tok, req, s.host, encodedSlash)
		if msg == "" {
			msg = refNotAllowed.message(req)
		}
		return &fault{kind: refNotAllowed, msg: msg, detail: cred.ID + " left the token or the vault while the request waited"}
	}
	if !sameAuthority(stored[i], cred) {
		return &fault{kind: refCredentialChanged, msg: refCredentialChanged.message(req), detail: cred.ID}
	}
	return nil
}

// errEnded ends an upstream request whose check found a fault.
var errEnded = errors.New("the request's token or credential ended")

// checkedConn is an upstream connection. Its next Write, once check is set,
// runs check first and writes nothing when check fails.
type checkedConn struct {
	net.Conn
	check atomic.Pointer[func() error]
}

func (c *checkedConn) Write(p []byte) (int, error) {
	if check := c.check.Swap(nil); check != nil {
		if err := (*check)(); err != nil {
			return 0, err
		}
	}
	return c.Conn.Write(p)
}

// checkAtSend returns a context for one upstream request with a credential.
// Once the request has its connection, TLS handshake included, and before
// its first byte goes out, check runs. A fault it returns ends the request
// and is kept in ended.
func checkAtSend(ctx context.Context, check func() *fault) (_ context.Context, ended *atomic.Pointer[fault], cancel context.CancelFunc) {
	ctx, cancel = context.WithCancel(ctx)
	ended = new(atomic.Pointer[fault])
	run := func() error {
		f := check()
		if f == nil {
			return nil
		}
		ended.Store(f)
		// The transport would try again on another connection.
		cancel()
		return errEnded
	}
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		if conn, ok := info.Conn.(*tls.Conn); ok {
			if c, ok := conn.NetConn().(*checkedConn); ok {
				c.check.Store(&run)
				return
			}
		}
		// Nothing goes out unchecked.
		info.Conn.Close()
	}}), ended, cancel
}

// sameAuthority reports whether the records a and b hold the same secret and
// the same fields, but for its label and folder, which only the person reads.
func sameAuthority(a, b store.Credential) bool {
	a.Label, a.Folder, a.MAC, a.UpdatedAt = b.Label, b.Folder, b.MAC, b.UpdatedAt
	return reflect.DeepEqual(a, b)
}

// idleConn reads a client's connection. With idle set, each Read waits at
// most idle for the client to send something.
type idleConn struct {
	conn net.Conn
	idle time.Duration
}

func (c *idleConn) Read(p []byte) (int, error) {
	if c.idle > 0 {
		c.conn.SetReadDeadline(time.Now().Add(c.idle))
	}
	return c.conn.Read(p)
}

// idleBody is a request body read from c whose client may send nothing, not
// one whole TLS record, for at most idle.
type idleBody struct {
	io.ReadCloser
	c    *idleConn
	idle time.Duration
}

func (b idleBody) Read(p []byte) (int, error) {
	b.c.idle = b.idle
	n, err := b.ReadCloser.Read(p)
	b.c.idle = 0
	b.c.conn.SetReadDeadline(time.Time{})
	return n, err
}
