package proxy

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/config"
)

const (
	// proxyV2HeaderLen is the fixed prefix length of a PROXY protocol v2 header:
	// 12-byte signature, ver/cmd, family/protocol, and 2-byte big-endian payload length.
	proxyV2HeaderLen = 16
	proxyV2IPv4Len   = 12
	proxyV2IPv6Len   = 36

	proxyV2VersionCmdProxy = 0x21
	proxyV2FamilyIPv4TCP   = 0x11
	proxyV2FamilyIPv6TCP   = 0x21

	// proxyV2ReadTimeout bounds how long the listener waits for a PROXY v2 header.
	proxyV2ReadTimeout = 5 * time.Second
	// maxPendingProxyProto bounds concurrent header reads from trusted peers
	// so stalled connections cannot exhaust goroutines or file descriptors.
	maxPendingProxyProto = 128
)

var proxyV2Signature = [12]byte{
	0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a,
}

type proxyProtoError struct {
	reason string
	err    error
}

func (e *proxyProtoError) Error() string {
	if e.err != nil {
		return "proxy protocol v2: " + e.reason + ": " + e.err.Error()
	}
	return "proxy protocol v2: " + e.reason
}

func (e *proxyProtoError) Unwrap() error { return e.err }

// readProxyV2Header reads and validates one binary PROXY protocol v2 header
// (ver=2, cmd=PROXY, INET or INET6 STREAM, exact 12- or 36-byte address
// payload with no TLVs).
// It reads exact byte counts so zero bytes of the following TLS or HTTP
// payload are consumed.
func readProxyV2Header(conn net.Conn, timeout time.Duration) (netip.AddrPort, error) {
	if timeout > 0 {
		if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
			return netip.AddrPort{}, &proxyProtoError{reason: "set_deadline", err: err}
		}
		defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
	}
	var hdr [proxyV2HeaderLen]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return netip.AddrPort{}, &proxyProtoError{reason: "missing_or_truncated", err: err}
	}
	if !bytes.Equal(hdr[:12], proxyV2Signature[:]) {
		return netip.AddrPort{}, &proxyProtoError{reason: "bad_signature"}
	}
	if hdr[12] != proxyV2VersionCmdProxy {
		return netip.AddrPort{}, &proxyProtoError{reason: "bad_version_or_cmd"}
	}
	payloadLen := int(binary.BigEndian.Uint16(hdr[14:16]))
	var body [proxyV2IPv6Len]byte
	switch hdr[13] {
	case proxyV2FamilyIPv4TCP:
		if payloadLen != proxyV2IPv4Len {
			return netip.AddrPort{}, &proxyProtoError{reason: "bad_length"}
		}
		if _, err := io.ReadFull(conn, body[:proxyV2IPv4Len]); err != nil {
			return netip.AddrPort{}, &proxyProtoError{reason: "missing_or_truncated", err: err}
		}
		srcIP := netip.AddrFrom4([4]byte(body[0:4]))
		srcPort := binary.BigEndian.Uint16(body[8:10])
		if srcIP.IsUnspecified() {
			return netip.AddrPort{}, &proxyProtoError{reason: "invalid_addr"}
		}
		return netip.AddrPortFrom(srcIP, srcPort), nil
	case proxyV2FamilyIPv6TCP:
		if payloadLen != proxyV2IPv6Len {
			return netip.AddrPort{}, &proxyProtoError{reason: "bad_length"}
		}
		if _, err := io.ReadFull(conn, body[:proxyV2IPv6Len]); err != nil {
			return netip.AddrPort{}, &proxyProtoError{reason: "missing_or_truncated", err: err}
		}
		srcIP := netip.AddrFrom16([16]byte(body[0:16]))
		dstIP := netip.AddrFrom16([16]byte(body[16:32]))
		srcPort := binary.BigEndian.Uint16(body[32:34])
		if srcIP.Is4In6() || dstIP.Is4In6() || srcIP.IsUnspecified() {
			return netip.AddrPort{}, &proxyProtoError{reason: "invalid_addr"}
		}
		return netip.AddrPortFrom(srcIP, srcPort), nil
	default:
		return netip.AddrPort{}, &proxyProtoError{reason: "unsupported_family"}
	}
}

// proxyProtoConn wraps an accepted TCP connection whose RemoteAddr reports the
// client address extracted from its verified PROXY protocol v2 header.
type proxyProtoConn struct {
	net.Conn
	remoteAddr net.Addr
}

func (c *proxyProtoConn) RemoteAddr() net.Addr { return c.remoteAddr }

// proxyProtoListener enforces trusted router peer membership and mandatory
// PROXY protocol v2 headers before passing a connection to TLS or HTTP.
type proxyProtoListener struct {
	base           net.Listener
	trustedRouters []netip.Prefix
	timeout        time.Duration
	log            *slog.Logger

	accepted  chan net.Conn
	errs      chan error
	done      chan struct{}
	closeOnce sync.Once
	sem       chan struct{}

	mu      sync.Mutex
	closed  bool
	pending map[net.Conn]struct{}
	wg      sync.WaitGroup
}

func newProxyProtoListener(base net.Listener, trustedRouters []netip.Prefix, timeout time.Duration, log *slog.Logger) (*proxyProtoListener, error) {
	if err := config.ValidateTrustedRouters(true, trustedRouters); err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = proxyV2ReadTimeout
	}
	if log == nil {
		log = slog.Default()
	}
	routers := make([]netip.Prefix, len(trustedRouters))
	copy(routers, trustedRouters)
	l := &proxyProtoListener{
		base:           base,
		trustedRouters: routers,
		timeout:        timeout,
		log:            log,
		accepted:       make(chan net.Conn, maxPendingProxyProto),
		errs:           make(chan error, 1),
		done:           make(chan struct{}),
		sem:            make(chan struct{}, maxPendingProxyProto),
		pending:        map[net.Conn]struct{}{},
	}
	go l.acceptLoop()
	return l, nil
}

func (l *proxyProtoListener) isTrusted(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	for _, p := range l.trustedRouters {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func (l *proxyProtoListener) acceptLoop() {
	for {
		conn, err := l.base.Accept()
		if err != nil {
			select {
			case <-l.done:
				return
			default:
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			select {
			case l.errs <- err:
			case <-l.done:
			}
			return
		}
		peer := remoteAddr(conn.RemoteAddr().String())
		if !l.isTrusted(peer) {
			l.log.Warn("proxy connection rejected", "reason", "untrusted_peer", "peer", peer.String())
			_ = conn.Close()
			continue
		}
		select {
		case l.sem <- struct{}{}:
		default:
			l.log.Warn("proxy connection rejected", "reason", "pending_limit", "peer", peer.String())
			_ = conn.Close()
			continue
		}
		if !l.trackPending(conn) {
			<-l.sem
			_ = conn.Close()
			return
		}
		go l.handlePending(conn, peer)
	}
}

func (l *proxyProtoListener) trackPending(c net.Conn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return false
	}
	l.pending[c] = struct{}{}
	l.wg.Add(1)
	return true
}

func (l *proxyProtoListener) untrackPending(c net.Conn) {
	l.mu.Lock()
	delete(l.pending, c)
	l.mu.Unlock()
}

func (l *proxyProtoListener) handlePending(conn net.Conn, peer netip.Addr) {
	defer func() {
		l.untrackPending(conn)
		<-l.sem
		l.wg.Done()
	}()
	clientAddrPort, err := readProxyV2Header(conn, l.timeout)
	if err != nil {
		reason := "invalid_header"
		var pe *proxyProtoError
		if errors.As(err, &pe) {
			reason = pe.reason
		}
		l.log.Warn("proxy connection rejected", "reason", reason, "peer", peer.String())
		_ = conn.Close()
		return
	}
	wrapped := &proxyProtoConn{
		Conn:       conn,
		remoteAddr: net.TCPAddrFromAddrPort(clientAddrPort),
	}
	select {
	case l.accepted <- wrapped:
	case <-l.done:
		_ = conn.Close()
	}
}

func (l *proxyProtoListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.accepted:
		return c, nil
	case err := <-l.errs:
		return nil, err
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *proxyProtoListener) Close() error {
	var err error
	l.closeOnce.Do(func() {
		close(l.done)
		err = l.base.Close()
		l.mu.Lock()
		l.closed = true
		for c := range l.pending {
			_ = c.Close()
		}
		l.pending = map[net.Conn]struct{}{}
		l.mu.Unlock()
		l.wg.Wait()
		for {
			select {
			case c := <-l.accepted:
				_ = c.Close()
			default:
				return
			}
		}
	})
	return err
}

func (l *proxyProtoListener) Addr() net.Addr { return l.base.Addr() }
