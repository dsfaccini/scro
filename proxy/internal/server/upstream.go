package server

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/proxy"
)

const (
	maxUpstreamCAFileBytes     = 16 << 20
	defaultProxyConnectTimeout = 10 * time.Second
)

// loadUpstreamRoots loads custom PEM root CAs from caFile and appends them to
// a clone of base (or the system cert pool when base is nil).
func loadUpstreamRoots(caFile string, base *x509.CertPool) (*x509.CertPool, error) {
	pool, _, err := loadUpstreamRootsWithInfo(caFile, base)
	return pool, err
}

// loadUpstreamRootsWithInfo loads custom PEM root CAs from caFile and returns
// both the merged cert pool and safe summary metadata (basename, cert count,
// SHA-256 hex of the PEM bundle) without exposing certificate contents or full paths.
func loadUpstreamRootsWithInfo(caFile string, base *x509.CertPool) (*x509.CertPool, *admin.UpstreamCAInfo, error) {
	if caFile == "" {
		return base, nil, nil
	}
	f, err := os.OpenFile(caFile, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, errors.New("cannot open upstream CA file")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, nil, errors.New("cannot stat upstream CA file")
	}
	if !info.Mode().IsRegular() {
		return nil, nil, errors.New("upstream CA file must be a regular file")
	}
	if info.Size() == 0 {
		return nil, nil, errors.New("upstream CA file is empty")
	}
	if info.Size() > maxUpstreamCAFileBytes {
		return nil, nil, errors.New("upstream CA file exceeds maximum size")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxUpstreamCAFileBytes+1))
	if err != nil {
		return nil, nil, errors.New("cannot read upstream CA file")
	}
	if len(data) == 0 {
		return nil, nil, errors.New("upstream CA file is empty")
	}
	if len(data) > maxUpstreamCAFileBytes {
		return nil, nil, errors.New("upstream CA file exceeds maximum size")
	}
	var certs []*x509.Certificate
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, nil, errors.New("upstream CA file contains a non-certificate PEM block")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil, errors.New("upstream CA file contains an invalid X.509 certificate")
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, nil, errors.New("upstream CA file contains no PEM certificate")
	}
	if len(strings.TrimSpace(string(rest))) > 0 {
		return nil, nil, errors.New("upstream CA file contains trailing non-PEM data")
	}
	var pool *x509.CertPool
	if base != nil {
		pool = base.Clone()
	} else {
		pool, err = x509.SystemCertPool()
		if err != nil {
			return nil, nil, fmt.Errorf("load system root CAs: %w", err)
		}
		if pool == nil {
			pool = x509.NewCertPool()
		}
	}
	for _, cert := range certs {
		pool.AddCert(cert)
	}
	sum := sha256.Sum256(data)
	meta := &admin.UpstreamCAInfo{
		Label:     filepath.Base(caFile),
		CertCount: len(certs),
		SHA256:    hex.EncodeToString(sum[:]),
	}
	return pool, meta, nil
}

// upstreamBypassFn reports whether host/address must never be routed through
// an outbound corporate proxy (loopback, link-local, unspecified, self addrs,
// the gate process, or explicitly allowlisted internal JWKS CIDRs).
func upstreamBypassFn(cfg config.Config, skipCIDRs []netip.Prefix) func(host string, ip netip.Addr) bool {
	selfPrefixes := slices.Clone(cfg.SelfAddrs)
	cidrs := slices.Clone(skipCIDRs)
	gateHost := ""
	if cfg.GateProcess != nil && cfg.GateProcess.UnixSocket == "" && cfg.GateProcess.URL != nil {
		gateHost = strings.ToLower(cfg.GateProcess.URL.Hostname())
	}
	return func(host string, ip netip.Addr) bool {
		h := strings.ToLower(strings.TrimSuffix(host, "."))
		if h == "localhost" || strings.HasSuffix(h, ".localhost") {
			return true
		}
		if gateHost != "" && h == gateHost {
			return true
		}
		if !ip.IsValid() {
			if parsed, err := netip.ParseAddr(h); err == nil {
				ip = parsed.Unmap()
			}
		} else {
			ip = ip.Unmap()
		}
		if ip.IsValid() {
			if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
				return true
			}
			if slices.ContainsFunc(selfPrefixes, func(p netip.Prefix) bool { return p.Contains(ip) }) {
				return true
			}
			if slices.ContainsFunc(cidrs, func(p netip.Prefix) bool { return p.IsValid() && p.Bits() > 0 && p.Contains(ip) }) {
				return true
			}
		}
		return false
	}
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

// newUpstreamProxyDialer wraps base so non-bypassed TCP dials tunnel through
// proxyURL using HTTP CONNECT with a bounded handshake deadline and prompt
// context cancellation. Any userinfo on proxyURL is sent solely in the
// Proxy-Authorization header and stripped from every error message.
func newUpstreamProxyDialer(
	proxyURL *url.URL,
	roots *x509.CertPool,
	bypass func(host string, ip netip.Addr) bool,
	base func(ctx context.Context, network, address string) (net.Conn, error),
) func(ctx context.Context, network, address string) (net.Conn, error) {
	if base == nil {
		d := &net.Dialer{Timeout: defaultProxyConnectTimeout}
		base = d.DialContext
	}
	if proxyURL == nil {
		return base
	}
	proxyHost := proxyURL.Host
	if proxyURL.Port() == "" {
		if proxyURL.Scheme == "https" {
			proxyHost = net.JoinHostPort(proxyURL.Hostname(), "443")
		} else {
			proxyHost = net.JoinHostPort(proxyURL.Hostname(), "80")
		}
	}
	safeProxy := config.RedactProxyURL(proxyURL)
	var authHeader string
	if proxyURL.User != nil {
		pass, _ := proxyURL.User.Password()
		raw := proxyURL.User.Username() + ":" + pass
		authHeader = "Basic " + base64.StdEncoding.EncodeToString([]byte(raw))
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if strings.HasPrefix(network, "unix") {
			return base(ctx, network, address)
		}
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("upstream dial: invalid address")
		}
		var ip netip.Addr
		if parsed, err := netip.ParseAddr(host); err == nil {
			ip = parsed.Unmap()
		}
		if bypass != nil && bypass(host, ip) {
			return base(ctx, network, address)
		}
		conn, err := base(ctx, "tcp", proxyHost)
		if err != nil {
			return nil, fmt.Errorf("upstream proxy %s: dial failed", safeProxy)
		}
		if proxyURL.Scheme == "https" {
			tlsConn := tls.Client(conn, &tls.Config{
				RootCAs:    roots,
				ServerName: proxyURL.Hostname(),
				MinVersion: tls.VersionTLS12,
			})
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				_ = conn.Close()
				return nil, fmt.Errorf("upstream proxy %s: TLS handshake failed", safeProxy)
			}
			conn = tlsConn
		}
		deadline := time.Now().Add(defaultProxyConnectTimeout)
		if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
			deadline = ctxDeadline
		}
		_ = conn.SetDeadline(deadline)
		stopCancel := context.AfterFunc(ctx, func() {
			_ = conn.Close()
		})
		req := &http.Request{
			Method: http.MethodConnect,
			URL:    &url.URL{Opaque: address},
			Host:   address,
			Header: make(http.Header),
		}
		if authHeader != "" {
			req.Header.Set("Proxy-Authorization", authHeader)
		}
		if err := req.Write(conn); err != nil {
			stopCancel()
			_ = conn.Close()
			if ctx.Err() != nil {
				return nil, fmt.Errorf("upstream proxy %s: CONNECT canceled", safeProxy)
			}
			return nil, fmt.Errorf("upstream proxy %s: CONNECT write failed", safeProxy)
		}
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, req)
		if err != nil {
			stopCancel()
			_ = conn.Close()
			if ctx.Err() != nil {
				return nil, fmt.Errorf("upstream proxy %s: CONNECT canceled", safeProxy)
			}
			return nil, fmt.Errorf("upstream proxy %s: invalid CONNECT response", safeProxy)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			stopCancel()
			_ = conn.Close()
			return nil, fmt.Errorf("upstream proxy %s: CONNECT refused with HTTP %d", safeProxy, resp.StatusCode)
		}
		stopCancel()
		_ = conn.SetDeadline(time.Time{})
		if br.Buffered() > 0 {
			return &bufferedConn{Conn: conn, r: br}, nil
		}
		return conn, nil
	}
}

// newBlockedUpstreamProxyDialer composes EndpointBlocker with
// newUpstreamProxyDialer so both the target endpoint and the upstream proxy
// endpoint are checked against blocked local endpoints while preserving
// hostnames in HTTP CONNECT requests.
//
// Checking vs dialing rules:
//   - Unix domain sockets pass through to base.
//   - IP literals are checked against blocked before bypassing or dialing the
//     upstream proxy.
//   - Hostnames are resolved once with resolver (defaulting to
//     net.DefaultResolver). Bypassed hostnames fail closed when resolution
//     fails, skip blocked IPs, and dial an unblocked validated IP directly via
//     base. Non-bypassed hostnames refuse HTTP CONNECT if any resolved IP is
//     blocked (so the proxy cannot re-resolve to a blocked endpoint); if all
//     resolved IPs match bypass they dial directly by IP; otherwise CONNECT
//     host:port is sent to the proxy so hostname ACLs and proxy-side DNS keep
//     working when local resolution fails.
//   - The base dialer used by newUpstreamProxyDialer is also wrapped with
//     blocked.DialContext so the proxy endpoint itself cannot loop into a
//     blocked local listener.
func newBlockedUpstreamProxyDialer(
	proxyURL *url.URL,
	roots *x509.CertPool,
	bypass func(host string, ip netip.Addr) bool,
	blocked *proxy.EndpointBlocker,
	resolver proxy.Resolver,
	base func(ctx context.Context, network, address string) (net.Conn, error),
) func(ctx context.Context, network, address string) (net.Conn, error) {
	if base == nil {
		d := &net.Dialer{Timeout: defaultProxyConnectTimeout}
		base = d.DialContext
	}
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	guardedBase := base
	if blocked != nil {
		guardedBase = blocked.DialContext(base, resolver)
	}
	if proxyURL == nil {
		return guardedBase
	}
	proxyDial := newUpstreamProxyDialer(proxyURL, roots, bypass, guardedBase)
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if strings.HasPrefix(network, "unix") {
			return base(ctx, network, address)
		}
		host, portStr, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("upstream dial: invalid address")
		}
		port64, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil || port64 == 0 {
			return nil, fmt.Errorf("upstream dial: invalid port")
		}
		port := uint16(port64)
		if parsed, err := netip.ParseAddr(host); err == nil {
			ip := parsed.Unmap().WithZone("")
			ap := netip.AddrPortFrom(ip, port)
			if blocked != nil && blocked.IsBlocked(ap) {
				return nil, fmt.Errorf("upstream dial: %s is a blocked local endpoint", ap)
			}
			normAddr := net.JoinHostPort(ip.String(), portStr)
			if bypass != nil && bypass(host, ip) {
				return guardedBase(ctx, network, normAddr)
			}
			return proxyDial(ctx, network, normAddr)
		}
		nameBypassed := bypass != nil && bypass(host, netip.Addr{})
		addrs, err := resolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			if nameBypassed {
				return nil, fmt.Errorf("upstream dial: resolve %s: %w", host, err)
			}
			return proxyDial(ctx, network, address)
		}
		if len(addrs) == 0 {
			if nameBypassed {
				return nil, fmt.Errorf("upstream dial: resolve %s: no addresses", host)
			}
			return proxyDial(ctx, network, address)
		}
		var bypassedAddrs []netip.Addr
		var blockedErr error
		allBypassed := true
		for _, raw := range addrs {
			ip := raw.Unmap().WithZone("")
			ap := netip.AddrPortFrom(ip, port)
			isBlocked := blocked != nil && blocked.IsBlocked(ap)
			if isBlocked {
				if blockedErr == nil {
					blockedErr = fmt.Errorf("upstream dial: %s resolves to a blocked local endpoint", host)
				}
				if !nameBypassed {
					// Refuse CONNECT host:port if any resolved IP is blocked so
					// the upstream proxy cannot re-resolve to it.
					return nil, blockedErr
				}
				continue
			}
			if nameBypassed || (bypass != nil && bypass(host, ip)) {
				bypassedAddrs = append(bypassedAddrs, ip)
			} else {
				allBypassed = false
			}
		}
		if nameBypassed || allBypassed {
			var lastErr error
			for _, ip := range bypassedAddrs {
				c, dialErr := guardedBase(ctx, network, net.JoinHostPort(ip.String(), portStr))
				if dialErr == nil {
					return c, nil
				}
				lastErr = dialErr
			}
			if lastErr != nil {
				return nil, lastErr
			}
			if blockedErr != nil {
				return nil, blockedErr
			}
			return nil, fmt.Errorf("upstream dial: %s has no permitted addresses", host)
		}
		return proxyDial(ctx, network, address)
	}
}
