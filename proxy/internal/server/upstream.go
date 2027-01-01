package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/config"
)

const maxUpstreamCAFileBytes = 16 << 20

// loadUpstreamRoots loads custom PEM root CAs from caFile and appends them to
// a clone of base (or the system cert pool when base is nil). It fails closed
// if caFile is not a regular readable file or contains no valid X.509 cert.
func loadUpstreamRoots(caFile string, base *x509.CertPool) (*x509.CertPool, error) {
	if caFile == "" {
		return base, nil
	}
	info, err := os.Lstat(caFile)
	if err != nil {
		return nil, errors.New("cannot stat upstream CA file")
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("upstream CA file must be a regular file")
	}
	if info.Size() == 0 {
		return nil, errors.New("upstream CA file is empty")
	}
	if info.Size() > maxUpstreamCAFileBytes {
		return nil, errors.New("upstream CA file exceeds maximum size")
	}
	data, err := os.ReadFile(caFile)
	if err != nil {
		return nil, errors.New("cannot read upstream CA file")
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
			return nil, errors.New("upstream CA file contains a non-certificate PEM block")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, errors.New("upstream CA file contains an invalid X.509 certificate")
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, errors.New("upstream CA file contains no PEM certificate")
	}
	if len(strings.TrimSpace(string(rest))) > 0 {
		return nil, errors.New("upstream CA file contains trailing non-PEM data")
	}
	var pool *x509.CertPool
	if base != nil {
		pool = base.Clone()
	} else {
		pool, err = x509.SystemCertPool()
		if err != nil {
			return nil, fmt.Errorf("load system root CAs: %w", err)
		}
		if pool == nil {
			pool = x509.NewCertPool()
		}
	}
	for _, cert := range certs {
		pool.AddCert(cert)
	}
	return pool, nil
}

// upstreamBypassFn reports whether host/address must never be routed through
// an outbound corporate proxy (loopback, link-local, unspecified, self addrs,
// the gate process, or explicitly allowlisted internal JWKS CIDRs).
func upstreamBypassFn(cfg config.Config, skipCIDRs []netip.Prefix) func(host string, ip netip.Addr) bool {
	selfPrefixes := slices.Clone(cfg.SelfAddrs)
	cidrs := slices.Clone(skipCIDRs)
	gateHost := ""
	if cfg.GateProcess != nil && cfg.GateProcess.URL != nil {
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

// upstreamProxyFunc returns an http.Transport Proxy function routing eligible
// outbound HTTP/HTTPS requests through cfg.UpstreamProxyURL while never
// proxying loopback, Unix-socket, link-local, self, gate, or internal JWKS
// traffic.
func upstreamProxyFunc(cfg config.Config) func(*http.Request) (*url.URL, error) {
	if cfg.UpstreamProxyURL == nil {
		return nil
	}
	bypass := upstreamBypassFn(cfg, cfg.JWKSAllowCIDRs)
	proxyCopy := *cfg.UpstreamProxyURL
	return func(req *http.Request) (*url.URL, error) {
		if req == nil || req.URL == nil {
			return nil, nil
		}
		scheme := strings.ToLower(req.URL.Scheme)
		if scheme == "unix" || scheme == "" {
			return nil, nil
		}
		host := req.URL.Hostname()
		if host == "" {
			return nil, nil
		}
		if bypass(host, netip.Addr{}) {
			return nil, nil
		}
		u := proxyCopy
		return &u, nil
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
// proxyURL using HTTP CONNECT. Any userinfo on proxyURL is sent solely in the
// Proxy-Authorization header and stripped from every error message.
func newUpstreamProxyDialer(
	proxyURL *url.URL,
	roots *x509.CertPool,
	bypass func(host string, ip netip.Addr) bool,
	base func(ctx context.Context, network, address string) (net.Conn, error),
) func(ctx context.Context, network, address string) (net.Conn, error) {
	if base == nil {
		d := &net.Dialer{Timeout: 10 * time.Second}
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
		if deadline, ok := ctx.Deadline(); ok {
			_ = conn.SetDeadline(deadline)
		}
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
			_ = conn.Close()
			return nil, fmt.Errorf("upstream proxy %s: CONNECT write failed", safeProxy)
		}
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, req)
		if err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("upstream proxy %s: invalid CONNECT response", safeProxy)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			_ = conn.Close()
			return nil, fmt.Errorf("upstream proxy %s: CONNECT refused with HTTP %d", safeProxy, resp.StatusCode)
		}
		_ = conn.SetDeadline(time.Time{})
		if br.Buffered() > 0 {
			return &bufferedConn{Conn: conn, r: br}, nil
		}
		return conn, nil
	}
}
