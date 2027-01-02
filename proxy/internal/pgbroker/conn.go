// Package pgbroker implements named, passkey-signed PostgreSQL operations
// exposed over the reserved virtual MCP host pg.scro.agent.
package pgbroker

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	// MaxProtocolMessageBodyLen caps single wire messages received from PostgreSQL.
	MaxProtocolMessageBodyLen = 1 << 20
	// DefaultDialTimeout bounds TCP + TLS handshake setup.
	DefaultDialTimeout = 5 * time.Second
)

var (
	// Unconditionally blocked ranges (even when allow_private_endpoint is true).
	alwaysBlockedPrefixes = []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("ff00::/8"),
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("::/128"),
		netip.MustParsePrefix("100.100.100.100/32"),
		netip.MustParsePrefix("172.30.0.0/24"),
	}
	// Private/tailnet ranges blocked unless allow_private_endpoint is signed.
	privatePrefixes = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("fc00::/7"),
	}
)

// ErrEndpointBlocked indicates an SSRF policy refusal before dialing PostgreSQL.
var ErrEndpointBlocked = errors.New("SCRO_PG_ENDPOINT_BLOCKED")

// CheckDialAddr checks whether ip is permitted for target.
// When allowLoopbackTest is true (proxytest / unit test override), loopback is allowed.
func CheckDialAddr(ip netip.Addr, allowPrivate, allowLoopbackTest bool, extraBlocked []netip.Prefix) error {
	addr := ip.Unmap()
	if !addr.IsValid() || addr.Zone() != "" {
		return ErrEndpointBlocked
	}
	for _, p := range extraBlocked {
		if p.Contains(addr) {
			return fmt.Errorf("%w: address %s overlaps scro service subnet", ErrEndpointBlocked, addr)
		}
	}
	if allowLoopbackTest && addr.IsLoopback() {
		return nil
	}
	for _, p := range alwaysBlockedPrefixes {
		if p.Contains(addr) {
			return fmt.Errorf("%w: address %s is unconditionally blocked", ErrEndpointBlocked, addr)
		}
	}
	if !allowPrivate {
		for _, p := range privatePrefixes {
			if p.Contains(addr) {
				return fmt.Errorf("%w: private address %s requires allow_private_endpoint", ErrEndpointBlocked, addr)
			}
		}
	}
	return nil
}

// DialOptions controls SSRF guarding and test overrides for BuildPGConnConfig.
type DialOptions struct {
	AllowLoopbackTest bool
	BlockedPrefixes   []netip.Prefix
	// IsBlocked reports a local service endpoint no connection may reach; nil
	// blocks none.
	IsBlocked func(netip.AddrPort) bool
	Resolver  interface {
		LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
	}
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
}

func noopNotice(*pgconn.PgConn, *pgconn.Notice)             {}
func noopNotification(*pgconn.PgConn, *pgconn.Notification) {}

// BuildPGConnConfig initializes pgx.ConnConfig from a static placeholder string
// so host PG* environment variables, ~/.pgpass, and ~/.pg_service.conf are never read.
func BuildPGConnConfig(target store.PGTarget, dbUser string, password []byte, opts DialOptions) (*pgx.ConnConfig, error) {
	if strings.HasPrefix(target.Endpoint.Host, "/") {
		return nil, fmt.Errorf("%w: Unix socket paths are forbidden", ErrEndpointBlocked)
	}
	if target.TLS.Mode != "verify-full" {
		return nil, errors.New("SCRO_PG_TLS_REQUIRED: verify-full TLS is mandatory")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(target.TLS.CAPEM)) {
		return nil, errors.New("SCRO_PG_TLS_REQUIRED: invalid pinned CA PEM bundle")
	}
	cfg, err := pgx.ParseConfig("host=placeholder.invalid port=5432 dbname=placeholder user=placeholder")
	if err != nil {
		return nil, err
	}
	cfg.Host = target.Endpoint.Host
	cfg.Port = uint16(target.Endpoint.Port)
	cfg.Database = target.Endpoint.Database
	cfg.User = dbUser
	cfg.Password = string(password)
	cfg.TLSConfig = &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    pool,
		ServerName: target.TLS.ServerName,
	}
	cfg.Fallbacks = nil
	cfg.RequireAuth = "scram-sha-256"
	cfg.ChannelBinding = target.Auth.ChannelBinding
	cfg.MaxProtocolMessageBodyLen = MaxProtocolMessageBodyLen
	cfg.OnNotice = noopNotice
	cfg.OnNotification = noopNotification
	cfg.ConnectTimeout = DefaultDialTimeout

	baseDial := opts.Dial
	if baseDial == nil {
		d := &net.Dialer{Timeout: DefaultDialTimeout}
		baseDial = d.DialContext
	}
	resolver := opts.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	allowPrivate := target.Endpoint.AllowPrivateEndpoint
	allowLoopback := opts.AllowLoopbackTest
	blocked := opts.BlockedPrefixes

	cfg.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, ErrEndpointBlocked
		}
		var ips []netip.Addr
		if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
			ips = []netip.Addr{ip}
		} else {
			ips, err = resolver.LookupNetIP(ctx, "ip", host)
			if err != nil || len(ips) == 0 {
				return nil, fmt.Errorf("%w: DNS resolution failed", ErrEndpointBlocked)
			}
		}
		portNum, err := strconv.ParseUint(port, 10, 16)
		if err != nil || portNum == 0 {
			return nil, ErrEndpointBlocked
		}
		for _, ip := range ips {
			if err := CheckDialAddr(ip, allowPrivate, allowLoopback, blocked); err != nil {
				return nil, err
			}
			ap := netip.AddrPortFrom(ip.Unmap().WithZone(""), uint16(portNum))
			if opts.IsBlocked != nil && opts.IsBlocked(ap) {
				return nil, fmt.Errorf("%w: %s is a local scro endpoint", ErrEndpointBlocked, ap)
			}
		}
		targetAddr := net.JoinHostPort(ips[0].Unmap().String(), port)
		return baseDial(ctx, network, targetAddr)
	}
	return cfg, nil
}
