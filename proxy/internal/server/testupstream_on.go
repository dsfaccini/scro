//go:build proxytest

package server

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"
)

const (
	testUpstreamVar       = "SCRO_PROXY_TEST_UPSTREAM"
	testUpstreamCAVar     = "SCRO_PROXY_TEST_UPSTREAM_CA"
	testUpstreamStrictVar = "SCRO_PROXY_TEST_UPSTREAM_STRICT"
)

// testUpstreamNet holds the addresses mapped hosts resolve to: TEST-NET-1,
// which no real host uses, so a redirect never shadows a real address.
var testUpstreamNet = netip.MustParsePrefix("192.0.2.0/24")

// maxTestUpstreams is the number of host addresses in testUpstreamNet.
const maxTestUpstreams = 254

// TestUpstreams is the test build's hook constructor (D96). It removes
// SCRO_PROXY_TEST_UPSTREAM ("host=ip:port,…"), SCRO_PROXY_TEST_UPSTREAM_CA (a PEM
// file), and SCRO_PROXY_TEST_UPSTREAM_STRICT ("1") from environ and returns hooks
// that send each named host to its address and verify upstream TLS against that CA
// only. The upstream map and CA are set together or not at all; strict mode requires
// both and rejects unmapped lookups and dials instead of falling back to the host
// resolver or dialer. The optional fixture clock file controls time. It logs a
// warning on every call.
func TestUpstreams(environ []string, logger *slog.Logger) ([]string, Options, error) {
	rest := make([]string, 0, len(environ))
	got := map[string]string{}
	for _, kv := range environ {
		k, v, _ := strings.Cut(kv, "=")
		if k != testUpstreamVar && k != testUpstreamCAVar && k != testUpstreamStrictVar && k != testClockFileVar {
			rest = append(rest, kv)
			continue
		}
		if _, dup := got[k]; dup {
			return nil, Options{}, fmt.Errorf("%s: set more than once", k)
		}
		got[k] = v
	}
	var opts Options
	if clockPath, ok := got[testClockFileVar]; ok {
		clock, err := newTestClock(clockPath)
		if err != nil {
			return nil, Options{}, err
		}
		opts.Clock = clock
	}
	strictVal, hasStrict := got[testUpstreamStrictVar]
	if hasStrict && strictVal != "1" {
		return nil, Options{}, fmt.Errorf("%s: must be 1 when set", testUpstreamStrictVar)
	}
	spec, hasSpec := got[testUpstreamVar]
	caPath, hasCA := got[testUpstreamCAVar]
	if !hasSpec && !hasCA {
		if hasStrict {
			return nil, Options{}, fmt.Errorf("%s requires %s and %s", testUpstreamStrictVar, testUpstreamVar, testUpstreamCAVar)
		}
		logger.Warn("TEST BUILD: this scro-proxy is built with the proxytest tag and is not for production; no test upstreams are set")
		return rest, opts, nil
	}
	if !hasSpec || !hasCA {
		return nil, Options{}, fmt.Errorf("%s and %s must be set together", testUpstreamVar, testUpstreamCAVar)
	}
	u, err := parseTestUpstreams(spec)
	if err != nil {
		return nil, Options{}, fmt.Errorf("%s: %w", testUpstreamVar, err)
	}
	u.strict = hasStrict
	pem, err := os.ReadFile(caPath)
	if err != nil {
		return nil, Options{}, fmt.Errorf("%s: cannot read the file", testUpstreamCAVar)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, Options{}, fmt.Errorf("%s: no PEM certificate in the file", testUpstreamCAVar)
	}
	logger.Warn("TEST BUILD: test upstreams are active; upstream hosts are redirected and upstream TLS trusts only the test CA; never run this binary in production",
		"hosts", u.hosts(), "ca_file", caPath, "strict", u.strict)
	opts.UpstreamRoots, opts.Resolver, opts.Dial = roots, u, u.dial
	opts.TestMappedHost = u.mapped
	return rest, opts, nil
}

// testUpstreams sends each mapped host to its target: the resolver answers a
// TEST-NET-1 address per host, and dial turns that address, or the host name
// itself (the fetch listener dials names), into the target. When strict is
// true, unmapped names and addresses fail closed instead of falling back to
// net.DefaultResolver or dialing directly.
type testUpstreams struct {
	byHost map[string]netip.AddrPort
	byAddr map[netip.Addr]netip.AddrPort
	addrOf map[string]netip.Addr
	strict bool
	dialer net.Dialer
}

func parseTestUpstreams(spec string) (*testUpstreams, error) {
	u := &testUpstreams{
		byHost: map[string]netip.AddrPort{},
		byAddr: map[netip.Addr]netip.AddrPort{},
		addrOf: map[string]netip.Addr{},
		dialer: net.Dialer{Timeout: 10 * time.Second},
	}
	next := testUpstreamNet.Addr().Next()
	// Errors name the entry by position, never its value (D32).
	for i, pair := range strings.Split(spec, ",") {
		host, target, ok := strings.Cut(pair, "=")
		if !ok {
			return nil, fmt.Errorf("entry %d is not host=ip:port", i+1)
		}
		if !validTestHost(host) {
			return nil, fmt.Errorf("entry %d: host must be a lowercase DNS name", i+1)
		}
		if _, dup := u.byHost[host]; dup {
			return nil, fmt.Errorf("entry %d: host appears twice", i+1)
		}
		ap, err := netip.ParseAddrPort(target)
		if err != nil || ap.Port() == 0 {
			return nil, fmt.Errorf("entry %d: target must be ip:port", i+1)
		}
		if len(u.byHost) == maxTestUpstreams {
			return nil, fmt.Errorf("more than %d hosts", maxTestUpstreams)
		}
		u.byHost[host] = ap
		u.byAddr[next] = ap
		u.addrOf[host] = next
		next = next.Next()
	}
	return u, nil
}

func validTestHost(h string) bool {
	if h == "" || len(h) > 253 || strings.HasPrefix(h, ".") || strings.HasSuffix(h, ".") || strings.Contains(h, "..") {
		return false
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

func (u *testUpstreams) hosts() []string {
	out := make([]string, 0, len(u.byHost))
	for h, ap := range u.byHost {
		out = append(out, h+"="+ap.String())
	}
	slices.Sort(out)
	return out
}

func (u *testUpstreams) mapped(host string) bool {
	_, ok := u.byHost[strings.ToLower(host)]
	return ok
}

// LookupNetIP implements proxy.Resolver.
func (u *testUpstreams) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if a, ok := u.addrOf[strings.ToLower(host)]; ok {
		return []netip.Addr{a}, nil
	}
	if u.strict {
		return nil, errors.New("test upstream strict mode: unmapped host")
	}
	return net.DefaultResolver.LookupNetIP(ctx, network, host)
}

func (u *testUpstreams) dial(ctx context.Context, network, address string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if ap, ok := u.byHost[strings.ToLower(host)]; ok {
		address = ap.String()
	} else if a, err := netip.ParseAddr(host); err == nil {
		if ap, ok := u.byAddr[a.Unmap()]; ok {
			address = ap.String()
		} else if u.strict {
			return nil, errors.New("test upstream strict mode: unmapped destination")
		}
	} else if u.strict {
		return nil, errors.New("test upstream strict mode: unmapped destination")
	}
	return u.dialer.DialContext(ctx, network, address)
}
