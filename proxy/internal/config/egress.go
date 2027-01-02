package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
)

// egressIPsVar lacks the SCRO_PROXY_ prefix, so Parse reads it by name.
const egressIPsVar = "SCRO_EGRESS_IPS"

// MaxEgressIPs is the most vault egress IPs the proxy process reports.
const MaxEgressIPs = 16

var (
	globalUnicast6 = netip.MustParsePrefix("2000::/3")

	// nonPublicBlocks never appear as the source address of a request on the
	// public internet. Every IPv6 block outside 2000::/3 is refused by
	// globalUnicast6 instead.
	nonPublicBlocks = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("192.88.99.0/24"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("240.0.0.0/4"),
		// IETF protocol assignments: Teredo, benchmarking, ORCHID.
		netip.MustParsePrefix("2001::/23"),
		netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("2002::/16"),
		netip.MustParsePrefix("3fff::/20"),
	}
)

// publicEgress reports whether every address of p is globally routable
// unicast.
func publicEgress(p netip.Prefix) bool {
	if !p.IsValid() || p.Addr().Is4In6() || p.Addr().Zone() != "" {
		return false
	}
	if p.Addr().Is6() && (p.Bits() < globalUnicast6.Bits() || !globalUnicast6.Contains(p.Addr())) {
		return false
	}
	return !slices.ContainsFunc(nonPublicBlocks, p.Overlaps)
}

// parseEgressIPs reads SCRO_EGRESS_IPS: at most MaxEgressIPs comma-separated
// public addresses or CIDR prefixes, each in its canonical form and named
// once. An empty value means unset.
func parseEgressIPs(v string) ([]string, error) {
	if v == "" {
		return nil, nil
	}
	items := strings.Split(v, ",")
	if len(items) > MaxEgressIPs {
		return nil, fmt.Errorf("must name at most %d addresses or CIDR prefixes", MaxEgressIPs)
	}
	for i, item := range items {
		p, canonical, err := parseEgressIP(item)
		switch {
		case err != nil:
			return nil, fmt.Errorf("item %d must be an IP address or a CIDR prefix, separated by commas alone", i)
		case canonical != item:
			return nil, fmt.Errorf("item %d must be in canonical form: lowercase, shortest IPv6 spelling, no bits set past the prefix length", i)
		case !publicEgress(p):
			return nil, fmt.Errorf("item %d must be a public address or prefix", i)
		case slices.Contains(items[:i], item):
			return nil, fmt.Errorf("item %d is named twice", i)
		}
	}
	return items, nil
}

// parseEgressIP returns item as a prefix, and its canonical spelling.
func parseEgressIP(item string) (netip.Prefix, string, error) {
	if strings.Contains(item, "/") {
		p, err := netip.ParsePrefix(item)
		if err != nil {
			return netip.Prefix{}, "", errors.New("not a CIDR prefix")
		}
		return p, p.Masked().String(), nil
	}
	a, err := netip.ParseAddr(item)
	if err != nil {
		return netip.Prefix{}, "", errors.New("not an IP address")
	}
	// PrefixFrom drops a zone, which publicEgress must not miss.
	if a.Zone() != "" {
		return netip.Prefix{}, "", errors.New("a zoned address")
	}
	return netip.PrefixFrom(a, a.BitLen()), a.String(), nil
}

// VaultEgressIPs are the addresses a provider sees on the proxy process's
// requests: SCRO_EGRESS_IPS when set, else the public addresses of this
// machine's own interfaces. It asks no other host. Nil when neither names
// one, as behind NAT, and with an upstream proxy, whose address providers see
// instead. Only the vault page's signed-in status may serve them
// (C-vault-egress-ips).
func (c Config) VaultEgressIPs() []string {
	return c.vaultEgressIPs(interfaceAddrs)
}

func (c Config) vaultEgressIPs(local func() []net.Addr) []string {
	if len(c.EgressIPs) > 0 {
		return slices.Clone(c.EgressIPs)
	}
	if c.UpstreamProxyURL != nil {
		return nil
	}
	return publicInterfaceIPs(local())
}

// interfaceAddrs are the addresses of each interface that is up and not a
// loopback.
func interfaceAddrs() []net.Addr {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []net.Addr
	for _, i := range ifaces {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		// An interface that vanished since the listing has no address.
		if addrs, err := i.Addrs(); err == nil {
			out = append(out, addrs...)
		}
	}
	return out
}

// publicInterfaceIPs keeps the public addresses of addrs, sorted with IPv4
// first, each once, at most MaxEgressIPs.
func publicInterfaceIPs(addrs []net.Addr) []string {
	var public []netip.Addr
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(n.IP)
		if !ok {
			continue
		}
		// net holds an IPv4 address in 16 bytes, paired with a 4-byte mask.
		// Leave an IPv6-masked IPv4-mapped address mapped so publicEgress refuses it.
		if len(n.Mask) != net.IPv6len {
			ip = ip.Unmap()
		}
		if publicEgress(netip.PrefixFrom(ip, ip.BitLen())) {
			public = append(public, ip)
		}
	}
	slices.SortFunc(public, netip.Addr.Compare)
	public = slices.Compact(public)
	var out []string
	for _, ip := range public[:min(len(public), MaxEgressIPs)] {
		out = append(out, ip.String())
	}
	return out
}
