// Package mcpoauth implements the proxy process's two-leg federated OAuth 2.1
// broker for remote MCP servers (RFC 9728, RFC 8414, DCR, CIMD, PKCE S256).
package mcpoauth

import (
	"net/netip"
	"net/url"
	"strings"
)

// multiPartSuffixes lists common two-label public suffixes so cross-eTLD+1
// detection flags distinct organizations without an external dependency.
var multiPartSuffixes = map[string]bool{
	"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true, "net.uk": true,
	"com.au": true, "net.au": true, "org.au": true, "edu.au": true, "gov.au": true,
	"co.jp": true, "ne.jp": true, "or.jp": true, "ac.jp": true, "go.jp": true,
	"co.nz": true, "net.nz": true, "org.nz": true, "govt.nz": true,
	"com.br": true, "net.br": true, "org.br": true, "gov.br": true,
	"co.za": true, "org.za": true, "gov.za": true,
	"co.in": true, "net.in": true, "org.in": true, "gov.in": true,
	"co.kr": true, "or.kr": true, "go.kr": true,
	"com.mx": true, "org.mx": true, "gob.mx": true,
	"com.sg": true, "org.sg": true, "gov.sg": true,
	"com.cn": true, "net.cn": true, "org.cn": true, "gov.cn": true,
	"com.tw": true, "org.tw": true, "gov.tw": true,
	"co.il": true, "org.il": true, "gov.il": true,
	"com.hk": true, "org.hk": true, "gov.hk": true,
	"com.tr": true, "org.tr": true, "gov.tr": true,
	"eu.org": true, "co.id": true, "com.my": true, "com.ph": true,
}

// ETLDPlusOne returns a lowercase best-effort registrable domain (eTLD+1) for
// host (which may include a port or trailing dot). IP literals return as-is.
func ETLDPlusOne(host string) string {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if u, err := url.Parse("https://" + h); err == nil && u.Hostname() != "" {
		h = strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.Unmap().String()
	}
	labels := strings.Split(h, ".")
	if len(labels) <= 2 {
		return h
	}
	tail2 := labels[len(labels)-2] + "." + labels[len(labels)-1]
	if multiPartSuffixes[tail2] && len(labels) >= 3 {
		return labels[len(labels)-3] + "." + tail2
	}
	return tail2
}

// CrossSiteTokenEndpoint reports whether tokenEndpoint's registrable domain
// (eTLD+1) differs from resourceOrigin's.
func CrossSiteTokenEndpoint(resourceOrigin, tokenEndpoint string) bool {
	ru, err := url.Parse(resourceOrigin)
	if err != nil || ru.Hostname() == "" {
		return true
	}
	tu, err := url.Parse(tokenEndpoint)
	if err != nil || tu.Hostname() == "" {
		return true
	}
	return ETLDPlusOne(ru.Hostname()) != ETLDPlusOne(tu.Hostname())
}
