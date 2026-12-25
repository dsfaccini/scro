package config

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

func hostCIDR(a netip.Addr) string {
	a = a.Unmap()
	if a.Is4() {
		return a.String() + "/32"
	}
	return a.String() + "/128"
}

// RenderCaddyfile renders a strict guest Caddyfile for tenant UI/vault TLS:
//   - admin off, zero access logs
//   - HTTP/3 explicitly disabled (protocols h1 h2; no QUIC / Alt-Svc h3)
//   - mandatory PROXY protocol v2 listener wrapper accepting ONLY the 1 or 2 router VPC addresses
//   - explicit http:// -> https:// 308 redirect site
//   - reverse proxy to scro-gate (127.0.0.1:3000) and scro-proxy vault (127.0.0.1:8081)
func RenderCaddyfile(s Settings) (string, error) {
	if err := s.Validate(); err != nil {
		return "", err
	}
	if len(s.RouterVPCAddrs) < 1 || len(s.RouterVPCAddrs) > 2 {
		return "", errors.New("render caddyfile requires 1 or 2 router_vpc_addrs (never 0.0.0.0/0)")
	}
	cidrs := make([]string, 0, len(s.RouterVPCAddrs))
	for i, raw := range s.RouterVPCAddrs {
		addr, err := IsPrivateOrLoopbackIP(raw)
		if err != nil {
			return "", fmt.Errorf("router_vpc_addrs[%d]: %w", i, err)
		}
		cidrs = append(cidrs, hostCIDR(addr))
	}
	allowList := strings.Join(cidrs, " ")
	acmeCA := DefaultACMECA
	emailLine := ""
	if s.ACME != nil {
		if s.ACME.CAURL != "" {
			acmeCA = s.ACME.CAURL
		}
		if s.ACME.Email != "" {
			emailLine = fmt.Sprintf("\temail %s\n", s.ACME.Email)
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, `{
	admin off
	auto_https disable_redirects
%s	acme_ca %s
	servers :443 {
		protocols h1 h2
		listener_wrappers {
			proxy_protocol {
				timeout 5s
				allow %s
				fallback_policy reject
			}
			tls
		}
	}
	servers :80 {
		protocols h1
		listener_wrappers {
			proxy_protocol {
				timeout 5s
				allow %s
				fallback_policy reject
			}
		}
	}
}

(hsts) {
	header Strict-Transport-Security "max-age=31536000"
}

(restarting) {
	handle_errors {
		@down expression `+"`{err.status_code} in [502, 503, 504]`"+`
		handle @down {
			header Content-Type "text/plain; charset=utf-8"
			header Refresh "5"
			respond "scro is restarting. This page reloads itself." 503
		}
	}
}

http://%s, http://%s {
	redir https://{host}{uri} 308
}

https://%s {
	import hsts
	import restarting
	@seam path /v1 /v1/*
	handle @seam {
		respond 404
	}
	handle {
		reverse_proxy 127.0.0.1:3000 {
			transport http {
				keepalive 2s
			}
		}
	}
}

https://%s {
	import hsts
	import restarting
	reverse_proxy 127.0.0.1:8081 {
		transport http {
			keepalive 2s
		}
	}
}
`, emailLine, acmeCA, allowList, allowList, s.Names.UI, s.Names.Vault, s.Names.UI, s.Names.Vault)

	return b.String(), nil
}
