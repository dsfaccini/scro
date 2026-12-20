package server

import (
	"log/slog"
	"net/http"
	"net/netip"
)

// privatePeer reports whether remoteAddr, an http.Request.RemoteAddr, is a
// loopback or private address (RFC 1918, RFC 4193, or their IPv4-mapped forms).
// Anything it cannot parse is not private.
func privatePeer(remoteAddr string) bool {
	ap, err := netip.ParseAddrPort(remoteAddr)
	if err != nil {
		return false
	}
	a := ap.Addr().Unmap()
	return a.IsLoopback() || a.IsPrivate()
}

// privatePeersOnly answers 403 to a peer that is not private and closes the
// connection (D98, D99): a published port must not expose the unlock body or
// the seam secret to the internet.
func privatePeersOnly(listener string, logger *slog.Logger, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !privatePeer(r.RemoteAddr) {
			logger.Warn("refused a peer that is not loopback or private", "listener", listener, "peer", r.RemoteAddr)
			w.Header().Set("Connection", "close")
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// listenerHandlers applies the peer rule: the fetch listener always, the admin
// listener only when it serves plain HTTP.
func listenerHandlers(admin, fetch http.Handler, adminTLS bool, logger *slog.Logger) (http.Handler, http.Handler) {
	if !adminTLS {
		admin = privatePeersOnly("vault", logger, admin)
	}
	return admin, privatePeersOnly("fetch", logger, fetch)
}
