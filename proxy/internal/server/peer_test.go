package server

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestListenerPeerRule(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") })
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	plainAdmin, fetch := listenerHandlers(ok, ok, false, false, logger)
	tlsAdmin, unixFetch := listenerHandlers(ok, ok, true, true, logger)

	// The rule covers every route of the listener, the passkey offer routes included.
	paths := []string{"GET /v1/status", "GET /v1/passkey-offers", "POST /v1/passkey-offers", "POST /v1/passkey-offers/AAECAwQFBgcICQoLDA0ODw/possession"}
	serve := func(h http.Handler, route, peer string) *httptest.ResponseRecorder {
		method, path, _ := strings.Cut(route, " ")
		r := httptest.NewRequest(method, path, nil)
		r.RemoteAddr = peer
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	private := []string{"127.0.0.1:5000", "[::1]:5000", "10.1.2.3:5000", "172.17.0.1:5000", "192.168.1.9:5000", "[fd00::1]:5000", "[::ffff:10.0.0.1]:5000", "[::ffff:127.0.0.1]:5000"}
	public := []string{"203.0.113.9:5000", "[2001:db8::1]:5000", "[::ffff:203.0.113.9]:5000", "100.64.0.1:5000", "169.254.1.1:5000", "[fe80::1]:5000", "@", "garbage", ""}

	for _, route := range paths {
		for name, h := range map[string]http.Handler{"plain-HTTP admin": plainAdmin, "fetch": fetch} {
			for _, peer := range private {
				if w := serve(h, route, peer); w.Code != http.StatusOK {
					t.Errorf("%s %s, peer %q: %d, want 200", name, route, peer, w.Code)
				}
			}
			// D98, D99: any other peer gets 403 and the connection closes.
			for _, peer := range public {
				w := serve(h, route, peer)
				if w.Code != http.StatusForbidden || w.Header().Get("Connection") != "close" || w.Body.String() == "ok" {
					t.Errorf("%s %s, peer %q: %d %q, want 403 with Connection: close", name, route, peer, w.Code, w.Header().Get("Connection"))
				}
			}
		}
	}
	// Unix fetch listener accepts "@" (Linux) and "" (Darwin) only.
	for _, peer := range []string{"@", ""} {
		if w := serve(unixFetch, "GET /v1/vault-state", peer); w.Code != http.StatusOK {
			t.Errorf("unix fetch peer %q: %d, want 200", peer, w.Code)
		}
	}
	for _, peer := range []string{"127.0.0.1:5000", "203.0.113.9:5000", "garbage"} {
		w := serve(unixFetch, "GET /v1/vault-state", peer)
		if w.Code != http.StatusForbidden || w.Header().Get("Connection") != "close" {
			t.Errorf("unix fetch peer %q: %d %q, want 403 with Connection: close", peer, w.Code, w.Header().Get("Connection"))
		}
	}
	// TLS admin mode is unchanged.
	if w := serve(tlsAdmin, paths[0], "203.0.113.9:5000"); w.Code != http.StatusOK {
		t.Errorf("TLS admin, public peer: %d, want 200", w.Code)
	}
}
