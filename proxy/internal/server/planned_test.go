package server

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestConsumePlannedRestart(t *testing.T) {
	now := time.Date(2026, 12, 6, 22, 24, 30, 0, time.UTC)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	t.Run("valid marker is read and deleted", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, PlannedRestartFile)
		if err := os.WriteFile(p, []byte(`{"version":"v0.3.2","at":"2026-12-06T22:24:00Z"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		ver, ok := consumePlannedRestart(dir, now, logger)
		if !ok || ver != "v0.3.2" {
			t.Fatalf("got (%q, %v), want (v0.3.2, true)", ver, ok)
		}
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("marker not removed: %v", err)
		}
	})

	t.Run("missing marker", func(t *testing.T) {
		if ver, ok := consumePlannedRestart(t.TempDir(), now, logger); ok || ver != "" {
			t.Fatalf("got (%q, %v), want (\"\", false)", ver, ok)
		}
	})

	for name, content := range map[string]string{
		"stale":         `{"version":"v0.3.2","at":"2026-12-06T22:10:00Z"}`,
		"future":        `{"version":"v0.3.2","at":"2026-12-06T22:30:00Z"}`,
		"bad version":   `{"version":"v0.3.2; rm -rf /","at":"2026-12-06T22:24:00Z"}`,
		"unknown field": `{"version":"v0.3.2","at":"2026-12-06T22:24:00Z","extra":1}`,
		"malformed":     `not json`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, PlannedRestartFile)
			if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if ver, ok := consumePlannedRestart(dir, now, logger); ok || ver != "" {
				t.Fatalf("got (%q, %v), want (\"\", false)", ver, ok)
			}
			if _, err := os.Stat(p); !os.IsNotExist(err) {
				t.Fatalf("invalid marker not removed: %v", err)
			}
		})
	}
}

func TestCheckHealth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/status" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"vault":"locked"}`))
	}))
	defer srv.Close()

	if err := CheckHealth(srv.Listener.Addr().String(), false); err != nil {
		t.Fatalf("CheckHealth failed: %v", err)
	}

	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer bad.Close()
	if err := CheckHealth(bad.Listener.Addr().String(), false); err == nil {
		t.Fatal("expected error for 503 status")
	}
}
