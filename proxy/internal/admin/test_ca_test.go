package admin_test

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/ca"
)

var (
	cachedAdminCAOnce sync.Once
	cachedAdminCAKey  []byte
	cachedAdminCAPEM  []byte
	cachedAdminCAErr  error
)

func seedAdminTestCA(t *testing.T, dir string) {
	t.Helper()
	keyPath := filepath.Join(dir, ca.KeyFile)
	certPath := filepath.Join(dir, ca.CertFile)
	if _, err := os.Stat(keyPath); err == nil {
		return
	}
	if _, err := os.Stat(certPath); err == nil {
		return
	}
	cachedAdminCAOnce.Do(func() {
		tmp, err := os.MkdirTemp("", "scro-admin-test-ca-*")
		if err != nil {
			cachedAdminCAErr = err
			return
		}
		defer os.RemoveAll(tmp)
		baseTime := func() time.Time { return time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC) }
		if _, err := ca.LoadOrCreate(tmp, baseTime); err != nil {
			cachedAdminCAErr = err
			return
		}
		cachedAdminCAKey, cachedAdminCAErr = os.ReadFile(filepath.Join(tmp, ca.KeyFile))
		if cachedAdminCAErr != nil {
			return
		}
		cachedAdminCAPEM, cachedAdminCAErr = os.ReadFile(filepath.Join(tmp, ca.CertFile))
	})
	if cachedAdminCAErr != nil {
		t.Fatal(cachedAdminCAErr)
	}
	if err := os.WriteFile(keyPath, cachedAdminCAKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, cachedAdminCAPEM, 0o644); err != nil {
		t.Fatal(err)
	}
}

func loadAdminTestCA(t *testing.T, dir string, now func() time.Time) (*ca.CA, error) {
	t.Helper()
	seedAdminTestCA(t, dir)
	return ca.LoadOrCreate(dir, now)
}
