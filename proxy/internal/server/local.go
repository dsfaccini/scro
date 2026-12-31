package server

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/dsfaccini/scro/proxy/internal/audit"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// SignalLock sends SIGUSR1 to the serve whose pid file is in dataDir, which
// locks the vault with no assertion (D45).
func SignalLock(dataDir string) error {
	raw, err := os.ReadFile(filepath.Join(dataDir, PIDFile))
	if err != nil {
		return fmt.Errorf("no running serve found: %w", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid < 1 {
		return errors.New("pid file does not hold a process id")
	}
	if err := checkServe(pid); err != nil {
		return err
	}
	return syscall.Kill(pid, syscall.SIGUSR1)
}

// VerifyAudit re-checks the audit log in dataDir and returns the number of
// records. Passkeys come only from the log (D101): a passkey in state.json
// that the log never added, or already removed, fails verification, since
// state.json cannot be checked without the vault key.
func VerifyAudit(dataDir string) (int, error) {
	st, err := store.Open(dataDir)
	if err != nil {
		return 0, err
	}
	n, keys, err := audit.Verify(filepath.Join(dataDir, AuditFile))
	if err != nil {
		return 0, err
	}
	byID := map[string]audit.Passkey{}
	for _, k := range keys {
		byID[string(k.CredentialID)] = k
	}
	for _, p := range st.Snapshot().Passkeys {
		k, ok := byID[string(p.CredentialID)]
		if !ok || !bytes.Equal(k.PublicKey, p.PublicKey) || k.Alg != p.Alg {
			return 0, fmt.Errorf("%s: passkey %s is not one the audit log added", store.FileName, base64.RawURLEncoding.EncodeToString(p.CredentialID))
		}
	}
	return n, nil
}
