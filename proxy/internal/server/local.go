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

// procDir is where checkServe reads process command lines.
var procDir = "/proc"

// checkServe refuses unless procDir shows pid is scro-proxy serve (D102): a
// stale pid file can name another process, which SIGUSR1 would terminate, and
// without /proc there is no way to tell.
func checkServe(pid int) error {
	cmdline, err := os.ReadFile(filepath.Join(procDir, strconv.Itoa(pid), "cmdline"))
	if err != nil {
		return fmt.Errorf("cannot confirm process %d from the pid file is scro-proxy serve: %w", pid, err)
	}
	args := bytes.Split(cmdline, []byte{0})
	if len(args) < 2 || filepath.Base(string(args[0])) != "scro-proxy" || string(args[1]) != "serve" {
		return fmt.Errorf("process %d from the pid file is not scro-proxy serve", pid)
	}
	return nil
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
