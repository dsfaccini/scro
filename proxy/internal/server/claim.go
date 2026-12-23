package server

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
)

// lockDataDir fences live servers before any of them opens the vault state.
func lockDataDir(dir string) (*os.File, error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	if err := lockDataDirFile(f); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func lockDataDirFile(f *os.File) error {
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("lock vault data directory: %w", err)
	}
	return nil
}

const hostedClaimSocket = "claim.sock"

func listenHostedClaims(dataDir *os.File) (net.Listener, error) {
	info, err := dataDir.Stat()
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm() != 0o700 {
		return nil, errors.New("the hosted claim socket requires a mode 0700 data directory")
	}
	path := filepath.Join(dataDir.Name(), hostedClaimSocket)
	info, err = os.Lstat(path)
	switch {
	case err == nil:
		// The data directory lock excludes another live server. A socket
		// left by an interrupted server can be removed before rebinding.
		if info.Mode().Type() != os.ModeSocket {
			return nil, errors.New("the hosted claim socket path is in use")
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	case !errors.Is(err, os.ErrNotExist):
		return nil, err
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}
