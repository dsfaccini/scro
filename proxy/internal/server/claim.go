package server

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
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

func listenHostedClaims(dataDir *os.File, socketPath string) (net.Listener, error) {
	var path string
	var sockMode os.FileMode
	if socketPath == "" {
		info, err := dataDir.Stat()
		if err != nil {
			return nil, err
		}
		if info.Mode().Perm() != 0o700 {
			return nil, errors.New("the hosted claim socket requires a mode 0700 data directory")
		}
		path = filepath.Join(dataDir.Name(), hostedClaimSocket)
		sockMode = 0o600
	} else {
		if !filepath.IsAbs(socketPath) || strings.HasSuffix(socketPath, "/") {
			return nil, errors.New("the hosted claim socket path must be an absolute file path")
		}
		path = filepath.Clean(socketPath)
		if path == "/" || filepath.Base(path) == "." || filepath.Base(path) == "/" {
			return nil, errors.New("the hosted claim socket path must name a file inside a directory")
		}
		dir := filepath.Dir(path)
		dirInfo, err := os.Lstat(dir)
		if err != nil {
			return nil, err
		}
		if !dirInfo.Mode().IsDir() {
			return nil, errors.New("the hosted claim socket parent must be a directory")
		}
		if dirInfo.Mode().Perm() != 0o750 {
			return nil, errors.New("the hosted claim socket requires a mode 0750 parent directory")
		}
		st, ok := dirInfo.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != uint32(os.Geteuid()) {
			return nil, errors.New("the hosted claim socket parent directory must be owned by the proxy user")
		}
		sockMode = 0o660
	}

	info, err := os.Lstat(path)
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
	if err := os.Chmod(path, sockMode); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}
