// Package uds validates, dials, and listens on private Unix domain sockets
// used for the same-machine seam between scro-proxy and scro-gate.
//
// Every path check, file-mode check, ownership check, and peer EUID check fails
// closed with zero TCP fallback.
package uds

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
)

// MaxSocketPathLen is the longest Unix socket path accepted in bytes:
// Darwin's struct sockaddr_un.sun_path is 104 bytes including the NUL byte.
const MaxSocketPathLen = 103

const specialModeBits = os.ModeSetuid | os.ModeSetgid | os.ModeSticky

// ValidateSocketPath checks that v is a cleaned, absolute Unix socket file
// path with no "..", no trailing "/", not "/", no NUL bytes, and at most
// MaxSocketPathLen bytes. It performs no filesystem I/O.
func ValidateSocketPath(v string) (string, error) {
	if v == "" {
		return "", errors.New("must be an absolute socket file path")
	}
	if strings.ContainsRune(v, 0) {
		return "", errors.New("must not contain NUL bytes")
	}
	if !filepath.IsAbs(v) {
		return "", errors.New("must be an absolute path")
	}
	if v == "/" || strings.HasSuffix(v, "/") {
		return "", errors.New("must name a socket file inside a directory")
	}
	for _, seg := range strings.Split(v, "/") {
		if seg == ".." {
			return "", errors.New("must not contain '..'")
		}
	}
	cleaned := filepath.Clean(v)
	if cleaned != v {
		return "", errors.New("must be a cleaned absolute path")
	}
	if cleaned == "/" || filepath.Base(cleaned) == "." || filepath.Base(cleaned) == "/" {
		return "", errors.New("must name a socket file inside a directory")
	}
	if len(cleaned) > MaxSocketPathLen {
		return "", fmt.Errorf("must be at most %d bytes", MaxSocketPathLen)
	}
	return cleaned, nil
}

// CheckParentDir verifies that filepath.Dir(sockPath) is a real directory
// (not a symlink) with mode 0700 owned by the effective UID of this process.
func CheckParentDir(sockPath string) error {
	path, err := ValidateSocketPath(sockPath)
	if err != nil {
		return fmt.Errorf("unix socket path: %w", err)
	}
	dir := filepath.Dir(path)
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("unix socket parent directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsDir() {
		return errors.New("unix socket parent must be a real directory, not a symlink")
	}
	if mode := info.Mode() & (os.ModePerm | specialModeBits); mode != 0o700 {
		return fmt.Errorf("unix socket parent directory has mode %s; want 0700", mode)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) {
		return errors.New("unix socket parent directory must be owned by the current user")
	}
	return nil
}

// CheckSocket verifies with Lstat that sockPath is a socket (not a symlink or
// regular file) with mode 0600 owned by the effective UID of this process.
func CheckSocket(sockPath string) error {
	info, err := os.Lstat(sockPath)
	if err != nil {
		return fmt.Errorf("unix socket: %w", err)
	}
	if info.Mode().Type() != os.ModeSocket {
		return errors.New("unix socket path is not a socket")
	}
	if mode := info.Mode() & (os.ModePerm | specialModeBits); mode != 0o600 {
		return fmt.Errorf("unix socket has mode %s; want 0600", mode)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) {
		return errors.New("unix socket must be owned by the current user")
	}
	return nil
}

// DialContext connects strictly over the Unix domain socket at sockPath after
// validating the parent directory (0700, EUID, non-symlink), socket file
// (0600, EUID, ModeSocket), and connected peer EUID.
func DialContext(ctx context.Context, sockPath string) (net.Conn, error) {
	path, err := ValidateSocketPath(sockPath)
	if err != nil {
		return nil, fmt.Errorf("unix socket path: %w", err)
	}
	if err := CheckParentDir(path); err != nil {
		return nil, err
	}
	if err := CheckSocket(path); err != nil {
		return nil, err
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		return nil, fmt.Errorf("unix socket dial: %w", err)
	}
	if err := VerifyPeerEUID(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// Listen binds a Unix domain socket at sockPath after verifying the parent
// directory (0700, EUID, non-symlink). If sockPath already exists, it must be
// a socket owned by the current effective UID before it is removed and rebound.
// The bound socket is set to mode 0600, re-verified with Lstat, and wrapped so
// every accepted connection passes VerifyPeerEUID. Closing the listener unlinks
// sockPath.
func Listen(sockPath string) (net.Listener, error) {
	path, err := ValidateSocketPath(sockPath)
	if err != nil {
		return nil, fmt.Errorf("unix socket path: %w", err)
	}
	if err := CheckParentDir(path); err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	switch {
	case err == nil:
		if info.Mode().Type() != os.ModeSocket {
			return nil, errors.New("unix socket path already exists and is not a socket")
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != uint32(os.Geteuid()) {
			return nil, errors.New("existing unix socket is not owned by the current user")
		}
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("remove stale unix socket: %w", err)
		}
	case !errors.Is(err, os.ErrNotExist):
		return nil, fmt.Errorf("unix socket stat: %w", err)
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("listen on unix socket: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = l.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("chmod unix socket: %w", err)
	}
	if err := CheckSocket(path); err != nil {
		_ = l.Close()
		_ = os.Remove(path)
		return nil, err
	}
	return &peerListener{Listener: l, path: path}, nil
}

type peerListener struct {
	net.Listener
	path      string
	closeOnce sync.Once
	closeErr  error
}

func (l *peerListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if err := VerifyPeerEUID(conn); err != nil {
			_ = conn.Close()
			continue
		}
		return conn, nil
	}
}

func (l *peerListener) Close() error {
	l.closeOnce.Do(func() {
		l.closeErr = l.Listener.Close()
		if err := os.Remove(l.path); err != nil && !errors.Is(err, os.ErrNotExist) && l.closeErr == nil {
			l.closeErr = err
		}
	})
	return l.closeErr
}
