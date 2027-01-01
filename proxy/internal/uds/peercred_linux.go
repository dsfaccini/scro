//go:build linux

package uds

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
)

// VerifyPeerEUID verifies via SO_PEERCRED that the peer on conn has the same
// effective UID as the current process.
func VerifyPeerEUID(conn net.Conn) error {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return errors.New("unix socket peer check: connection is not a Unix socket")
	}
	rc, err := uc.SyscallConn()
	if err != nil {
		return fmt.Errorf("unix socket peer check: %w", err)
	}
	var ucred *syscall.Ucred
	var optErr error
	if err := rc.Control(func(fd uintptr) {
		ucred, optErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return fmt.Errorf("unix socket peer check: %w", err)
	}
	if optErr != nil {
		return fmt.Errorf("unix socket peer check: SO_PEERCRED: %w", optErr)
	}
	if want := uint32(os.Geteuid()); ucred == nil || ucred.Uid != want {
		return errors.New("unix socket peer UID does not match current user")
	}
	return nil
}
