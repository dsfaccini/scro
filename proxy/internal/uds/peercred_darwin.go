//go:build darwin

package uds

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"unsafe"
)

const (
	solLocal      = 0x0
	localPeerCred = 0x1
	xucredVersion = 0
	darwinNGroups = 16
)

// xucred matches Darwin's struct xucred in <sys/ucred.h>.
type xucred struct {
	Version uint32
	UID     uint32
	Ngroups int16
	_       [2]byte
	Groups  [darwinNGroups]uint32
}

// VerifyPeerEUID verifies via LOCAL_PEERCRED that the peer on conn has the
// same effective UID as the current process.
func VerifyPeerEUID(conn net.Conn) error {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return errors.New("unix socket peer check: connection is not a Unix socket")
	}
	rc, err := uc.SyscallConn()
	if err != nil {
		return fmt.Errorf("unix socket peer check: %w", err)
	}
	var cred xucred
	size := uint32(unsafe.Sizeof(cred))
	var errno syscall.Errno
	if err := rc.Control(func(fd uintptr) {
		_, _, errno = syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			solLocal,
			localPeerCred,
			uintptr(unsafe.Pointer(&cred)),
			uintptr(unsafe.Pointer(&size)),
			0,
		)
	}); err != nil {
		return fmt.Errorf("unix socket peer check: %w", err)
	}
	if errno != 0 {
		return fmt.Errorf("unix socket peer check: LOCAL_PEERCRED: %w", errno)
	}
	if size < uint32(unsafe.Offsetof(cred.Ngroups)) || cred.Version != xucredVersion {
		return errors.New("unix socket peer check: invalid LOCAL_PEERCRED response")
	}
	if want := uint32(os.Geteuid()); cred.UID != want {
		return errors.New("unix socket peer UID does not match current user")
	}
	return nil
}
