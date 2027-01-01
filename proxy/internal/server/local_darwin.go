//go:build darwin

package server

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"syscall"
	"unsafe"
)

const (
	ctlKern        = 1
	kernProcArgs2  = 49
	maxProcArgsLen = 16 << 20
	maxSysctlTries = 3
)

// checkServe refuses unless Darwin's KERN_PROCARGS2 sysctl reports pid is
// running scro-proxy serve (D102): a stale pid file can name another process,
// which SIGUSR1 would terminate. Using KERN_PROCARGS2 reads NUL-delimited argv
// directly without width truncation or space-splitting issues.
func checkServe(pid int) error {
	if pid < 1 || pid > math.MaxInt32 {
		return fmt.Errorf("cannot confirm process %d from the pid file is scro-proxy serve: invalid pid", pid)
	}
	raw, err := readProcArgs2(pid)
	if err != nil {
		return fmt.Errorf("cannot confirm process %d from the pid file is scro-proxy serve: %w", pid, err)
	}
	if !isDarwinProcArgs2Serve(raw) {
		return fmt.Errorf("process %d from the pid file is not scro-proxy serve", pid)
	}
	return nil
}

func readProcArgs2(pid int) ([]byte, error) {
	mib := [3]int32{ctlKern, kernProcArgs2, int32(pid)}
	for range maxSysctlTries {
		var size uintptr
		_, _, errno := syscall.Syscall6(
			syscall.SYS___SYSCTL,
			uintptr(unsafe.Pointer(&mib[0])),
			uintptr(len(mib)),
			0,
			uintptr(unsafe.Pointer(&size)),
			0,
			0,
		)
		if errno != 0 {
			return nil, errno
		}
		if size == 0 || size > maxProcArgsLen {
			return nil, fmt.Errorf("unexpected KERN_PROCARGS2 size %d", size)
		}
		buf := make([]byte, size)
		_, _, errno = syscall.Syscall6(
			syscall.SYS___SYSCTL,
			uintptr(unsafe.Pointer(&mib[0])),
			uintptr(len(mib)),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
			0,
		)
		if errors.Is(errno, syscall.ENOMEM) {
			continue
		}
		if errno != 0 {
			return nil, errno
		}
		return buf[:size], nil
	}
	return nil, errors.New("KERN_PROCARGS2 buffer kept growing")
}

// isDarwinProcArgs2Serve parses a KERN_PROCARGS2 buffer (int32 little-endian
// argc, NUL-terminated exec_path, NUL padding, then NUL-terminated argv[0..])
// and reports whether filepath.Base(argv[0]) == "scro-proxy" && argv[1] == "serve".
func isDarwinProcArgs2Serve(buf []byte) bool {
	if len(buf) < 4 {
		return false
	}
	argc := int32(binary.LittleEndian.Uint32(buf[:4]))
	if argc < 2 {
		return false
	}
	rest := buf[4:]
	// Skip exec_path up to its terminating NUL.
	nul := bytes.IndexByte(rest, 0)
	if nul < 0 {
		return false
	}
	rest = rest[nul+1:]
	// Skip NUL padding between exec_path and argv[0].
	for len(rest) > 0 && rest[0] == 0 {
		rest = rest[1:]
	}
	// Read argv[0].
	nul = bytes.IndexByte(rest, 0)
	if nul < 0 {
		return false
	}
	argv0 := string(rest[:nul])
	rest = rest[nul+1:]
	// Read argv[1].
	nul = bytes.IndexByte(rest, 0)
	if nul < 0 {
		return false
	}
	argv1 := string(rest[:nul])
	return filepath.Base(argv0) == "scro-proxy" && argv1 == "serve"
}
