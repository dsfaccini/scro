//go:build linux

package vault

import (
	"math"
	"syscall"
	"time"
	"unsafe"
)

// clockBoottime is Linux's CLOCK_BOOTTIME: monotonic and advances across suspend.
const clockBoottime = 7

func continuousNow() (time.Duration, bool) {
	var ts syscall.Timespec
	_, _, errno := syscall.Syscall(syscall.SYS_CLOCK_GETTIME, clockBoottime, uintptr(unsafe.Pointer(&ts)), 0)
	if errno != 0 {
		return 0, false
	}
	sec := int64(ts.Sec)
	nsec := int64(ts.Nsec)
	if sec < 0 || nsec < 0 || nsec >= int64(time.Second) || sec > (math.MaxInt64-nsec)/int64(time.Second) {
		return 0, false
	}
	d := time.Duration(sec)*time.Second + time.Duration(nsec)
	if d <= 0 {
		return 0, false
	}
	return d, true
}
