//go:build darwin

package vault

import (
	"encoding/binary"
	"syscall"
	"time"
)

// bootTime reads kern.boottime (64-bit Darwin struct timeval: int64 sec,
// int32 usec, 4-byte padding). syscall.Sysctl trims at most one trailing NUL
// byte; copying into a zeroed 16-byte buffer restores it.
func bootTime() (time.Time, bool) {
	raw, err := syscall.Sysctl("kern.boottime")
	if err != nil || len(raw) < 12 || len(raw) > 16 {
		return time.Time{}, false
	}
	var b [16]byte
	copy(b[:], raw)
	sec := int64(binary.LittleEndian.Uint64(b[0:8]))
	usec := int64(int32(binary.LittleEndian.Uint32(b[8:12])))
	if sec < 0 || usec < 0 || usec >= 1_000_000 {
		return time.Time{}, false
	}
	return time.Unix(sec, usec*1000), true
}

func continuousNow() (time.Duration, bool) {
	// Bracket time.Now with kern.boottime so a concurrent NTP step cannot
	// mix a pre-step boot time with a post-step wall time.
	for range 3 {
		b1, ok := bootTime()
		if !ok {
			return 0, false
		}
		now := time.Now().Round(0)
		b2, ok := bootTime()
		if !ok {
			return 0, false
		}
		if b1.Equal(b2) {
			d := now.Sub(b1)
			if d <= 0 {
				return 0, false
			}
			return d, true
		}
	}
	return 0, false
}
