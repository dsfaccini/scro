//go:build !linux && !darwin

package vault

import "time"

func continuousNow() (time.Duration, bool) {
	return 0, false
}
