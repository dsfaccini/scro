//go:build !linux && !darwin

package server

import "fmt"

// checkServe fails closed on platforms where process command-line inspection
// is unsupported (D102).
func checkServe(pid int) error {
	return fmt.Errorf("cannot confirm process %d from the pid file is scro-proxy serve: unsupported platform", pid)
}
