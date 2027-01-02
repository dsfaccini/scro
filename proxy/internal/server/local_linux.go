//go:build linux

package server

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
)

// procDir is where checkServe reads process command lines.
var procDir = "/proc"

// checkServe refuses unless procDir shows pid is scro-proxy serve (D102): a
// stale pid file can name another process, which SIGUSR1 would terminate, and
// without /proc there is no way to tell.
func checkServe(pid int) error {
	cmdline, err := os.ReadFile(filepath.Join(procDir, strconv.Itoa(pid), "cmdline"))
	if err != nil {
		return fmt.Errorf("cannot confirm process %d from the pid file is scro-proxy serve: %w", pid, err)
	}
	args := bytes.Split(cmdline, []byte{0})
	if len(args) < 2 || filepath.Base(string(args[0])) != "scro-proxy" || string(args[1]) != "serve" {
		return fmt.Errorf("process %d from the pid file is not scro-proxy serve", pid)
	}
	return nil
}
