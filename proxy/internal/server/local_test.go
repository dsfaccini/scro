//go:build linux

package server

import (
	"os"
	"path/filepath"
	"testing"
)

// D102: lock refuses unless /proc shows scro-proxy serve; without /proc it
// cannot tell, so it refuses.
func TestCheckServe(t *testing.T) {
	saved := procDir
	t.Cleanup(func() { procDir = saved })
	procDir = t.TempDir()
	write := func(pid, cmdline string) {
		if err := os.MkdirAll(filepath.Join(procDir, pid), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(procDir, pid, "cmdline"), []byte(cmdline), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("10", "/scro-proxy\x00serve\x00")
	write("11", "sleep\x00100\x00")
	write("12", "/scro-proxy\x00lock\x00")
	write("13", "/scro-proxy\x00serve\x00")
	if err := os.Chmod(filepath.Join(procDir, "13", "cmdline"), 0); err != nil {
		t.Fatal(err)
	}

	if err := checkServe(10); err != nil {
		t.Fatalf("scro-proxy serve refused: %v", err)
	}
	for _, pid := range []int{11, 12, 14} {
		if err := checkServe(pid); err == nil {
			t.Errorf("pid %d accepted", pid)
		}
	}
	if os.Geteuid() != 0 {
		if err := checkServe(13); err == nil {
			t.Error("unreadable cmdline accepted")
		}
	}
	procDir = filepath.Join(t.TempDir(), "no-proc")
	if err := checkServe(10); err == nil {
		t.Error("accepted without /proc")
	}
}
