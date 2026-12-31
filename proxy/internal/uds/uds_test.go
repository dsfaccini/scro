package uds

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCheckRejectsSpecialModeBits(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "scro-uds-mode-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	sockPath := filepath.Join(dir, "gate.sock")
	ln, err := Listen(sockPath)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	if err := CheckParentDir(sockPath); err != nil {
		t.Fatalf("valid parent dir rejected: %v", err)
	}
	if err := CheckSocket(sockPath); err != nil {
		t.Fatalf("valid socket rejected: %v", err)
	}

	tested := 0
	for _, tc := range []struct {
		name string
		bit  os.FileMode
	}{
		{"setuid", os.ModeSetuid},
		{"setgid", os.ModeSetgid},
		{"sticky", os.ModeSticky},
	} {
		// Parent directory with 0700 + special bit.
		wantDir := 0o700 | tc.bit
		if err := os.Chmod(dir, wantDir); err == nil {
			if info, statErr := os.Lstat(dir); statErr == nil && info.Mode()&tc.bit != 0 {
				tested++
				if err := CheckParentDir(sockPath); err == nil {
					t.Errorf("CheckParentDir accepted %s bit on 0700 directory", tc.name)
				}
			}
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}

		// Socket file with 0600 + special bit.
		wantSock := 0o600 | tc.bit
		if err := os.Chmod(sockPath, wantSock); err == nil {
			if info, statErr := os.Lstat(sockPath); statErr == nil && info.Mode()&tc.bit != 0 {
				tested++
				if err := CheckSocket(sockPath); err == nil {
					t.Errorf("CheckSocket accepted %s bit on 0600 socket", tc.name)
				}
			}
		}
		if err := os.Chmod(sockPath, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if tested == 0 {
		t.Fatal("filesystem rejected all special mode bits; nothing verified")
	}
}
