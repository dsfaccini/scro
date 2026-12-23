package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestDataDirWaitSettings(t *testing.T) {
	const timeout = "SCRO_PROXY_DATA_DIR_WAIT_TIMEOUT="
	const mount = "SCRO_PROXY_DATA_DIR_MOUNT_POINT="
	const data = "SCRO_PROXY_DATA_DIR=/synthetic-mount/proxy"
	for _, value := range []string{"0", "0s", "40s", "10m"} {
		cfg, err := Parse(base(data, timeout+value))
		want, _ := time.ParseDuration(value)
		if err != nil || cfg.DataDirWaitTimeout != want {
			t.Fatalf("wait value %q: got %s, err %v", value, cfg.DataDirWaitTimeout, err)
		}
	}
	cfg, err := Parse(base(data, timeout+"40s", mount+"/synthetic-mount"))
	if err != nil || cfg.DataDirMountPoint != "/synthetic-mount" || strings.Contains(cfg.String(), "synthetic-mount") {
		t.Fatal("mount point was rejected or exposed")
	}
	for _, env := range [][]string{
		{timeout}, {timeout + "-1s"}, {timeout + "11m"}, {timeout + "synthetic-mount"},
		{mount + "/synthetic-mount"}, {timeout + "1s", mount + "synthetic-mount"},
		{timeout + "1s", mount + "/synthetic-mount-other"},
	} {
		_, err := Parse(base(append(env, data)...))
		if err == nil || !strings.Contains(err.Error(), "SCRO_PROXY_DATA_DIR_") || strings.Contains(err.Error(), "synthetic-mount") {
			t.Fatal("invalid data mount setting was accepted or exposed")
		}
	}
}

func TestSeamSecretFileSettings(t *testing.T) {
	const url = "SCRO_PROXY_GATE_URL=http://gate"
	const file = "SCRO_PROXY_SEAM_SECRET_FILE="
	for _, env := range [][]string{
		{file + "/synthetic-path"}, {url, file}, {url, file + "synthetic-path"},
		{url, file + "/synthetic-path", "SCRO_PROXY_SEAM_SECRET="},
	} {
		_, err := Parse(base(env...))
		if err == nil || !strings.Contains(err.Error(), "SCRO_PROXY_SEAM_SECRET_FILE") || strings.Contains(err.Error(), "synthetic-path") {
			t.Fatal("invalid seam file setting was accepted or exposed")
		}
	}
	cfg, err := Parse(base(url, file+"/synthetic-path"))
	if err != nil || strings.Contains(fmt.Sprintf("%s %+v", cfg, cfg.GateProcess), "synthetic-path") {
		t.Fatal("config read the file early or exposed its path")
	}
}

func TestLoadSeamSecretFile(t *testing.T) {
	const name = "synthetic-secret-file"
	for _, tc := range []struct {
		name  string
		value string
		mode  os.FileMode
		ok    bool
	}{
		{"plain", testSecret, 0o600, true},
		{"LF", testSecret + "\n", 0o600, true},
		{"CRLF", testSecret + "\r\n", 0o600, true},
		{"short", "synthetic", 0o600, false},
		{"extra line ending", testSecret + "\n\n", 0o600, false},
		{"embedded control", testSecret + "\x00bad", 0o600, false},
		{"non-ASCII", testSecret + "é", 0o600, false},
		{"oversized", strings.Repeat("a", maxSeamSecretFileBytes+1), 0o600, false},
		{"group readable", testSecret, 0o640, false},
		{"read-only", testSecret, 0o400, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), name)
			if err := os.WriteFile(path, []byte(tc.value), tc.mode); err != nil {
				t.Fatal(err)
			}
			gate := GateProcess{seamSecretFile: path}
			loaded, err := gate.LoadSeamSecret("", "")
			if tc.ok {
				if err != nil || loaded.SeamSecret.Reveal() != testSecret {
					t.Fatal("valid seam file did not load")
				}
			} else if err == nil || strings.Contains(err.Error(), name) || strings.Contains(err.Error(), testSecret) {
				t.Fatal("invalid seam file was accepted or exposed")
			}
		})
	}
}

func TestLoadSeamSecretOnMount(t *testing.T) {
	mountedPath := t.TempDir()
	gate := GateProcess{seamSecretFile: "/synthetic-mount/seam"}
	load := func() (GateProcess, error) { return gate.LoadSeamSecret("/synthetic-mount", mountedPath) }
	if _, err := load(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing mounted file: %v", err)
	}
	real := filepath.Join(mountedPath, "real")
	if err := os.WriteFile(real, []byte(testSecret), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(mountedPath, "seam")
	if err := os.Symlink(real, path); err != nil {
		t.Fatal(err)
	}
	if _, err := load(); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatal("symlink was read or reported absent")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := load(); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatal("FIFO was read or reported absent")
	}
	if err := os.Rename(real, path); err != nil {
		t.Fatal(err)
	}
	if loaded, err := load(); err != nil || loaded.SeamSecret.Reveal() != testSecret {
		t.Fatal("valid mounted seam file did not load")
	}
}
