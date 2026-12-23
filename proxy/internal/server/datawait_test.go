//go:build linux

package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/config"
)

func TestRunWaitRefusesWritableUnmountedDataDir(t *testing.T) {
	for _, missing := range []bool{false, true} {
		cfg := testConfig(t)
		cfg.DataDirWaitTimeout = 30 * time.Millisecond
		cfg.DataDirMountPoint = cfg.DataDir
		cfg.DataDir = filepath.Join(cfg.DataDir, "proxy")
		if !missing {
			if err := os.Mkdir(cfg.DataDir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		logs := &syncBuffer{}
		err := Run(t.Context(), cfg, Options{Log: logs, Ready: func(Addrs) { t.Error("server became ready") }})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("wait should time out, got %v", err)
		}
		if strings.Contains(err.Error()+logs.String(), cfg.DataDirMountPoint) {
			t.Fatal("mount path exposed in startup progress")
		}
		entries, err := os.ReadDir(cfg.DataDir)
		if missing && !errors.Is(err, os.ErrNotExist) {
			t.Fatal("server created the missing data directory")
		}
		if !missing && (err != nil || len(entries) != 0) {
			t.Fatal("server wrote to the unmounted data directory")
		}
	}
}

func TestOpenWritableDataMountVerifiesWritesBelowMount(t *testing.T) {
	// procfs is a real mount and does not allow creating a regular file.
	for _, dir := range []string{"/proc", "/proc/1"} {
		cfg := config.Config{DataDir: dir}
		if _, _, err := openWritableDataMount(cfg, "/proc"); !errors.Is(err, errDataMountNotWritable) {
			t.Fatalf("%s: expected write-probe failure on the mounted filesystem, got %v", dir, err)
		}
	}
}

func TestWaitForMountedDataDirLoadsLateSeamFile(t *testing.T) {
	const mountPoint = "/dev/shm"
	const seamSecret = "synthetic-seam-secret-0123456789abcdef"
	// Some sandboxes overmount /dev and hide its original /dev/shm mount.
	var shared, parent syscall.Stat_t
	if syscall.Stat(mountPoint, &shared) != nil || syscall.Stat(filepath.Dir(mountPoint), &parent) != nil || shared.Dev == parent.Dev {
		t.Skipf("no separate tmpfs visible at %s", mountPoint)
	}
	dataDir, err := os.MkdirTemp(mountPoint, "scro-test-data-")
	if err != nil {
		t.Skipf("no writable temporary directory on %s: %v", mountPoint, err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dataDir); err != nil {
			t.Error(err)
		}
	})
	seamFile := filepath.Join(dataDir, "seam")
	cfg, err := config.Parse([]string{
		"SCRO_PROXY_DATA_DIR=" + dataDir,
		"SCRO_PROXY_DATA_DIR_MOUNT_POINT=" + mountPoint,
		"SCRO_PROXY_DATA_DIR_WAIT_TIMEOUT=2s",
		"SCRO_PROXY_VAULT_ORIGIN=https://vault.example.com",
		"SCRO_PROXY_GATE_URL=http://gate",
		"SCRO_PROXY_SEAM_SECRET_FILE=" + seamFile,
	})
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		result := make(chan dataMountResult, 1)
		go func() {
			dir, gateProcess, err := waitForMountedDataDir(t.Context(), cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
			result <- dataMountResult{dir, gateProcess, err}
		}()
		synctest.Wait()
		select {
		case ready := <-result:
			if ready.dir != nil {
				ready.dir.Close()
			}
			t.Fatalf("mount wait finished before the seam file arrived: %v", ready.err)
		default:
		}
		if err := os.WriteFile(seamFile, []byte(seamSecret+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		ready := <-result
		if ready.err != nil {
			t.Fatal(ready.err)
		}
		defer ready.dir.Close()
		if ready.gateProcess.SeamSecret.Reveal() != seamSecret {
			t.Fatal("startup did not read the late seam file")
		}
	})
}

func TestProbeDataDirWriteRemovesProbe(t *testing.T) {
	path := t.TempDir()
	dir, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	if err := probeDataDirWrite(dataDirFDPath(dir)); err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(path); err != nil || len(entries) != 0 {
		t.Fatal("write probe left a file behind")
	}
}
