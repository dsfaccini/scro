package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/vault"
)

const dataDirPollInterval = 200 * time.Millisecond

var (
	errDataMountUnavailable = errors.New("vault data mount unavailable")
	errDataMountNotWritable = errors.New("vault data mount is not writable")
)

type dataMountResult struct {
	dir         *os.File
	gateProcess *config.GateProcess
	err         error
}

func waitForMountedDataDir(ctx context.Context, cfg config.Config, logger *slog.Logger) (*os.File, *config.GateProcess, error) {
	if runtime.GOOS != "linux" {
		return nil, nil, errors.New("SCRO_PROXY_DATA_DIR_WAIT_TIMEOUT: requires Linux")
	}
	mountPoint := cfg.DataDirMountPoint
	if mountPoint == "" {
		mountPoint = cfg.DataDir
	}
	ctx, cancel := vault.WithSuspendTimeout(ctx, vault.SystemClock(), cfg.DataDirWaitTimeout)
	defer cancel()
	logger.Info("waiting for a writable vault data mount")
	// Filesystem calls can stall when backing storage stops responding.
	result := make(chan dataMountResult)
	go checkMountedDataDir(ctx, cfg, mountPoint, result)
	select {
	case ready := <-result:
		if ready.err != nil {
			return nil, nil, ready.err
		}
		if err := ctx.Err(); err != nil {
			ready.dir.Close()
			return nil, nil, fmt.Errorf("SCRO_PROXY_DATA_DIR_WAIT_TIMEOUT: %w", err)
		}
		logger.Info("vault data mount is writable")
		return ready.dir, ready.gateProcess, nil
	case <-ctx.Done():
		return nil, nil, fmt.Errorf("SCRO_PROXY_DATA_DIR_WAIT_TIMEOUT: waiting for vault data mount and seam configuration: %w", ctx.Err())
	}
}

func checkMountedDataDir(ctx context.Context, cfg config.Config, mountPoint string, result chan<- dataMountResult) {
	ticker := time.NewTicker(dataDirPollInterval)
	defer ticker.Stop()
	for ctx.Err() == nil {
		dir, gateProcess, err := openWritableDataMount(cfg, mountPoint)
		if !errors.Is(err, errDataMountUnavailable) && !errors.Is(err, errDataMountNotWritable) && !errors.Is(err, os.ErrNotExist) {
			select {
			case result <- dataMountResult{dir, gateProcess, err}:
			case <-ctx.Done():
				if dir != nil {
					dir.Close()
				}
			}
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func openWritableDataMount(cfg config.Config, mountPoint string) (*os.File, *config.GateProcess, error) {
	const dirFlags = os.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_DIRECTORY
	mount, err := os.OpenFile(mountPoint, dirFlags, 0)
	if err != nil {
		return nil, nil, errDataMountUnavailable
	}
	defer mount.Close()
	parent, err := os.OpenFile(filepath.Dir(mountPoint), os.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, nil, errDataMountUnavailable
	}
	parentMount := dataDirMountID(parent)
	parent.Close()
	mountID := dataDirMountID(mount)
	if mountID == "" || parentMount == "" || mountID == parentMount {
		return nil, nil, errDataMountUnavailable
	}
	dir, err := os.OpenFile(cfg.DataDir, dirFlags, 0)
	if err != nil {
		return nil, nil, errDataMountUnavailable
	}
	if dataDirMountID(dir) != mountID {
		dir.Close()
		return nil, nil, errDataMountUnavailable
	}
	// Probe the open directory so a change at the mount path cannot redirect the write.
	if err := probeDataDirWrite(dataDirFDPath(dir)); err != nil {
		dir.Close()
		return nil, nil, errDataMountNotWritable
	}
	gateProcess, err := loadMountedSeamSecret(cfg.GateProcess, mountPoint, mount)
	if err != nil {
		dir.Close()
		return nil, nil, err
	}
	return dir, gateProcess, nil
}

func loadMountedSeamSecret(gateProcess *config.GateProcess, mountPoint string, mount *os.File) (*config.GateProcess, error) {
	if gateProcess == nil {
		return nil, nil
	}
	loaded, err := gateProcess.LoadSeamSecret(mountPoint, dataDirFDPath(mount))
	if err != nil {
		return nil, err
	}
	return &loaded, nil
}

func dataDirMountID(dir *os.File) string {
	// Mount IDs distinguish bind mounts that share their parent's device number.
	raw, err := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", dir.Fd()))
	if err == nil {
		for line := range strings.SplitSeq(string(raw), "\n") {
			if id, found := strings.CutPrefix(line, "mnt_id:"); found {
				return strings.TrimSpace(id)
			}
		}
	}
	return ""
}

func dataDirFDPath(dir *os.File) string {
	return fmt.Sprintf("/proc/self/fd/%d", dir.Fd())
}

func probeDataDirWrite(dir string) error {
	f, err := os.CreateTemp(dir, ".scro-write-probe-")
	if err != nil {
		return err
	}
	_, writeErr := f.WriteString("scro\n")
	return errors.Join(writeErr, f.Sync(), f.Close(), os.Remove(f.Name()))
}
