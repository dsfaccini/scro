package config

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const maxSeamSecretFileBytes = 4096

// LoadSeamSecret loads the configured file into a copy of the gate settings.
// If mountedPath is set, paths below mountPoint are opened relative to it.
func (p GateProcess) LoadSeamSecret(mountPoint, mountedPath string) (GateProcess, error) {
	if p.seamSecretFile == "" {
		return p, nil
	}
	const flags = os.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	path := p.seamSecretFile
	if mountedPath != "" {
		if rel, err := filepath.Rel(mountPoint, path); err == nil && filepath.IsLocal(rel) {
			path = filepath.Join(mountedPath, rel)
		}
	}
	f, err := os.OpenFile(path, flags, 0)
	if errors.Is(err, os.ErrNotExist) {
		return GateProcess{}, fmt.Errorf("SCRO_PROXY_SEAM_SECRET_FILE: %w", os.ErrNotExist)
	}
	if err != nil {
		return GateProcess{}, errors.New("SCRO_PROXY_SEAM_SECRET_FILE: cannot open file")
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || info.Mode() != 0o600 {
		return GateProcess{}, errors.New("SCRO_PROXY_SEAM_SECRET_FILE: must be a regular file with mode 0600")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxSeamSecretFileBytes+1))
	if err != nil {
		return GateProcess{}, errors.New("SCRO_PROXY_SEAM_SECRET_FILE: cannot read file")
	}
	if len(raw) > maxSeamSecretFileBytes {
		return GateProcess{}, errors.New("SCRO_PROXY_SEAM_SECRET_FILE: exceeds 4096 bytes")
	}
	value := string(raw)
	if line, ok := strings.CutSuffix(value, "\n"); ok {
		value = strings.TrimSuffix(line, "\r")
	}
	for _, char := range value {
		if char < ' ' || char > '~' {
			return GateProcess{}, errors.New("SCRO_PROXY_SEAM_SECRET_FILE: must contain a single line of printable ASCII")
		}
	}
	if p.SeamSecret, err = parseSeamSecret(value); err != nil {
		return GateProcess{}, fmt.Errorf("SCRO_PROXY_SEAM_SECRET_FILE: %w", err)
	}
	return p, nil
}
