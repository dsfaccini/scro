package server

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

// PlannedRestartFile is the marker the host kit writes to the proxy data
// directory right before a planned restart (docs/design/upgrade-robustness.md
// §3.3, Q8). The new process reads and deletes it at start; root can write it,
// so it is a label, not a control.
const PlannedRestartFile = "planned-restart.json"

const (
	maxPlannedRestartBytes = 1024
	maxPlannedRestartAge   = 10 * time.Minute
	maxPlannedRestartSkew  = 1 * time.Minute
)

var plannedVersionRE = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}$`)

type plannedRestart struct {
	Version string `json:"version"`
	At      string `json:"at"`
}

// consumePlannedRestart reads and removes PlannedRestartFile from dataDir.
// It returns (version, true) only when the file exists, parses strictly, has a
// valid version, and carries a timestamp within maxPlannedRestartAge of now.
// Any existing file is removed regardless, so a stale or malformed marker
// never mislabels a later unexpected restart.
func consumePlannedRestart(dataDir string, now time.Time, logger *slog.Logger) (string, bool) {
	path := filepath.Join(dataDir, PlannedRestartFile)
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	data, readErr := io.ReadAll(io.LimitReader(f, maxPlannedRestartBytes+1))
	f.Close()
	if rmErr := os.Remove(path); rmErr != nil && !os.IsNotExist(rmErr) {
		logger.Warn("could not remove planned restart marker", "err", rmErr)
	}
	if readErr != nil || len(data) > maxPlannedRestartBytes {
		logger.Warn("ignoring unreadable or oversized planned restart marker")
		return "", false
	}
	var pr plannedRestart
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&pr); err != nil {
		logger.Warn("ignoring malformed planned restart marker", "err", err)
		return "", false
	}
	if _, err := dec.Token(); err != io.EOF {
		logger.Warn("ignoring planned restart marker with trailing data")
		return "", false
	}
	if !plannedVersionRE.MatchString(pr.Version) {
		logger.Warn("ignoring planned restart marker with invalid version")
		return "", false
	}
	at, err := time.Parse(time.RFC3339, pr.At)
	if err != nil {
		logger.Warn("ignoring planned restart marker with invalid timestamp", "err", err)
		return "", false
	}
	if age := now.Sub(at); age > maxPlannedRestartAge || age < -maxPlannedRestartSkew {
		logger.Warn("ignoring stale planned restart marker", "at", pr.At)
		return "", false
	}
	logger.Info("planned restart marker read", "version", pr.Version, "at", pr.At)
	return pr.Version, true
}
