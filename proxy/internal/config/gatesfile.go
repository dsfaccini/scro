package config

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

const maxGatesFileBytes = 1 << 20

// ParseGatesFile parses an env-format fetch-lists file (such as
// gate/deploy/proxy-gate.env.example): blank lines and '#' comments are
// ignored, every other line is SCRO_PROXY_GATE_<ID>_<SETTING>=value, and every
// gate setting passes parseGates. It does no I/O.
func ParseGatesFile(data []byte) (map[string]Gate, error) {
	env := map[string]string{}
	var errs []error
	for i, raw := range strings.Split(string(data), "\n") {
		lineNo := i + 1
		line := strings.TrimSuffix(raw, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			errs = append(errs, fmt.Errorf("line %d: expected KEY=value", lineNo))
			continue
		}
		if strings.HasPrefix(k, oldPrefix) {
			errs = append(errs, fmt.Errorf("line %d (%s): an old name, refused since cram became scro; set SCRO_%s instead", lineNo, k, strings.TrimPrefix(k, oldPrefix)))
			continue
		}
		if !strings.HasPrefix(k, gatePrefix) {
			errs = append(errs, fmt.Errorf("line %d (%s): only SCRO_PROXY_GATE_* variables are allowed in the gates file", lineNo, k))
			continue
		}
		if _, dup := env[k]; dup {
			errs = append(errs, fmt.Errorf("line %d (%s): set more than once", lineNo, k))
			continue
		}
		env[k] = v
	}
	gates, err := parseGates(env)
	if err != nil {
		errs = append(errs, err)
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return gates, nil
}

// LoadGatesFile reads path (at most 1 MiB) and parses it with ParseGatesFile.
func LoadGatesFile(path string) (map[string]Gate, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxGatesFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxGatesFileBytes {
		return nil, fmt.Errorf("gates file exceeds %d bytes", maxGatesFileBytes)
	}
	return ParseGatesFile(data)
}
