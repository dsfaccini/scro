package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/dsfaccini/scro/image/internal/config"
)

func readBounded(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("file %s exceeds %d bytes", path, max)
	}
	return data, nil
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: scro-config <parse-userdata|render-caddyfile|write-ca|extract-meta|fetch-imdsv2|sync-relay-cert|export-public-certs> <file> [out...]")
		os.Exit(2)
	}
	cmd := os.Args[1]
	switch cmd {
	case "parse-userdata":
		if len(os.Args) != 3 {
			fmt.Fprintln(os.Stderr, "usage: scro-config parse-userdata <file>")
			os.Exit(2)
		}
		raw, err := os.ReadFile(os.Args[2])
		if err != nil {
			fmt.Fprintf(os.Stderr, "scro-config: read %s: %v\n", os.Args[2], err)
			os.Exit(1)
		}
		s, err := config.ParseUserData(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "scro-config: %v\n", err)
			os.Exit(1)
		}
		fmt.Print(s.FormatEnv())
	case "render-caddyfile":
		if len(os.Args) != 4 {
			fmt.Fprintln(os.Stderr, "usage: scro-config render-caddyfile <userdata-file> <out-file>")
			os.Exit(2)
		}
		raw, err := os.ReadFile(os.Args[2])
		if err != nil {
			fmt.Fprintf(os.Stderr, "scro-config: read %s: %v\n", os.Args[2], err)
			os.Exit(1)
		}
		s, err := config.ParseUserData(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "scro-config: %v\n", err)
			os.Exit(1)
		}
		cf, err := config.RenderCaddyfile(s)
		if err != nil {
			fmt.Fprintf(os.Stderr, "scro-config: %v\n", err)
			os.Exit(1)
		}
		if err := os.MkdirAll(filepath.Dir(os.Args[3]), 0o700); err != nil {
			fmt.Fprintf(os.Stderr, "scro-config: mkdir: %v\n", err)
			os.Exit(1)
		}
		if err := os.WriteFile(os.Args[3], []byte(cf), 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "scro-config: write %s: %v\n", os.Args[3], err)
			os.Exit(1)
		}
	case "write-ca":
		if len(os.Args) != 4 {
			fmt.Fprintln(os.Stderr, "usage: scro-config write-ca <userdata-file> <out-file>")
			os.Exit(2)
		}
		raw, err := os.ReadFile(os.Args[2])
		if err != nil {
			fmt.Fprintf(os.Stderr, "scro-config: read %s: %v\n", os.Args[2], err)
			os.Exit(1)
		}
		s, err := config.ParseUserData(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "scro-config: %v\n", err)
			os.Exit(1)
		}
		if s.ControlPlaneCAPEM == "" {
			fmt.Fprintln(os.Stderr, "scro-config: no control_plane_ca_pem in user_data")
			os.Exit(1)
		}
		if err := os.MkdirAll(filepath.Dir(os.Args[3]), 0o700); err != nil {
			fmt.Fprintf(os.Stderr, "scro-config: mkdir: %v\n", err)
			os.Exit(1)
		}
		if err := os.WriteFile(os.Args[3], []byte(s.ControlPlaneCAPEM), 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "scro-config: write %s: %v\n", os.Args[3], err)
			os.Exit(1)
		}
	case "extract-meta":
		if len(os.Args) != 5 {
			fmt.Fprintln(os.Stderr, "usage: scro-config extract-meta <meta-json-path> <out-userdata-path> <out-net-sh-path>")
			os.Exit(2)
		}
		raw, err := readBounded(os.Args[2], config.MaxMetaBytes)
		if err != nil {
			fmt.Fprintf(os.Stderr, "scro-config: %v\n", err)
			os.Exit(1)
		}
		meta, err := config.ExtractMeta(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "scro-config: %v\n", err)
			os.Exit(1)
		}
		for _, p := range []string{os.Args[3], os.Args[4]} {
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				fmt.Fprintf(os.Stderr, "scro-config: mkdir: %v\n", err)
				os.Exit(1)
			}
		}
		if err := os.WriteFile(os.Args[3], []byte(meta.UserData), 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "scro-config: write %s: %v\n", os.Args[3], err)
			os.Exit(1)
		}
		netSh := config.FormatNetScript(meta.PrivateInterfaces)
		if err := os.WriteFile(os.Args[4], []byte(netSh), 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "scro-config: write %s: %v\n", os.Args[4], err)
			os.Exit(1)
		}
	case "fetch-imdsv2":
		if len(os.Args) != 3 {
			fmt.Fprintln(os.Stderr, "usage: scro-config fetch-imdsv2 <out-userdata-path>")
			os.Exit(2)
		}
		raw, err := config.FetchIMDSv2UserData(context.Background(), config.DefaultIMDSBaseURL, nil)
		if err != nil {
			fmt.Fprintf(os.Stderr, "scro-config: %v\n", err)
			os.Exit(1)
		}
		if err := os.MkdirAll(filepath.Dir(os.Args[2]), 0o700); err != nil {
			fmt.Fprintf(os.Stderr, "scro-config: mkdir: %v\n", err)
			os.Exit(1)
		}
		if err := os.WriteFile(os.Args[2], raw, 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "scro-config: write %s: %v\n", os.Args[2], err)
			os.Exit(1)
		}
	case "sync-relay-cert":
		if len(os.Args) != 6 {
			fmt.Fprintln(os.Stderr, "usage: scro-config sync-relay-cert <caddy-cert-dir> <vault-host> <out-dir> <group-gid>")
			os.Exit(2)
		}
		gid, err := strconv.Atoi(os.Args[5])
		if err != nil || gid < 0 {
			fmt.Fprintf(os.Stderr, "scro-config: invalid group gid %q\n", os.Args[5])
			os.Exit(2)
		}
		if err := config.SyncRelayKeyPair(os.Args[2], os.Args[3], os.Args[4], gid, time.Now()); err != nil {
			if errors.Is(err, config.ErrCertNotFound) {
				os.Exit(3)
			}
			fmt.Fprintf(os.Stderr, "scro-config: sync-relay-cert: %v\n", err)
			os.Exit(1)
		}
	case "export-public-certs":
		if len(os.Args) != 7 {
			fmt.Fprintln(os.Stderr, "usage: scro-config export-public-certs <caddy-cert-dir> <vault-host> <ui-host> <out-dir> <proxy-gid>")
			os.Exit(2)
		}
		gid, err := strconv.Atoi(os.Args[6])
		if err != nil || gid < 0 {
			fmt.Fprintf(os.Stderr, "scro-config: invalid proxy gid %q\n", os.Args[6])
			os.Exit(2)
		}
		if err := config.ExportPublicCerts(os.Args[2], os.Args[3], os.Args[4], os.Args[5], gid, time.Now()); err != nil {
			if errors.Is(err, config.ErrCertNotFound) {
				os.Exit(3)
			}
			fmt.Fprintf(os.Stderr, "scro-config: export-public-certs: %v\n", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "scro-config: unknown command %q\n", cmd)
		os.Exit(2)
	}
}
