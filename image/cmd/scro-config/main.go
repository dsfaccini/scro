package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/dsfaccini/scro/image/internal/config"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: scro-config <parse-userdata|render-caddyfile|write-ca> <file> [out]")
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
	default:
		fmt.Fprintf(os.Stderr, "scro-config: unknown command %q\n", cmd)
		os.Exit(2)
	}
}
