package main

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/ca"
	"github.com/dsfaccini/scro/proxy/internal/proxy"
)

func upgradeNotice(args []string) error {
	if len(args) == 0 {
		return errors.New("expected issue or serve")
	}
	flags := flag.NewFlagSet("upgrade-notice "+args[0], flag.ContinueOnError)
	switch args[0] {
	case "issue":
		dir := flags.String("ca-dir", "/data", "directory with the installed proxy CA")
		hosts := flags.String("proxy-hosts", "", "installed proxy TLS identities")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		authority, err := ca.LoadExisting(*dir)
		if err != nil {
			return err
		}
		agent, err := authority.IssueServerCertificate([]string{proxy.UpgradeAgentHost})
		if err != nil {
			return err
		}
		var outer []byte
		if *hosts != "" {
			outer, err = authority.IssueServerCertificate(strings.Split(*hosts, ","))
			if err != nil {
				return err
			}
		}
		return json.NewEncoder(os.Stdout).Encode(struct {
			Agent []byte
			Proxy []byte
		}{Agent: agent, Proxy: outer})
	case "serve":
		addr := flags.String("addr", ":8080", "temporary listener address")
		network := flags.String("network", "tcp", "listener address families")
		dir := flags.String("credentials", "", "directory with the pre-issued leaf credentials")
		version := flags.String("version", "", "target scro version")
		plain := flags.Bool("plain", false, "serve plaintext CONNECT")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		// The host installs the network restrictions before publishing the leaves.
		agentFile := filepath.Join(*dir, "agent.pem")
		if err := waitForNoticeCredentials(agentFile); err != nil {
			return err
		}
		agent, err := tls.LoadX509KeyPair(agentFile, agentFile)
		if err != nil {
			return err
		}
		var outer *tls.Certificate
		if !*plain {
			proxyFile := filepath.Join(*dir, "proxy.pem")
			certificate, err := tls.LoadX509KeyPair(proxyFile, proxyFile)
			if err != nil {
				return err
			}
			outer = &certificate
		}
		listener, err := net.Listen(*network, *addr)
		if err != nil {
			return err
		}
		defer listener.Close()
		return proxy.ServeUpgradeNotice(listener, outer, agent, *version)
	default:
		return errors.New("expected issue or serve")
	}
}

func waitForNoticeCredentials(file string) error {
	for range 100 {
		if _, err := os.Stat(file); err == nil {
			return nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("upgrade notice credentials did not arrive")
}
