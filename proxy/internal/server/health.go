package server

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// CheckHealth probes GET /v1/status on the local vault listener, for the
// distroless image's compose healthcheck (docs/design/upgrade-robustness.md §3.3).
func CheckHealth(vaultAddr string, tlsEnabled bool) error {
	host, port, err := net.SplitHostPort(vaultAddr)
	if err != nil || port == "" {
		return fmt.Errorf("invalid vault listener address %q", vaultAddr)
	}
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	scheme := "http"
	tr := &http.Transport{Proxy: nil}
	if tlsEnabled {
		scheme = "https"
		// Local self-probe on loopback only; the listener's leaf is for the public vault host.
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}
	}
	client := &http.Client{Timeout: 3 * time.Second, Transport: tr}
	resp, err := client.Get(scheme + "://" + net.JoinHostPort(host, port) + "/v1/status")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("vault listener answered %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return err
	}
	var st struct {
		Vault string `json:"vault"`
	}
	if err := json.Unmarshal(body, &st); err != nil {
		return fmt.Errorf("vault status did not decode: %w", err)
	}
	if st.Vault != "uninitialized" && st.Vault != "locked" && st.Vault != "unlocked" {
		return errors.New("vault status holds an unknown vault state")
	}
	return nil
}
