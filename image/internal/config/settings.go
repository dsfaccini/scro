package config

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// MaxUserDataBytes caps provider user-data JSON parsed at boot.
const MaxUserDataBytes = 64 * 1024

// DefaultClaimRelayPort is the default private VPC port for claim-relay.
const DefaultClaimRelayPort = 8443

// DefaultACMECA is Let's Encrypt staging by default; callers override via user_data (ref: X1).
const DefaultACMECA = "https://acme-staging-v02.api.letsencrypt.org/directory"

var (
	tenantIDRe    = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	routerIDRe    = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)
	dnsLabelRe    = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	claimHashRe   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	zeroHashRe    = regexp.MustCompile(`^0+$`)
	operationIDRe = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)
	rfc3339Re     = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$`)
	emailRe       = regexp.MustCompile(`^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$`)
)

// Names holds the tenant hostnames (ref: X2).
type Names struct {
	UI    string `json:"ui"`
	Vault string `json:"vault"`
	Proxy string `json:"proxy"`
}

// HostedClaim matches tenantSettings.hosted_claim.
type HostedClaim struct {
	OperationID string `json:"operation_id"`
	ClaimHash   string `json:"claim_hash"`
	ExpiresAt   string `json:"expires_at"`
}

// ACME configures DNS-01 certificate issuance via the control plane (no DNS secrets in guest).
type ACME struct {
	CAURL    string `json:"ca_url,omitempty"`
	DNS01URL string `json:"dns01_url,omitempty"`
	Email    string `json:"email,omitempty"`
}

// Settings matches the non-secret JSON payload delivered via cloud metadata user_data.
type Settings struct {
	SchemaVersion     int         `json:"scro_tenant_settings"`
	TenantID          string      `json:"tenant_id"`
	TenantIncarnation string      `json:"tenant_incarnation,omitempty"`
	Custody           string      `json:"custody"`
	Names             Names       `json:"names"`
	Port              int         `json:"port"`
	HostedClaim       HostedClaim `json:"hosted_claim"`
	RouterVPCAddrs    []string    `json:"router_vpc_addrs,omitempty"`
	VPCBindAddr       string      `json:"vpc_bind_addr,omitempty"`
	ClaimRelayPort    int         `json:"claim_relay_port,omitempty"`
	ControlPlaneCAPEM string      `json:"control_plane_ca_pem,omitempty"`
	ACME              *ACME       `json:"acme,omitempty"`
}

// IsValidClaimHash validates a 64-character lowercase hex non-zero claim hash (ref: X3).
func IsValidClaimHash(h string) bool {
	return claimHashRe.MatchString(h) && !zeroHashRe.MatchString(h)
}

// IsValidOperationID validates a claim operation identifier (ref: X3).
func IsValidOperationID(id string) bool {
	return operationIDRe.MatchString(id)
}

// IsValidRFC3339 validates an RFC 3339 timestamp with explicit timezone offset (ref: X3).
func IsValidRFC3339(ts string) bool {
	if !rfc3339Re.MatchString(ts) {
		return false
	}
	_, err := time.Parse(time.RFC3339Nano, ts)
	return err == nil
}

// IsValidRouterID validates a router identifier (ref: X4).
func IsValidRouterID(id string) bool {
	return routerIDRe.MatchString(id)
}

// IsValidHostname verifies a strict lowercase DNS hostname (no scheme, port, path, wildcard, or trailing dot).
func IsValidHostname(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	if strings.ContainsAny(host, ":/?*@ \t\r\n") || strings.HasSuffix(host, ".") || strings.HasPrefix(host, ".") {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if !dnsLabelRe.MatchString(label) {
			return false
		}
	}
	return true
}

// IsPrivateOrLoopbackIP parses an IP literal (no CIDR/zone) and requires private or loopback scope.
func IsPrivateOrLoopbackIP(raw string) (netip.Addr, error) {
	if raw == "" || strings.Contains(raw, "/") || strings.Contains(raw, "%") {
		return netip.Addr{}, fmt.Errorf("invalid IP address %q", raw)
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid IP address %q: %w", raw, err)
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || (!addr.IsPrivate() && !addr.IsLoopback()) {
		return netip.Addr{}, fmt.Errorf("IP address %q must be private or loopback", raw)
	}
	return addr, nil
}

// ParseUserData strictly parses and validates cloud metadata user_data JSON.
func ParseUserData(raw []byte) (Settings, error) {
	if len(raw) == 0 {
		return Settings{}, errors.New("empty user_data")
	}
	if len(raw) > MaxUserDataBytes {
		return Settings{}, fmt.Errorf("user_data exceeds %d bytes", MaxUserDataBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var s Settings
	if err := dec.Decode(&s); err != nil {
		return Settings{}, fmt.Errorf("parse user_data: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return Settings{}, errors.New("unexpected trailing data in user_data")
	}
	if err := s.Validate(); err != nil {
		return Settings{}, err
	}
	return s, nil
}

// Validate checks every required and optional field fail-closed.
func (s *Settings) Validate() error {
	if s.SchemaVersion != 1 {
		return fmt.Errorf("scro_tenant_settings must be 1, got %d", s.SchemaVersion)
	}
	if !tenantIDRe.MatchString(s.TenantID) {
		return fmt.Errorf("invalid tenant_id %q", s.TenantID)
	}
	if s.TenantIncarnation != "" && !IsValidRouterID(s.TenantIncarnation) {
		return fmt.Errorf("invalid tenant_incarnation %q", s.TenantIncarnation)
	}
	switch s.Custody {
	case "plain", "endorsed", "attested":
	default:
		return fmt.Errorf("invalid custody %q", s.Custody)
	}
	if !IsValidHostname(s.Names.UI) {
		return fmt.Errorf("invalid names.ui %q", s.Names.UI)
	}
	if !IsValidHostname(s.Names.Vault) {
		return fmt.Errorf("invalid names.vault %q", s.Names.Vault)
	}
	if !IsValidHostname(s.Names.Proxy) {
		return fmt.Errorf("invalid names.proxy %q", s.Names.Proxy)
	}
	if s.Names.UI == s.Names.Vault || s.Names.UI == s.Names.Proxy || s.Names.Vault == s.Names.Proxy {
		return errors.New("names.ui, names.vault, and names.proxy must be distinct")
	}
	if s.Port < 1 || s.Port > 65535 || s.Port == 80 || s.Port == 443 {
		return fmt.Errorf("invalid port %d", s.Port)
	}
	if !IsValidOperationID(s.HostedClaim.OperationID) {
		return fmt.Errorf("invalid hosted_claim.operation_id %q", s.HostedClaim.OperationID)
	}
	if !IsValidClaimHash(s.HostedClaim.ClaimHash) {
		return errors.New("invalid hosted_claim.claim_hash")
	}
	if !IsValidRFC3339(s.HostedClaim.ExpiresAt) {
		return fmt.Errorf("invalid hosted_claim.expires_at %q", s.HostedClaim.ExpiresAt)
	}
	if len(s.RouterVPCAddrs) != 0 {
		if len(s.RouterVPCAddrs) > 2 {
			return fmt.Errorf("router_vpc_addrs must contain 1 or 2 router addresses, got %d", len(s.RouterVPCAddrs))
		}
		seen := make(map[netip.Addr]struct{}, len(s.RouterVPCAddrs))
		for i, raw := range s.RouterVPCAddrs {
			addr, err := IsPrivateOrLoopbackIP(raw)
			if err != nil {
				return fmt.Errorf("router_vpc_addrs[%d]: %w", i, err)
			}
			if _, dup := seen[addr]; dup {
				return errors.New("router_vpc_addrs entries must be distinct")
			}
			seen[addr] = struct{}{}
		}
	}
	if s.VPCBindAddr != "" {
		if _, err := IsPrivateOrLoopbackIP(s.VPCBindAddr); err != nil {
			return fmt.Errorf("vpc_bind_addr: %w", err)
		}
	}
	if s.ClaimRelayPort != 0 && (s.ClaimRelayPort < 1024 || s.ClaimRelayPort > 65535) {
		return fmt.Errorf("invalid claim_relay_port %d", s.ClaimRelayPort)
	}
	if s.ControlPlaneCAPEM != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(s.ControlPlaneCAPEM)) {
			return errors.New("control_plane_ca_pem contains no valid PEM certificate")
		}
	}
	if s.ACME != nil {
		if s.ACME.CAURL != "" {
			if err := validateURL(s.ACME.CAURL, false); err != nil {
				return fmt.Errorf("acme.ca_url: %w", err)
			}
		}
		if s.ACME.DNS01URL != "" {
			if err := validateURL(s.ACME.DNS01URL, true); err != nil {
				return fmt.Errorf("acme.dns01_url: %w", err)
			}
		}
		if s.ACME.Email != "" && !emailRe.MatchString(s.ACME.Email) {
			return fmt.Errorf("invalid acme.email %q", s.ACME.Email)
		}
	}
	return nil
}

func validateURL(raw string, allowPrivateHTTP bool) error {
	if strings.ContainsAny(raw, " \t\r\n'\"") {
		return fmt.Errorf("invalid URL characters in %q", raw)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid URL %q", raw)
	}
	if u.Scheme == "https" {
		return nil
	}
	if allowPrivateHTTP && u.Scheme == "http" {
		if _, err := IsPrivateOrLoopbackIP(u.Hostname()); err == nil {
			return nil
		}
	}
	return fmt.Errorf("URL %q must use https (or private/loopback http for dns01_url)", raw)
}

func shellQuote(v string) string {
	return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'"
}

type canonicalACME struct {
	CAURL    string `json:"ca_url"`
	DNS01URL string `json:"dns01_url"`
	Email    string `json:"email"`
}

type canonicalHostedClaim struct {
	ClaimHash   string `json:"claim_hash"`
	ExpiresAt   string `json:"expires_at"`
	OperationID string `json:"operation_id"`
}

type canonicalNames struct {
	Proxy string `json:"proxy"`
	UI    string `json:"ui"`
	Vault string `json:"vault"`
}

type canonicalSettings struct {
	ACME              canonicalACME        `json:"acme"`
	ClaimRelayPort    int                  `json:"claim_relay_port"`
	ControlPlaneCAPEM string               `json:"control_plane_ca_pem"`
	Custody           string               `json:"custody"`
	HostedClaim       canonicalHostedClaim `json:"hosted_claim"`
	Names             canonicalNames       `json:"names"`
	Port              int                  `json:"port"`
	RouterVPCAddrs    []string             `json:"router_vpc_addrs"`
	TenantID          string               `json:"tenant_id"`
	TenantIncarnation string               `json:"tenant_incarnation"`
	VPCBindAddr       string               `json:"vpc_bind_addr"`
}

// SettingsSHA256 returns the lowercase 64-hex SHA-256 digest of the canonical
// JSON representation of every validated hosted setting except the schema
// version, which Validate pins to 1. An unset tenant_incarnation is "".
// Keys are sorted alphabetically at every level with HTML escaping disabled so
// the digest matches standard JSON.stringify output.
func (s *Settings) SettingsSHA256() (string, error) {
	if err := s.Validate(); err != nil {
		return "", err
	}
	relayPort := s.ClaimRelayPort
	if relayPort == 0 {
		relayPort = DefaultClaimRelayPort
	}
	routers := make([]string, len(s.RouterVPCAddrs))
	copy(routers, s.RouterVPCAddrs)
	var acme canonicalACME
	if s.ACME != nil {
		acme = canonicalACME{
			CAURL:    s.ACME.CAURL,
			DNS01URL: s.ACME.DNS01URL,
			Email:    s.ACME.Email,
		}
	}
	cs := canonicalSettings{
		ACME:              acme,
		ClaimRelayPort:    relayPort,
		ControlPlaneCAPEM: s.ControlPlaneCAPEM,
		Custody:           s.Custody,
		HostedClaim: canonicalHostedClaim{
			ClaimHash:   s.HostedClaim.ClaimHash,
			ExpiresAt:   s.HostedClaim.ExpiresAt,
			OperationID: s.HostedClaim.OperationID,
		},
		Names: canonicalNames{
			Proxy: s.Names.Proxy,
			UI:    s.Names.UI,
			Vault: s.Names.Vault,
		},
		Port:              s.Port,
		RouterVPCAddrs:    routers,
		TenantID:          s.TenantID,
		TenantIncarnation: s.TenantIncarnation,
		VPCBindAddr:       s.VPCBindAddr,
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(cs); err != nil {
		return "", err
	}
	raw := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// FormatEnv emits safe, validated POSIX shell assignments for scro-init.
func (s *Settings) FormatEnv() string {
	var b strings.Builder
	write := func(k, v string) {
		fmt.Fprintf(&b, "%s=%s\n", k, shellQuote(v))
	}
	write("SCRO_USERDATA_PRESENT", "1")
	write("SCRO_TENANT_ID", s.TenantID)
	if s.TenantIncarnation != "" {
		write("SCRO_TENANT_INCARNATION", s.TenantIncarnation)
	}
	write("SCRO_CUSTODY", s.Custody)
	write("SCRO_UI_HOST", s.Names.UI)
	write("SCRO_VAULT_HOST", s.Names.Vault)
	write("SCRO_PROXY_HOST", s.Names.Proxy)
	write("SCRO_TENANT_PORT", fmt.Sprintf("%d", s.Port))
	write("SCRO_PROXY_HOSTED_CLAIM", "on")
	write("SCRO_PROXY_HOSTED_CLAIM_OPERATION", s.HostedClaim.OperationID)
	write("SCRO_PROXY_HOSTED_CLAIM_HASH", s.HostedClaim.ClaimHash)
	write("SCRO_PROXY_HOSTED_CLAIM_EXPIRES_AT", s.HostedClaim.ExpiresAt)
	write("SCRO_PROXY_HOSTED_CLAIM_SOCKET", "on")
	if len(s.RouterVPCAddrs) > 0 {
		write("SCRO_ROUTER_VPC_ADDRS", strings.Join(s.RouterVPCAddrs, ","))
	}
	if s.VPCBindAddr != "" {
		write("SCRO_VPC_BIND_ADDR", s.VPCBindAddr)
	}
	relayPort := s.ClaimRelayPort
	if relayPort == 0 {
		relayPort = DefaultClaimRelayPort
	}
	write("SCRO_CLAIM_RELAY_PORT", fmt.Sprintf("%d", relayPort))
	if s.ControlPlaneCAPEM != "" {
		write("SCRO_HAS_CONTROL_PLANE_CA", "1")
	}
	if s.ACME != nil && s.ACME.CAURL != "" {
		write("SCRO_ACME_CA_URL", s.ACME.CAURL)
	}
	if s.ACME != nil && s.ACME.DNS01URL != "" {
		write("SCRO_ACME_DNS01_URL", s.ACME.DNS01URL)
	}
	if digest, err := s.SettingsSHA256(); err == nil {
		write("SCRO_SETTINGS_SHA256", digest)
	}
	return b.String()
}
