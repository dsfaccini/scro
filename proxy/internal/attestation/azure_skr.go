package attestation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	// MaxBundleSize matches maxBundleResponseBytes in gate/apps/cli/src/attestation/live.ts.
	MaxBundleSize = 256 * 1024
	// MaxCCEPolicySize bounds the decoded Azure CCE policy bytes so its base64
	// encoding (~171 KiB) leaves ~85 KiB headroom inside MaxBundleSize (256 KiB).
	MaxCCEPolicySize = 128 * 1024
	// MaxSKRResponseSize bounds each HTTP response read from the SKR sidecar.
	MaxSKRResponseSize = 256 * 1024

	defaultSKRTimeout     = 15 * time.Second
	defaultSKRDialTimeout = 5 * time.Second
	defaultSKRKeepAlive   = 30 * time.Second

	snpReportDataOffset  = 0x50
	snpReportDataEnd     = 0x90
	snpMeasurementOffset = 0x90
	snpMeasurementEnd    = 0xc0
	snpHostDataOffset    = 0xc0
	snpHostDataEnd       = 0xe0
	snpReportIDOffset    = 0x140
	snpReportIDEnd       = 0x160
)

// AzureSKRConfig configures an AzureSKRService backed by a local Azure ACI
// Secure Key Release (SKR) sidecar container.
type AzureSKRConfig struct {
	// Endpoint is the base URL of the local SKR sidecar (loopback http:// origin only).
	Endpoint string
	// MAAEndpoint is the Microsoft Azure Attestation endpoint passed to POST /attest/maa
	// (either a bare hostname or an https:// origin without path, query, fragment, or credentials).
	MAAEndpoint string
	// CCEPolicy holds the exact decoded Azure Confidential Computing Enforcement policy bytes
	// whose SHA-256 digest must match SNP HOST_DATA.
	CCEPolicy []byte
	// ProxyCADigest returns the lowercase 64-hex SHA-256 of the live proxy CA DER bytes.
	ProxyCADigest func() string
	// Bindings supplies settings_sha256, vault_tls_spki_sha256, and ui_tls_spki_sha256.
	// AzureSKRService always enforces all four digests (ignoring Bindings.Required) and
	// fails closed with ErrUnavailable when any digest is missing, unreadable, or invalid.
	Bindings HostedBindings
	// CertChain optionally supplies the VCEK/ASK/ARK DER certificate chain when the
	// sidecar's /attest/combined response omits endorsements. Malformed non-empty
	// endorsements always fail closed and never fall back to CertChain.
	CertChain func() (leaf, intermediate, root []byte, err error)
	// IntermediateDER and RootDER supply fallback AMD ASK and ARK DER certificates
	// when endorsements carries only the leaf VCEK certificate. Both must be set together.
	IntermediateDER []byte
	RootDER         []byte
	// HTTPClient overrides the default loopback HTTP client (intended for tests).
	HTTPClient *http.Client
}

// AzureSKRService generates fresh Azure SEV-SNP attestation bundles via a local
// Azure ACI SKR sidecar for GET /v1/attestation.
type AzureSKRService struct {
	endpoint      string
	maaEndpoint   string
	ccePolicy     []byte
	ccePolicyHash [32]byte
	proxyCADigest func() string
	bindings      HostedBindings
	certChain     func() (leaf, intermediate, root []byte, err error)
	intermediate  []byte
	root          []byte
	client        *http.Client
	mu            sync.Mutex
}

// NewAzureSKRService validates cfg and constructs an AzureSKRService.
func NewAzureSKRService(cfg AzureSKRConfig) (*AzureSKRService, error) {
	endpoint, err := ValidateSKREndpoint(cfg.Endpoint)
	if err != nil {
		return nil, err
	}
	maaEndpoint, err := ValidateMAAEndpoint(cfg.MAAEndpoint)
	if err != nil {
		return nil, err
	}
	if len(cfg.CCEPolicy) == 0 || len(cfg.CCEPolicy) > MaxCCEPolicySize {
		return nil, fmt.Errorf("azure attestation CCE policy must be 1..%d bytes", MaxCCEPolicySize)
	}
	if (len(cfg.IntermediateDER) == 0) != (len(cfg.RootDER) == 0) {
		return nil, errors.New("azure attestation fallback intermediate and root certificates must be set together")
	}
	client := cfg.HTTPClient
	if client == nil {
		client = defaultSKRHTTPClient()
	}
	policy := bytes.Clone(cfg.CCEPolicy)
	return &AzureSKRService{
		endpoint:      endpoint,
		maaEndpoint:   maaEndpoint,
		ccePolicy:     policy,
		ccePolicyHash: sha256.Sum256(policy),
		proxyCADigest: cfg.ProxyCADigest,
		bindings:      cfg.Bindings,
		certChain:     cfg.CertChain,
		intermediate:  bytes.Clone(cfg.IntermediateDER),
		root:          bytes.Clone(cfg.RootDER),
		client:        client,
	}, nil
}

// SetHostedBindings updates the runtime digest bindings used when generating bundles.
func (s *AzureSKRService) SetHostedBindings(b HostedBindings) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bindings = b
}

func defaultSKRHTTPClient() *http.Client {
	dialer := &net.Dialer{
		Timeout:   defaultSKRDialTimeout,
		KeepAlive: defaultSKRKeepAlive,
	}
	dialContext := newLoopbackDialContext(func(ctx context.Context, host string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}, dialer)
	transport := &http.Transport{
		Proxy:       nil,
		DialContext: dialContext,
	}
	if dt, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = dt.Clone()
		transport.Proxy = nil
		transport.DialContext = dialContext
	}
	return &http.Client{
		Transport: transport,
		Timeout:   defaultSKRTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func newLoopbackDialContext(
	lookup func(ctx context.Context, host string) ([]netip.Addr, error),
	dialer *net.Dialer,
) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, errors.New("azure SKR sidecar dial address invalid")
		}
		if rawIP, err := netip.ParseAddr(host); err == nil {
			if rawIP.Zone() != "" {
				return nil, errors.New("azure SKR sidecar address must not include a zone")
			}
			ip := rawIP.Unmap()
			if !ip.IsLoopback() {
				return nil, errors.New("azure SKR sidecar address is not loopback")
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		}
		ips, err := lookup(ctx, host)
		if err != nil || len(ips) == 0 {
			return nil, errors.New("azure SKR sidecar host resolution failed")
		}
		loopbackIPs := make([]netip.Addr, 0, len(ips))
		for _, rawIP := range ips {
			if rawIP.Zone() != "" {
				return nil, errors.New("azure SKR sidecar resolved address must not include a zone")
			}
			ip := rawIP.Unmap()
			if !ip.IsLoopback() {
				return nil, errors.New("azure SKR sidecar resolved to a non-loopback address")
			}
			loopbackIPs = append(loopbackIPs, ip)
		}
		var lastErr error
		for _, ip := range loopbackIPs {
			conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
}

// ValidateSKREndpoint validates that raw is a loopback http:// origin URL
// without credentials, path, query, or fragment.
func ValidateSKREndpoint(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.Host == "" {
		return "", errors.New("azure SKR sidecar endpoint must be a loopback http:// origin URL")
	}
	if u.User != nil {
		return "", errors.New("azure SKR sidecar endpoint must not include credentials")
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("azure SKR sidecar endpoint must be an origin URL without path, query, or fragment")
	}
	host := u.Hostname()
	if !isLoopbackHost(host) {
		return "", errors.New("azure SKR sidecar endpoint must use a loopback host")
	}
	return "http://" + u.Host, nil
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

func isStrictDNSHostname(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
			if !isAlphaNum && c != '-' {
				return false
			}
		}
	}
	// Reject all-numeric or hex-encoded (0x...) TLDs so non-canonical IPv4
	// literals like 127.1, 0177.0.0.1, 0x7f.0.0.1, and 127.0.0.0x1 never pass.
	last := labels[len(labels)-1]
	if strings.HasPrefix(last, "0x") || strings.HasPrefix(last, "0X") {
		return false
	}
	for i := 0; i < len(last); i++ {
		c := last[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			return true
		}
	}
	return false
}

// ValidateMAAEndpoint validates a Microsoft Azure Attestation endpoint as
// either a bare DNS hostname or an https:// origin whose host is a strict DNS
// hostname without port, userinfo, path, query, fragment, or IP literal.
func ValidateMAAEndpoint(raw string) (string, error) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return "", errors.New("azure MAA endpoint must be a non-empty DNS hostname or https:// origin")
	}
	if strings.Contains(raw, "://") {
		if !strings.HasPrefix(raw, "https://") {
			return "", errors.New("azure MAA endpoint URL must use https://")
		}
		if strings.ContainsAny(raw, "\\@%?#") {
			return "", errors.New("azure MAA endpoint must not include credentials, query, fragment, or escapes")
		}
		for i := 0; i < len(raw); i++ {
			if raw[i] <= 0x20 || raw[i] >= 0x7f {
				return "", errors.New("azure MAA endpoint must not include whitespace or control characters")
			}
		}
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.User != nil || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" {
			return "", errors.New("azure MAA endpoint URL must be a valid https:// origin")
		}
		if u.Path != "" && u.Path != "/" {
			return "", errors.New("azure MAA endpoint must not include a path")
		}
		if u.Port() != "" || strings.Contains(u.Host, ":") {
			return "", errors.New("azure MAA endpoint must not include a port")
		}
		host := u.Hostname()
		if !isStrictDNSHostname(host) {
			return "", errors.New("azure MAA endpoint host must be a valid DNS hostname (no IP literals)")
		}
		return "https://" + host, nil
	}
	if !isStrictDNSHostname(raw) {
		return "", errors.New("azure MAA endpoint must be a valid DNS hostname or https:// origin")
	}
	return raw, nil
}

// LoadCCEPolicyBase64File reads a bounded regular file containing a base64-encoded
// Azure CCE policy (such as security-policy-base64 from the ACI security context).
// It rejects FIFOs, devices, directories, and symlinks to non-regular files without blocking.
func LoadCCEPolicyBase64File(path string) ([]byte, error) {
	statInfo, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !statInfo.Mode().IsRegular() {
		return nil, errors.New("CCE policy file must be a regular file")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("CCE policy file must be a regular file")
	}
	encodedMax := base64.StdEncoding.EncodedLen(MaxCCEPolicySize) + 4
	data, err := io.ReadAll(io.LimitReader(f, int64(encodedMax)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > encodedMax {
		return nil, fmt.Errorf("CCE policy file exceeds maximum size")
	}
	trimmed := strings.TrimSpace(string(data))
	decoded, err := decodeStrictBase64(trimmed)
	if err != nil {
		return nil, fmt.Errorf("decode base64 CCE policy: %w", err)
	}
	if len(decoded) == 0 || len(decoded) > MaxCCEPolicySize {
		return nil, fmt.Errorf("azure attestation CCE policy must be 1..%d bytes", MaxCCEPolicySize)
	}
	return decoded, nil
}

func decodeStrictBase64(s string) ([]byte, error) {
	if s == "" {
		return nil, errors.New("empty base64 value")
	}
	out, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, err
	}
	if len(out) == 0 || base64.StdEncoding.EncodeToString(out) != s {
		return nil, errors.New("non-canonical base64 value")
	}
	return out, nil
}

func decodeStrictBase64URL(s string) ([]byte, error) {
	if s == "" {
		return nil, errors.New("empty base64url value")
	}
	out, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, err
	}
	if len(out) == 0 || base64.RawURLEncoding.EncodeToString(out) != s {
		return nil, errors.New("non-canonical base64url value")
	}
	return out, nil
}

// decodeUniqueJSONObject parses a JSON object while rejecting duplicate keys
// and trailing tokens after the closing brace.
func decodeUniqueJSONObject(data []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, errors.New("expected JSON object")
	}
	fields := make(map[string]json.RawMessage)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, errors.New("expected JSON object key")
		}
		if _, dup := fields[key]; dup {
			return nil, fmt.Errorf("duplicate JSON key %q", key)
		}
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return nil, err
		}
		fields[key] = val
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return nil, errors.New("expected closing JSON object brace")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("unexpected trailing JSON token")
	}
	return fields, nil
}

func decodeJSONStringField(fields map[string]json.RawMessage, name string) (string, bool, error) {
	raw, exists := fields[name]
	if !exists {
		return "", false, nil
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return "", true, fmt.Errorf("field %q must be a string", name)
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", true, fmt.Errorf("field %q must be a string", name)
	}
	return s, true, nil
}

func decodeAllPEMCerts(data []byte) ([][]byte, error) {
	const pemCertHeader = "-----BEGIN CERTIFICATE-----"
	var ders [][]byte
	rest := data
	for {
		trimmed := bytes.TrimSpace(rest)
		if len(trimmed) == 0 {
			break
		}
		if !bytes.HasPrefix(trimmed, []byte(pemCertHeader)) {
			return nil, errors.New("certificate chain must contain only PEM CERTIFICATE blocks")
		}
		after := trimmed[len(pemCertHeader):]
		if !bytes.HasPrefix(after, []byte("\n")) && !bytes.HasPrefix(after, []byte("\r\n")) {
			return nil, errors.New("certificate chain must contain only PEM CERTIFICATE blocks")
		}
		block, next := pem.Decode(trimmed)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, errors.New("certificate chain must contain only PEM CERTIFICATE blocks")
		}
		if len(block.Headers) != 0 {
			return nil, errors.New("certificate PEM block must not contain headers")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !bytes.Equal(cert.Raw, block.Bytes) {
			return nil, errors.New("certificate PEM does not contain canonical X.509 DER")
		}
		ders = append(ders, bytes.Clone(block.Bytes))
		rest = next
	}
	if len(ders) == 0 {
		return nil, errors.New("certificate chain is empty")
	}
	return ders, nil
}

func orderAndVerifyCertChain(ders [][]byte, fallbackInter, fallbackRoot []byte) (leafDER, interDER, rootDER []byte, err error) {
	switch len(ders) {
	case 1:
		if len(fallbackInter) == 0 || len(fallbackRoot) == 0 {
			return nil, nil, nil, errors.New("missing AMD intermediate or root certificate")
		}
		ders = [][]byte{ders[0], fallbackInter, fallbackRoot}
	case 3:
	default:
		return nil, nil, nil, fmt.Errorf("expected 3 certificates in Azure chain (or 1 leaf with fallback), got %d", len(ders))
	}

	var parsed [3]*x509.Certificate
	for i, der := range ders {
		c, parseErr := x509.ParseCertificate(der)
		if parseErr != nil || !bytes.Equal(c.Raw, der) {
			return nil, nil, nil, errors.New("certificate is not canonical X.509 DER")
		}
		parsed[i] = c
	}

	var leaves, inters, roots []*x509.Certificate
	for _, c := range parsed {
		if !c.IsCA {
			leaves = append(leaves, c)
			continue
		}
		if c.CheckSignatureFrom(c) == nil {
			roots = append(roots, c)
		} else {
			inters = append(inters, c)
		}
	}
	if len(leaves) != 1 || len(inters) != 1 || len(roots) != 1 {
		return nil, nil, nil, errors.New("Azure certificate chain must contain exactly one leaf, intermediate, and self-signed root")
	}
	leaf, inter, root := leaves[0], inters[0], roots[0]
	if bytes.Equal(inter.Raw, root.Raw) {
		return nil, nil, nil, errors.New("Azure intermediate and root certificates must be distinct")
	}
	if err := inter.CheckSignatureFrom(root); err != nil {
		return nil, nil, nil, errors.New("Azure intermediate certificate is not signed by root")
	}
	if err := leaf.CheckSignatureFrom(inter); err != nil {
		return nil, nil, nil, errors.New("Azure VCEK leaf certificate is not signed by intermediate")
	}
	return bytes.Clone(leaf.Raw), bytes.Clone(inter.Raw), bytes.Clone(root.Raw), nil
}

// ParseAzureCertChain parses an Azure AMD certificate chain from either:
//   - the THIM / ACI host-amd-cert JSON format ({"vcekCert": "<PEM>", "certificateChain": "<PEM>", ...}), or
//   - concatenated PEM CERTIFICATE blocks (VCEK leaf, ASK intermediate, ARK root).
//
// When only the leaf certificate is present, fallbackInter and fallbackRoot
// supply the intermediate and root DER certificates. The resulting chain is
// checked for canonical DER, CA roles, and valid signatures from root to leaf.
func ParseAzureCertChain(data, fallbackInter, fallbackRoot []byte) (leaf, intermediate, root []byte, err error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, nil, nil, errors.New("Azure endorsements certificate chain is empty")
	}
	var ders [][]byte
	if trimmed[0] == '{' {
		fields, err := decodeUniqueJSONObject(trimmed)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("parse Azure certificate JSON: %w", err)
		}
		vcekPEM, ok, err := decodeJSONStringField(fields, "vcekCert")
		if err != nil || !ok || strings.TrimSpace(vcekPEM) == "" {
			return nil, nil, nil, errors.New("Azure certificate JSON missing valid vcekCert")
		}
		vcekDERs, err := decodeAllPEMCerts([]byte(vcekPEM))
		if err != nil || len(vcekDERs) != 1 {
			return nil, nil, nil, errors.New("Azure certificate JSON vcekCert must contain exactly one certificate")
		}
		ders = append(ders, vcekDERs[0])

		chainPEM, hasChain, err := decodeJSONStringField(fields, "certificateChain")
		if err != nil {
			return nil, nil, nil, errors.New("Azure certificate JSON certificateChain must be a string")
		}
		if hasChain && strings.TrimSpace(chainPEM) != "" {
			chainDERs, err := decodeAllPEMCerts([]byte(chainPEM))
			if err != nil {
				return nil, nil, nil, fmt.Errorf("parse Azure certificateChain: %w", err)
			}
			ders = append(ders, chainDERs...)
		}
	} else {
		var err error
		ders, err = decodeAllPEMCerts(trimmed)
		if err != nil {
			return nil, nil, nil, err
		}
	}
	return orderAndVerifyCertChain(ders, fallbackInter, fallbackRoot)
}

func (s *AzureSKRService) postSKR(path string, reqPayload any) ([]byte, error) {
	body, err := json.Marshal(reqPayload)
	if err != nil {
		return nil, fmt.Errorf("%w: encode SKR request: %v", ErrUnavailable, err)
	}
	req, err := http.NewRequest(http.MethodPost, s.endpoint+path, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("%w: build SKR request: %v", ErrUnavailable, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: SKR %s request failed", ErrUnavailable, path)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: SKR %s returned HTTP %d", ErrUnavailable, path, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxSKRResponseSize+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read SKR %s response", ErrUnavailable, path)
	}
	if len(data) > MaxSKRResponseSize {
		return nil, fmt.Errorf("%w: SKR %s response exceeded maximum size", ErrUnavailable, path)
	}
	return data, nil
}

func verifyReportBindings(report, runtimeBytes []byte, ccePolicyHash [32]byte) error {
	if len(report) != ReportSize {
		return fmt.Errorf("%w: unexpected SNP report length %d", ErrUnavailable, len(report))
	}
	var wantReportData [UserDataSize]byte
	rdHash := sha256.Sum256(runtimeBytes)
	copy(wantReportData[:32], rdHash[:])
	if !bytes.Equal(report[snpReportDataOffset:snpReportDataEnd], wantReportData[:]) {
		return fmt.Errorf("%w: SNP report REPORT_DATA does not match runtimeData digest", ErrUnavailable)
	}
	if !bytes.Equal(report[snpHostDataOffset:snpHostDataEnd], ccePolicyHash[:]) {
		return fmt.Errorf("%w: SNP report HOST_DATA does not match CCE policy digest", ErrUnavailable)
	}
	return nil
}

func verifyMAATokenForReport(token string, report []byte) error {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return fmt.Errorf("%w: Azure MAA token must be a compact 3-segment JWS", ErrUnavailable)
	}
	headerBytes, err := decodeStrictBase64URL(parts[0])
	if err != nil {
		return fmt.Errorf("%w: Azure MAA token header is not valid base64url", ErrUnavailable)
	}
	headerFields, err := decodeUniqueJSONObject(headerBytes)
	if err != nil {
		return fmt.Errorf("%w: Azure MAA token header is invalid JSON", ErrUnavailable)
	}
	alg, hasAlg, err := decodeJSONStringField(headerFields, "alg")
	if err != nil || !hasAlg || alg != "RS256" {
		return fmt.Errorf("%w: Azure MAA token header alg must be RS256", ErrUnavailable)
	}
	kid, hasKid, err := decodeJSONStringField(headerFields, "kid")
	if err != nil || !hasKid || kid == "" {
		return fmt.Errorf("%w: Azure MAA token header missing kid", ErrUnavailable)
	}
	if _, err := decodeStrictBase64URL(parts[2]); err != nil {
		return fmt.Errorf("%w: Azure MAA token signature is not valid base64url", ErrUnavailable)
	}

	claimsBytes, err := decodeStrictBase64URL(parts[1])
	if err != nil {
		return fmt.Errorf("%w: Azure MAA token claims are not valid base64url", ErrUnavailable)
	}
	claims, err := decodeUniqueJSONObject(claimsBytes)
	if err != nil {
		return fmt.Errorf("%w: Azure MAA token claims are invalid JSON", ErrUnavailable)
	}
	for _, check := range []struct {
		claim string
		want  string
	}{
		{"x-ms-sevsnpvm-reportdata", hex.EncodeToString(report[snpReportDataOffset:snpReportDataEnd])},
		{"x-ms-sevsnpvm-reportid", hex.EncodeToString(report[snpReportIDOffset:snpReportIDEnd])},
		{"x-ms-sevsnpvm-hostdata", hex.EncodeToString(report[snpHostDataOffset:snpHostDataEnd])},
		{"x-ms-sevsnpvm-launchmeasurement", hex.EncodeToString(report[snpMeasurementOffset:snpMeasurementEnd])},
	} {
		got, ok, err := decodeJSONStringField(claims, check.claim)
		if err != nil || !ok || got != check.want {
			return fmt.Errorf("%w: Azure MAA token claim %s does not match SNP report", ErrUnavailable, check.claim)
		}
	}
	return nil
}

// BuildBundle obtains a fresh Azure SEV-SNP report, VCEK/ASK/ARK certificate chain,
// and signed MAA token from the local ACI SKR sidecar binding nonce and all four
// canonical hosted digests (proxy_ca_sha256, settings_sha256, vault_tls_spki_sha256,
// ui_tls_spki_sha256). It fails closed on invalid nonces, incomplete bindings,
// malformed sidecar responses, invalid certificate chains, or report mismatches.
func (s *AzureSKRService) BuildBundle(nonce string) (Bundle, error) {
	if !ValidateNonce(nonce) {
		return Bundle{}, ErrInvalidNonce
	}
	if !s.mu.TryLock() {
		return Bundle{}, ErrBusy
	}
	defer s.mu.Unlock()

	runtimeBytes, err := buildRuntimeDataBytes(nonce, s.proxyCADigest, s.bindings, true)
	if err != nil {
		return Bundle{}, err
	}
	runtimeB64 := base64.StdEncoding.EncodeToString(runtimeBytes)

	combinedRaw, err := s.postSKR("/attest/combined", struct {
		RuntimeData string `json:"runtime_data"`
	}{RuntimeData: runtimeB64})
	if err != nil {
		return Bundle{}, err
	}
	combinedFields, err := decodeUniqueJSONObject(combinedRaw)
	if err != nil {
		return Bundle{}, fmt.Errorf("%w: SKR /attest/combined returned invalid JSON", ErrUnavailable)
	}
	evidenceB64, hasEvidence, err := decodeJSONStringField(combinedFields, "evidence")
	if err != nil || !hasEvidence || evidenceB64 == "" {
		return Bundle{}, fmt.Errorf("%w: SKR /attest/combined missing evidence", ErrUnavailable)
	}
	report, err := decodeStrictBase64(evidenceB64)
	if err != nil {
		return Bundle{}, fmt.Errorf("%w: SKR /attest/combined evidence is not valid base64", ErrUnavailable)
	}
	if err := verifyReportBindings(report, runtimeBytes, s.ccePolicyHash); err != nil {
		return Bundle{}, err
	}

	var leafDER, interDER, rootDER []byte
	endorsementsB64, hasEndorsements, err := decodeJSONStringField(combinedFields, "endorsements")
	if err != nil {
		return Bundle{}, fmt.Errorf("%w: SKR /attest/combined endorsements must be a string", ErrUnavailable)
	}
	if hasEndorsements && endorsementsB64 != "" {
		endorsementsRaw, err := decodeStrictBase64(endorsementsB64)
		if err != nil {
			return Bundle{}, fmt.Errorf("%w: SKR /attest/combined endorsements is not valid base64", ErrUnavailable)
		}
		leafDER, interDER, rootDER, err = ParseAzureCertChain(endorsementsRaw, s.intermediate, s.root)
		if err != nil {
			return Bundle{}, fmt.Errorf("%w: invalid Azure certificate chain: %v", ErrUnavailable, err)
		}
	} else if s.certChain != nil {
		l, i, r, err := s.certChain()
		if err != nil {
			return Bundle{}, fmt.Errorf("%w: read Azure certificate chain: %v", ErrUnavailable, err)
		}
		leafDER, interDER, rootDER, err = orderAndVerifyCertChain([][]byte{l, i, r}, nil, nil)
		if err != nil {
			return Bundle{}, fmt.Errorf("%w: invalid Azure certificate chain: %v", ErrUnavailable, err)
		}
	} else {
		return Bundle{}, fmt.Errorf("%w: SKR /attest/combined missing endorsements", ErrUnavailable)
	}

	maaRaw, err := s.postSKR("/attest/maa", struct {
		MAAEndpoint string `json:"maa_endpoint"`
		RuntimeData string `json:"runtime_data"`
	}{
		MAAEndpoint: s.maaEndpoint,
		RuntimeData: runtimeB64,
	})
	if err != nil {
		return Bundle{}, err
	}
	maaFields, err := decodeUniqueJSONObject(maaRaw)
	if err != nil {
		return Bundle{}, fmt.Errorf("%w: SKR /attest/maa returned invalid JSON", ErrUnavailable)
	}
	maaToken, hasToken, err := decodeJSONStringField(maaFields, "token")
	if err != nil || !hasToken || maaToken == "" {
		return Bundle{}, fmt.Errorf("%w: SKR /attest/maa missing token", ErrUnavailable)
	}
	if err := verifyMAATokenForReport(maaToken, report); err != nil {
		return Bundle{}, err
	}

	b64 := base64.StdEncoding.EncodeToString
	return Bundle{
		Version:  1,
		Provider: "azure",
		Report:   b64(report),
		Certificates: Certificates{
			Leaf:         b64(leafDER),
			Intermediate: b64(interDER),
			Root:         b64(rootDER),
		},
		Nonce:       nonce,
		RuntimeData: runtimeB64,
		MAAToken:    maaToken,
		CCEPolicy:   b64(s.ccePolicy),
	}, nil
}
