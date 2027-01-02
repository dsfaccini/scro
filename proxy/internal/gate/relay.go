package gate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/devices"
	"github.com/dsfaccini/scro/proxy/internal/vault"
)

const (
	// RelayTimeout bounds one relayed call, its response body included. It
	// stays above the 15 s approval.finish may wait for the held request
	// (docs/vault-relay.md §1); the vault listener keeps a relayed call's
	// connection longer (admin.RelayDeadline).
	RelayTimeout = 30 * time.Second
	// MaxRelayResponseBytes bounds a relayed response body (docs/seam.md §5).
	MaxRelayResponseBytes = 1 << 20
	// VaultOriginHeader names the vault origin on every relayed call.
	VaultOriginHeader = "X-Scro-Vault-Origin"
)

// relayNamePattern is what a relayed name may be: it becomes one path segment.
var relayNamePattern = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,63}$`)

// cloudflareAccountIDPattern matches a 32-character lowercase hex Cloudflare account id.
var cloudflareAccountIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

// Relay is the proxy process's client for the gate process's
// /v1/vault/{name}, which the vault listener's relay calls (docs/seam.md §5).
// It is safe for concurrent use.
type Relay struct {
	base        url.URL
	secret      config.Secret
	vaultOrigin string
	timeout     time.Duration
	clock       vault.Clock
	http        *http.Client
}

// NewRelay returns a relay to the gate process p that names vaultOrigin on
// every call. timeout bounds each call; zero means RelayTimeout. hc carries
// the transport; nil uses GateTransportFor(p). The relay never follows a redirect.
func NewRelay(p config.GateProcess, vaultOrigin string, timeout time.Duration, hc *http.Client) *Relay {
	var c http.Client
	if hc != nil {
		c = *hc
	} else {
		c.Transport = GateTransportFor(p)
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if timeout <= 0 {
		timeout = RelayTimeout
	}
	return &Relay{base: *p.URL, secret: p.SeamSecret, vaultOrigin: vaultOrigin, timeout: timeout, http: &c}
}

func (r *Relay) clk() vault.Clock {
	if r != nil && r.clock != nil {
		return r.clock
	}
	return vault.SystemClock()
}

// Relay posts body to {SCRO_PROXY_GATE_URL}/v1/vault/{name} with the seam
// secret as the bearer, the vault origin in X-Scro-Vault-Origin, and
// contentType as the one header from the caller. It parses neither body. It
// returns the gate process's status and body, and an error for a name that
// cannot be a path segment, a timeout, a connection error, a status outside
// 200 to 599, a content type other than application/json, and a body over
// MaxRelayResponseBytes.
func (r *Relay) Relay(ctx context.Context, name, contentType string, body []byte) (int, []byte, error) {
	return r.RelayWithHeaders(ctx, name, contentType, body, nil)
}

// RelayWithHeaders posts body to {SCRO_PROXY_GATE_URL}/v1/vault/{name} with extra
// R21 seam headers (X-Scro-Device-Auth, X-Scro-Scoped-Deny-Auth, X-Scro-Enforcement-Generation,
// X-Scro-Relay-Scope).
func (r *Relay) RelayWithHeaders(ctx context.Context, name, contentType string, body []byte, extraHeaders map[string]string) (int, []byte, error) {
	status, raw, _, err := r.RelayWithHeadersAndResponse(ctx, name, contentType, body, extraHeaders)
	return status, raw, err
}

// RelayWithHeadersAndResponse posts body to {SCRO_PROXY_GATE_URL}/v1/vault/{name}
// with extra R21 seam headers and returns Gate's response headers alongside status
// and raw JSON body so Proxy can verify internal seam response headers (such as
// X-Scro-Signin-Handoff) without forwarding them to clients.
func (r *Relay) RelayWithHeadersAndResponse(ctx context.Context, name, contentType string, body []byte, extraHeaders map[string]string) (int, []byte, http.Header, error) {
	if !relayNamePattern.MatchString(name) {
		return 0, nil, nil, errors.New("relay call: name is not a relay name")
	}
	ctx, cancel := vault.WithSuspendTimeout(ctx, r.clk(), r.timeout)
	defer cancel()
	u := r.base
	u.Path += "/v1/vault/" + name
	u.RawPath = ""
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+r.secret.Reveal())
	req.Header.Set("Content-Type", contentType)
	req.Header.Set(VaultOriginHeader, r.vaultOrigin)
	for k, v := range extraHeaders {
		if v != "" {
			req.Header.Set(k, v)
		}
	}
	resp, err := r.http.Do(req)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("relay call: %w", stripURL(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 599 {
		return 0, nil, nil, fmt.Errorf("relay call: status %d", resp.StatusCode)
	}
	if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		return 0, nil, nil, errors.New("relay call: the response is not application/json")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxRelayResponseBytes+1))
	if err != nil {
		return 0, nil, nil, fmt.Errorf("relay call: read response: %w", err)
	}
	if len(raw) > MaxRelayResponseBytes {
		return 0, nil, nil, errors.New("relay call: response too large")
	}
	return resp.StatusCode, raw, resp.Header.Clone(), nil
}

// CheckGateHealth runs the synchronous pre-forward GET {gate_url}/api/health check (§2.3 #2),
// verifying r21_device_auth_v1, matching enforcement_generation, enforced mode (when expectedGen >= 1),
// canonical fence_witness_hash (empty or Hex64), and valid X-Scro-Admission-Ack (when admissionKey is configured).
func (r *Relay) CheckGateHealth(ctx context.Context, expectedGen string, admissionKey []byte) error {
	_, _, err := r.InspectGateHealth(ctx, expectedGen, admissionKey)
	return err
}

// InspectGateHealth runs the synchronous pre-forward GET {gate_url}/api/health check and returns
// Gate's verified vault_id and fence_witness_hash so Proxy can perform its post-health live-Fence
// linearization check under allocator serialization.
func (r *Relay) InspectGateHealth(ctx context.Context, expectedGen string, admissionKey []byte) (vaultID, fenceWitnessHash string, err error) {
	ctx, cancel := vault.WithSuspendTimeout(ctx, r.clk(), 5*time.Second)
	defer cancel()
	u := r.base
	u.Path += "/api/health"
	u.RawPath = ""
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", "", err
	}
	nonce := devices.RandomB16()
	req.Header.Set("X-Scro-Admission-Nonce", nonce)
	resp, err := r.http.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("gate health check: %w", stripURL(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("gate health check: status %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if err != nil {
		return "", "", err
	}
	var hv struct {
		OK                    bool    `json:"ok"`
		R21DeviceAuthV1       bool    `json:"r21_device_auth_v1"`
		BootID                string  `json:"boot_id"`
		VaultID               *string `json:"vault_id"`
		Mode                  string  `json:"mode"`
		EnforcementGeneration string  `json:"enforcement_generation"`
		FenceWitnessHash      string  `json:"fence_witness_hash"`
	}
	if err := json.Unmarshal(raw, &hv); err != nil || !hv.OK || !hv.R21DeviceAuthV1 || hv.BootID == "" {
		return "", "", errors.New("gate_incompatible")
	}
	if expectedGen != "" && hv.EnforcementGeneration != expectedGen {
		return "", "", errors.New("gate_incompatible")
	}
	if expectedGen != "" && expectedGen != "0" && hv.Mode != devices.ModeEnforced {
		return "", "", errors.New("gate_incompatible")
	}
	if expectedGen == "0" && hv.Mode != devices.ModeStaged {
		return "", "", errors.New("gate_incompatible")
	}
	if hv.FenceWitnessHash != "" {
		if err := devices.ValidateHex64(hv.FenceWitnessHash); err != nil {
			return "", "", errors.New("gate_incompatible")
		}
	}
	if len(admissionKey) == 32 {
		ack := resp.Header.Get("X-Scro-Admission-Ack")
		if err := devices.VerifyAdmissionAck(admissionKey, "gate", hv.BootID, nonce, hv.EnforcementGeneration, hv.Mode, hv.FenceWitnessHash, ack); err != nil {
			return "", "", errors.New("gate_incompatible")
		}
	}
	if hv.VaultID != nil {
		vaultID = *hv.VaultID
	}
	return vaultID, hv.FenceWitnessHash, nil
}

// WakeSecurityEvents sends a best-effort zero-authority wake poke to Gate's security notice poller (§6.1).
func (r *Relay) WakeSecurityEvents(ctx context.Context) {
	r.wake(ctx, "/v1/internal/security-events/wake")
}

// RefreshGenesisWitness asks Gate to read the live first-setup witness again
// and returns once Gate has answered. The call carries no witness and reports
// no result: a caller that needs the new witness reads it from
// InspectGateHealth, which verifies it.
func (r *Relay) RefreshGenesisWitness(ctx context.Context) {
	r.wake(ctx, "/v1/internal/fence-witness/refresh")
}

// WakeCanaryEvents sends a best-effort zero-authority wake poke to Gate's isolated canary alerts poller.
func (r *Relay) WakeCanaryEvents(ctx context.Context) {
	r.wake(ctx, "/v1/internal/canary-events/wake")
}

// wake posts {} to one of Gate's zero-authority internal routes and discards the answer.
func (r *Relay) wake(ctx context.Context, path string) {
	ctx, cancel := vault.WithSuspendTimeout(ctx, r.clk(), 3*time.Second)
	defer cancel()
	u := r.base
	u.Path += path
	u.RawPath = ""
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader([]byte("{}")))
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+r.secret.Reveal())
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.http.Do(req)
	if err == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}
}

// HasSecurityDestination asks Gate whether at least one security notice
// destination (Web Push, APNs, or ntfy) is configured. It returns (false, false)
// on any error, timeout, non-200 status, or malformed reply so callers never
// claim a notice went out when Gate could not confirm one.
func (r *Relay) HasSecurityDestination(ctx context.Context) (bool, bool) {
	ctx, cancel := vault.WithSuspendTimeout(ctx, r.clk(), 2*time.Second)
	defer cancel()
	u := r.base
	u.Path += "/v1/internal/security-events/destinations"
	u.RawPath = ""
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return false, false
	}
	req.Header.Set("Authorization", "Bearer "+r.secret.Reveal())
	resp, err := r.http.Do(req)
	if err != nil {
		return false, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return false, false
	}
	if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return false, false
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return false, false
	}
	var out struct {
		HasSecurityDestination *bool `json:"has_security_destination"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.HasSecurityDestination == nil {
		return false, false
	}
	return *out.HasSecurityDestination, true
}

// CloudflareStoreChoice asks Gate whether its active Cloudflare policy already
// allows every store-choice action ("Let agents do what this token allows") on
// accountID. It returns (false, nil, false) on any error, invalid accountID,
// timeout, non-200 status, or malformed reply so callers omit policy state when
// Gate is unavailable or predates the endpoint.
func (r *Relay) CloudflareStoreChoice(ctx context.Context, accountID string) (allows bool, policyVersion *int, ok bool) {
	if !cloudflareAccountIDPattern.MatchString(accountID) {
		return false, nil, false
	}
	ctx, cancel := vault.WithSuspendTimeout(ctx, r.clk(), 2*time.Second)
	defer cancel()
	u := r.base
	u.Path += "/v1/internal/cloudflare/store-choice"
	u.RawPath = ""
	q := url.Values{}
	q.Set("account", accountID)
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return false, nil, false
	}
	req.Header.Set("Authorization", "Bearer "+r.secret.Reveal())
	resp, err := r.http.Do(req)
	if err != nil {
		return false, nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return false, nil, false
	}
	if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return false, nil, false
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return false, nil, false
	}
	var out struct {
		Account       string `json:"account"`
		Allows        *bool  `json:"allows"`
		PolicyVersion *int   `json:"policy_version"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.Account != accountID || out.Allows == nil {
		return false, nil, false
	}
	if out.PolicyVersion != nil && *out.PolicyVersion < 1 {
		return false, nil, false
	}
	return *out.Allows, out.PolicyVersion, true
}
