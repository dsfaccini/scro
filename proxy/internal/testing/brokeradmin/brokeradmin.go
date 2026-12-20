// Package brokeradmin drives a broker's admin API the way the vault page does,
// with a software passkey from softpasskey. Tests and test tooling only: make
// check fails if cmd/scro-proxy depends on internal/testing (D21).
package brokeradmin

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/testing/softpasskey"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// maxResponse bounds every admin API response the client reads.
const maxResponse = 4 << 20

// Client calls one broker's admin API.
type Client struct {
	// Base is the vault listener's URL, e.g. http://127.0.0.1:8081.
	Base string
	// Auth creates and restores passkeys for the proxy process's admin origin.
	Auth *softpasskey.Authenticator
	// HTTP sends the requests; nil means http.DefaultClient.
	HTTP *http.Client
	// readCookie is the read cookie the last tap set, sent with every
	// request as the vault page's browser sends it.
	readCookie *http.Cookie
}

// New returns a client for the vault listener at base whose admin origin
// (SCRO_PROXY_VAULT_ORIGIN) is origin.
func New(base, origin string) (*Client, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return nil, errors.New("admin origin must be an https URL")
	}
	return &Client{Base: base, Auth: softpasskey.New(u.Hostname(), origin)}, nil
}

// Error is an admin API answer other than 200.
type Error struct {
	Status int
	Body   string
}

func (e *Error) Error() string { return fmt.Sprintf("admin API answered %d: %s", e.Status, e.Body) }

// Do sends body as JSON and decodes a 200 answer into out (if non-nil).
func (c *Client) Do(ctx context.Context, method, path string, body, out any) error {
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Base+path, r)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.readCookie != nil {
		req.AddCookie(c.readCookie)
	}
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	for _, k := range resp.Cookies() {
		if k.Name == admin.ReadCookieName {
			c.readCookie = &http.Cookie{Name: k.Name, Value: k.Value}
		}
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return &Error{Status: resp.StatusCode, Body: string(raw)}
	}
	if out == nil {
		return nil
	}
	if b, ok := out.(*[]byte); ok {
		*b = raw
		return nil
	}
	return json.Unmarshal(raw, out)
}

// Status is the part of GET /v1/status the client reads.
type Status struct {
	Vault         string          `json:"vault"`
	SetupNeeded   bool            `json:"setup_needed"`
	Gates         []string        `json:"gates"`
	Passkeys      []StatusPasskey `json:"passkeys"`
	PasskeyOffers bool            `json:"passkey_offers"`
}

// StatusPasskey is one passkey of GET /v1/status.
type StatusPasskey struct {
	CredentialID webauthn.Base64URL `json:"credential_id"`
	Name         string             `json:"name"`
	// Kind is "unlocks" or "approves only".
	Kind string `json:"kind"`
}

// Status reads GET /v1/status.
func (c *Client) Status(ctx context.Context) (Status, error) {
	var s Status
	err := c.Do(ctx, http.MethodGet, "/v1/status", nil, &s)
	return s, err
}

// WaitReady polls GET /v1/status until it answers or ctx ends. The proxy process is a
// separate process; there is no event to wait on.
func (c *Client) WaitReady(ctx context.Context) (Status, error) {
	for {
		s, err := c.Status(ctx)
		if err == nil {
			return s, nil
		}
		select {
		case <-ctx.Done():
			return Status{}, fmt.Errorf("admin API not ready: %w", err)
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// Act asks for a challenge over action, signs it with signer (and possessor
// when non-nil), posts the action with the extra request members and returns
// the answer.
func (c *Client) Act(ctx context.Context, action map[string]any, signer, possessor *softpasskey.Credential, extra map[string]any) (map[string]any, error) {
	var issued webauthn.Issued
	if err := c.Do(ctx, http.MethodPost, "/v1/challenges", map[string]any{"action": action}, &issued); err != nil {
		return nil, fmt.Errorf("challenge for %v: %w", action["kind"], err)
	}
	req := map[string]any{"action": action, "nonce": issued.Nonce}
	if signer != nil {
		as, err := signer.Assert(issued.Challenge)
		if err != nil {
			return nil, err
		}
		req["assertion"] = as
	}
	if possessor != nil {
		as, err := possessor.Assert(issued.Challenge)
		if err != nil {
			return nil, err
		}
		req["possession"] = as
	}
	for k, v := range extra {
		req[k] = v
	}
	var out map[string]any
	if err := c.Do(ctx, http.MethodPost, "/v1/actions", req, &out); err != nil {
		return nil, fmt.Errorf("%v: %w", action["kind"], err)
	}
	return out, nil
}

// Passkey is a software passkey plus what the vault page derives for it.
type Passkey struct {
	Cred            *softpasskey.Credential
	Name            string
	PRFSalt         []byte
	WrappedVaultKey []byte
}

// VaultKey unwraps the vault key with the passkey's PRF output, as the page
// does before unlock and credential.put. The caller clears it after use.
func (p Passkey) VaultKey() ([]byte, error) {
	return softpasskey.UnwrapWithPRF(p.Cred.PRF(p.PRFSalt), p.WrappedVaultKey)
}

// Setup runs vault.setup with setupCode and a new passkey named name.
func (c *Client) Setup(ctx context.Context, setupCode, name string) (Passkey, error) {
	vaultKey := softpasskey.NewVaultKey()
	defer clear(vaultKey)
	cred, reg, err := c.Auth.Register(softpasskey.NewPRFSalt())
	if err != nil {
		return Passkey{}, err
	}
	p := Passkey{Cred: cred, Name: name, PRFSalt: softpasskey.NewPRFSalt()}
	prf := cred.PRF(p.PRFSalt)
	defer clear(prf)
	if p.WrappedVaultKey, err = softpasskey.WrapWithPRF(prf, vaultKey); err != nil {
		return Passkey{}, err
	}
	check, err := vault.SealVaultCheck(vaultKey)
	if err != nil {
		return Passkey{}, err
	}
	// The page MACs the first passkey record with the vault key (D76, D90),
	// with the BE flag of its registration.
	macKey, err := vault.NewMACKey(vaultKey)
	if err != nil {
		return Passkey{}, err
	}
	be := webauthn.BackupEligible(reg.AuthenticatorData)
	macMsg, err := store.Passkey{CredentialID: cred.ID, Name: name, PublicKey: reg.PublicKey, Alg: reg.Alg,
		PRFSalt: p.PRFSalt, WrappedVaultKey: p.WrappedVaultKey, BackupEligible: &be}.MACMessage()
	if err != nil {
		return Passkey{}, err
	}
	passkeyMAC, err := macKey.RecordMAC(macMsg)
	if err != nil {
		return Passkey{}, err
	}
	_, err = c.Act(ctx, map[string]any{
		"kind":              admin.KindVaultSetup,
		"credential_id":     webauthn.Base64URL(cred.ID),
		"name":              name,
		"public_key":        webauthn.Base64URL(reg.PublicKey),
		"alg":               reg.Alg,
		"prf_salt":          webauthn.Base64URL(p.PRFSalt),
		"wrapped_vault_key": webauthn.Base64URL(p.WrappedVaultKey),
		"vault_check":       webauthn.Base64URL(check),
	}, nil, cred, map[string]any{"registration": reg, "setup_code": setupCode, "passkey_mac": webauthn.Base64URL(passkeyMAC)})
	return p, err
}

// Unlock opens a window of d with p.
func (c *Client) Unlock(ctx context.Context, p Passkey, d time.Duration) error {
	key, err := p.VaultKey()
	if err != nil {
		return err
	}
	defer clear(key)
	_, err = c.Act(ctx, map[string]any{"kind": admin.KindVaultUnlock, "duration_s": int64(d / time.Second)}, p.Cred, nil,
		map[string]any{"vault_key": webauthn.Base64URL(key)})
	return err
}

// Lock locks the vault with p.
func (c *Client) Lock(ctx context.Context, p Passkey) error {
	_, err := c.Act(ctx, map[string]any{"kind": admin.KindVaultLock}, p.Cred, nil, nil)
	return err
}

// Offer is a passkey offer the client opened: its id, the challenge the
// offered passkey's possession signs, and the code the person compares with
// the vault page's.
type Offer struct {
	ID        webauthn.Base64URL `json:"offer_id"`
	Challenge webauthn.Base64URL `json:"challenge"`
	Code      string             `json:"code"`
}

// OfferPasskey creates a software passkey that approves only, opens a passkey
// offer for it under name, and posts its possession, as
// scro-proxy-testkit offer does. It refuses an offer whose challenge or code
// differs from the ones it derives itself (docs/formats.md, "Passkey
// offers"). It calls save with the passkey before the possession, so the key
// is stored before the vault page can add it.
func (c *Client) OfferPasskey(ctx context.Context, name string, save func(*softpasskey.Credential) error) (Offer, *softpasskey.Credential, error) {
	cred, reg, err := c.Auth.Register(softpasskey.NewPRFSalt())
	if err != nil {
		return Offer{}, nil, err
	}
	var o Offer
	if err := c.Do(ctx, http.MethodPost, "/v1/passkey-offers", map[string]any{"name": name, "registration": reg}, &o); err != nil {
		return Offer{}, nil, fmt.Errorf("open the passkey offer: %w", err)
	}
	want := webauthn.OfferChallenge(o.ID, reg.PublicKey, nil)
	if len(o.ID) != webauthn.OfferIDSize || !bytes.Equal(o.Challenge, want) || o.Code != webauthn.OfferCode(want) {
		return Offer{}, nil, errors.New("the proxy process answered an offer challenge or code other than the one derived from the offer id and the public key")
	}
	possession, err := cred.Assert(o.Challenge)
	if err != nil {
		return Offer{}, nil, err
	}
	if err := save(cred); err != nil {
		return Offer{}, nil, err
	}
	if err := c.Do(ctx, http.MethodPost, "/v1/passkey-offers/"+base64.RawURLEncoding.EncodeToString(o.ID)+"/possession",
		map[string]any{"possession": possession}, nil); err != nil {
		return Offer{}, nil, fmt.Errorf("prove possession of the offered passkey: %w", err)
	}
	return o, cred, nil
}

// OfferView is one passkey offer of GET /v1/passkey-offers.
type OfferView struct {
	OfferID      webauthn.Base64URL `json:"offer_id"`
	CredentialID webauthn.Base64URL `json:"credential_id"`
	Name         string             `json:"name"`
	PublicKey    webauthn.Base64URL `json:"public_key"`
	Alg          int                `json:"alg"`
	ExpiresAt    time.Time          `json:"expires_at"`
}

// Offers reads GET /v1/passkey-offers: the open offer once possessed.
func (c *Client) Offers(ctx context.Context) ([]OfferView, error) {
	var out struct {
		Offers []OfferView `json:"offers"`
	}
	err := c.Do(ctx, http.MethodGet, "/v1/passkey-offers", nil, &out)
	return out.Offers, err
}

// AddOffer adds a listed offer's passkey, as one that approves only, with one
// tap of p, a passkey that unlocks: the passkey.add the vault page builds,
// which names the offer.
func (c *Client) AddOffer(ctx context.Context, p Passkey, o OfferView) error {
	_, err := c.Act(ctx, map[string]any{
		"kind":          admin.KindPasskeyAdd,
		"credential_id": o.CredentialID,
		"name":          o.Name,
		"public_key":    o.PublicKey,
		"alg":           o.Alg,
		"offer":         o.OfferID,
	}, p.Cred, nil, nil)
	return err
}

// Credential is what credential.put stores. Gate is the gate it carries, the
// preset's on a host of a preset with a gate (C4). Group names a credential
// group, empty for none; a group needs a gate (D106). Env are its placeholder
// names in any order; the action carries them sorted (D160).
type Credential struct {
	ID          string
	Secret      []byte
	Allow, Deny []allowlist.Rule
	Inject      []store.Injection
	Gate        string
	Group       string
	Env         []string
	// Replaces is true when the credential replaces the stored one with its
	// ID, which a new credential may not take (C149).
	Replaces bool
}

// sortedEnv is env as an action carries it: a sorted copy, [] for none.
func sortedEnv(env []string) []string {
	return nonNil(slices.Sorted(slices.Values(env)))
}

// PutCredential seals cred's secret under the vault key, as the page does,
// and runs credential.put signed by p.
func (c *Client) PutCredential(ctx context.Context, p Passkey, cred Credential) error {
	key, err := p.VaultKey()
	if err != nil {
		return err
	}
	ciphertext, err := vault.SealCredential(key, cred.ID, cred.Secret)
	clear(key)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(ciphertext)
	action := map[string]any{
		"kind":              admin.KindCredentialPut,
		"id":                cred.ID,
		"ciphertext_sha256": hex.EncodeToString(sum[:]),
		"allow":             nonNil(cred.Allow),
		"deny":              nonNil(cred.Deny),
		"inject":            nonNil(cred.Inject),
		"gate":              cred.Gate,
		"group":             cred.Group,
		"env":               sortedEnv(cred.Env),
	}
	if cred.Replaces {
		action["replaces"] = true
	}
	_, err = c.Act(ctx, action, p.Cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ciphertext)})
	return err
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// PutMany seals every credential's secret under the vault key, as the page
// does after the first tap of a bulk import, and runs one credential.put_many
// signed by p: all are stored or none. A credential's Replaces must be true
// exactly when its ID is stored.
func (c *Client) PutMany(ctx context.Context, p Passkey, creds []Credential) error {
	sorted := slices.SortedFunc(slices.Values(creds), func(a, b Credential) int { return strings.Compare(a.ID, b.ID) })
	key, err := p.VaultKey()
	if err != nil {
		return err
	}
	defer clear(key)
	items := []map[string]any{}
	ciphertexts := []webauthn.Base64URL{}
	for _, cred := range sorted {
		ciphertext, err := vault.SealCredential(key, cred.ID, cred.Secret)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(ciphertext)
		items = append(items, map[string]any{
			"id":                cred.ID,
			"ciphertext_sha256": hex.EncodeToString(sum[:]),
			"allow":             nonNil(cred.Allow),
			"deny":              nonNil(cred.Deny),
			"inject":            nonNil(cred.Inject),
			"gate":              cred.Gate,
			"group":             cred.Group,
			"env":               sortedEnv(cred.Env),
			"replaces":          cred.Replaces,
		})
		ciphertexts = append(ciphertexts, ciphertext)
	}
	_, err = c.Act(ctx, map[string]any{"kind": admin.KindCredentialPutMany, "credentials": items}, p.Cred, nil,
		map[string]any{"ciphertexts": ciphertexts})
	return err
}

// Mint runs token.mint signed by p and returns the capability token.
func (c *Client) Mint(ctx context.Context, p Passkey, agentID string, credentials []string, ttl time.Duration, sourceCIDRs []string) (string, error) {
	out, err := c.Act(ctx, map[string]any{
		"kind":         admin.KindTokenMint,
		"agent_id":     agentID,
		"credentials":  credentials,
		"ttl_s":        int64(ttl / time.Second),
		"source_cidrs": sourceCIDRs,
	}, p.Cred, nil, nil)
	if err != nil {
		return "", err
	}
	token, _ := out["token"].(string)
	if token == "" {
		return "", errors.New("token.mint answered without a token")
	}
	return token, nil
}

// Renew runs token.renew signed by p: the token with id expires ttl from now.
func (c *Client) Renew(ctx context.Context, p Passkey, id string, ttl time.Duration) error {
	_, err := c.Act(ctx, map[string]any{
		"kind":  admin.KindTokenRenew,
		"id":    id,
		"ttl_s": int64(ttl / time.Second),
	}, p.Cred, nil, nil)
	return err
}

// SetCredentials runs token.set_credentials signed by p: the token with id
// may use exactly credentials from now on, and keeps its secret and expiry (D135).
func (c *Client) SetCredentials(ctx context.Context, p Passkey, id string, credentials []string) error {
	_, err := c.Act(ctx, map[string]any{
		"kind":        admin.KindTokenSetCredentials,
		"id":          id,
		"credentials": credentials,
	}, p.Cred, nil, nil)
	return err
}

// CAPEM reads GET /v1/ca.pem.
func (c *Client) CAPEM(ctx context.Context) ([]byte, error) {
	var raw []byte
	err := c.Do(ctx, http.MethodGet, "/v1/ca.pem", nil, &raw)
	return raw, err
}

// Preset is one entry of GET /v1/presets.
type Preset struct {
	Name   string            `json:"name"`
	Allow  []allowlist.Rule  `json:"allow"`
	Deny   []allowlist.Rule  `json:"deny"`
	Inject []store.Injection `json:"inject"`
	Env    []string          `json:"env"`
	Gate   string            `json:"gate"`
}

// Preset reads the preset called name from GET /v1/presets.
func (c *Client) Preset(ctx context.Context, name string) (Preset, error) {
	var out struct {
		Presets []Preset `json:"presets"`
	}
	if err := c.Do(ctx, http.MethodGet, "/v1/presets", nil, &out); err != nil {
		return Preset{}, err
	}
	for _, p := range out.Presets {
		if p.Name == name {
			return p, nil
		}
	}
	return Preset{}, fmt.Errorf("no preset named %s", name)
}

// SetupCode returns the last setup code in a broker's JSON log. The proxy process
// logs a new code when the previous one expires (D66), so the last one is the
// valid one.
func SetupCode(log io.Reader) (string, error) {
	var code string
	sc := bufio.NewScanner(log)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var line struct {
			SetupCode string `json:"setup_code"`
		}
		if json.Unmarshal(sc.Bytes(), &line) == nil && line.SetupCode != "" {
			code = line.SetupCode
		}
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	if code == "" {
		return "", errors.New("no setup code in the proxy process log")
	}
	return code, nil
}
