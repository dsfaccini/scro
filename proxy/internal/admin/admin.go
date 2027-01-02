// Package admin is the vault listener's JSON API (docs/ARCHITECTURE.md, "Admin
// API"): challenges, the passkey-signed actions of docs/formats.md, reads that
// return no secret, and the embedded vault page that drives them.
package admin

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/attestation"
	"github.com/dsfaccini/scro/proxy/internal/audit"
	"github.com/dsfaccini/scro/proxy/internal/blocks"
	"github.com/dsfaccini/scro/proxy/internal/claim"
	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/counters"
	"github.com/dsfaccini/scro/proxy/internal/devices"
	"github.com/dsfaccini/scro/proxy/internal/jwttrust"
	"github.com/dsfaccini/scro/proxy/internal/keybox"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

const (
	// MaxBodyBytes bounds every request body but those of MaxPutManyBodyBytes.
	MaxBodyBytes = 64 << 10
	// MaxPutManyBodyBytes bounds a challenge or action request whose action is
	// credential.put_many or credential.add_many: up to 32 credentials with their rules and ciphertexts.
	MaxPutManyBodyBytes = 512 << 10
	// DefaultMaxWindow and DefaultMaxTokenTTL apply when Options leaves the limit zero.
	DefaultMaxWindow   = 7 * 24 * time.Hour
	DefaultMaxTokenTTL = 30 * 24 * time.Hour
	// SetupCodeTTL bounds one setup code (D49, D78).
	SetupCodeTTL = 15 * time.Minute

	defaultAuditTail = 100
	maxAuditTail     = 1000
)

// Store is the persistent state; *store.Store implements it.
type Store interface {
	Snapshot() store.State
	DurableSnapshot() (store.State, error)
	HostedSetup() (setup bool, links []claim.Link, err error)
	Update(func(*store.State) error) error
}

// Vault is the running vault; *vault.Vault implements it.
type Vault interface {
	State() vault.State
	Status() vault.Status
	ExpiresAt() (time.Time, bool)
	Setup(check []byte) error
	CheckKey(vaultKey []byte) error
	Unlock(vaultKey []byte, d time.Duration) error
	Extend(d time.Duration) error
	// Lock takes vault.EventLock, vault.EventLocalLock or vault.EventErrorLock.
	Lock(e vault.Event) error
	CheckCiphertext(credentialID string, ciphertext []byte, check func(secret []byte) error) error
	// SealKey, Reseal and OpenSealed are the seal key's (docs/formats.md, "Seal key").
	SealKey() ([]byte, error)
	SealToSealKey(info, secret []byte) (enc, ciphertext []byte, err error)
	Reseal(info, enc, ciphertext []byte, credentialID string, check func(secret []byte) error) ([]byte, error)
	OpenSealed(info, enc, ciphertext []byte, use func(secret []byte) error) error
	RecordMAC(macMessage []byte) ([]byte, error)
	CheckRecordMAC(macMessage, mac []byte) error
}

// AuditAppender appends audit records; *audit.Log implements it.
type AuditAppender interface {
	Append(audit.Entry) error
}

// AuditLog is the audit log the handler writes and reads; *audit.Log implements it.
type AuditLog interface {
	AuditAppender
	Tail(n int) ([]json.RawMessage, error)
}

// RelyingParty verifies passkey ceremonies; webauthn.RelyingParty implements it.
type RelyingParty interface {
	VerifyCreation(r webauthn.Registration) (webauthn.Passkey, error)
	VerifyAssertion(challenge []byte, p webauthn.Passkey, a webauthn.Assertion) (uint32, error)
	// CheckAssertion is VerifyAssertion without the sign count, for an
	// assertion another process stored.
	CheckAssertion(challenge []byte, p webauthn.Passkey, a webauthn.Assertion) error
}

// CA serves and replaces the proxy CA. *ca.CA
// implements it.
type CA interface {
	PEM() []byte
	Info() (subjectHash, curveName, sha256Hex string, err error)
	Rotate() error
}

// AttestationService generates fresh hardware attestation bundles for GET /v1/attestation.
// *attestation.Service implements it.
type AttestationService interface {
	BuildBundle(nonce string) (attestation.Bundle, error)
}

// Options wires the handler. Store, Vault, Audit, RelyingParty and CA (or CAPEM) are required.
type Options struct {
	// Counters counts for telemetry; nil counts nothing.
	Counters *counters.Set
	// HostedClaim binds the initial provisioning operation for hosted setup.
	HostedClaim  *claim.Link
	Store        Store
	Vault        Vault
	Audit        AuditLog
	RelyingParty RelyingParty
	// Gates are the gate ids a request can be asked about: every gate a preset
	// names while a gate process is configured, else none.
	Gates []string
	// UIOrigin is SCRO_PROXY_UI_ORIGIN, the gate process's UI origin; "" when
	// unset. GET /v1/status reports it.
	UIOrigin string
	// ProxyHost is the primary hostname machines dial for the proxy listener,
	// returned to enrolled machine offers so setup needs no pasted host.
	ProxyHost string
	// ProxyPort is the port agent machines dial: SCRO_PROXY_PROXY_PORT, else
	// the port of SCRO_PROXY_PROXY_ADDR; GET /v1/status reports it.
	ProxyPort int
	// CAHash is the proxy CA's subject hash, ca.CA.SubjectHash, the name the
	// setup command copies it to in the agent machine's SSL_CERT_DIR; "" for
	// none. GET /v1/status reports it.
	CAHash string
	// NoProxy are the setup lines' NO_PROXY entries, proxy.NoProxy: the
	// destinations the network guard refuses. GET /v1/status reports them.
	NoProxy []string
	// EgressIPs returns the vault egress IPs, read at each call because an
	// interface can gain or lose an address; nil for none. Only the signed-in
	// GET /v1/status serves them (C-vault-egress-ips).
	EgressIPs func() []string
	// UpstreamCA summarizes SCRO_PROXY_UPSTREAM_CA_FILE when configured.
	// Never contains raw certificate PEM or full directory paths.
	UpstreamCA *UpstreamCAInfo
	// UpstreamProxyURL is SCRO_PROXY_UPSTREAM_PROXY_URL when configured.
	// Serialized strictly with userinfo stripped via RedactedUpstreamProxyURL.
	UpstreamProxyURL *url.URL
	// JWKSAllowCIDRs is SCRO_PROXY_JWKS_ALLOW_CIDRS when configured.
	JWKSAllowCIDRs []netip.Prefix
	// Relay forwards POST /v1/relay/{name} to the gate process; nil without a
	// gate process, when every relayed name answers 503.
	Relay Relay
	// RelayNames are the names the relay forwards; any other answers 404.
	// Production passes the package's RelayNames.
	RelayNames []string
	// Requests holds the request record of each authorize call, which
	// GET /v1/requests/{request_id} serves; nil answers every id 404.
	Requests RequestRecords
	// TrustedProxy is SCRO_PROXY_VAULT_TRUSTED_PROXY: the one peer whose
	// rightmost X-Forwarded-For entry names the client; the zero Addr when
	// unset.
	TrustedProxy netip.Addr
	// PrivateApprovalPeers may open approval links without a read cookie.
	// The server only configures this for a direct TLS listener.
	PrivateApprovalPeers netip.Prefix
	// CA is the live proxy CA, served at /v1/ca.pem, reported in /v1/status,
	// and rotated in place by ca.replace. When nil, CAPEM and CAHash stand in.
	CA CA
	// CAPEM is the static proxy CA certificate served at /v1/ca.pem when CA is nil.
	CAPEM []byte
	// Attestation serves GET /v1/attestation; nil answers 503 attestation_unavailable.
	Attestation AttestationService
	// MaxWindow caps vault.unlock duration_s; zero means DefaultMaxWindow.
	MaxWindow time.Duration
	// MaxTokenTTL caps token.mint and token.renew ttl_s; zero means DefaultMaxTokenTTL.
	MaxTokenTTL time.Duration
	// TokenSetCredentialsOff refuses token.set_credentials and
	// credential.set_tokens, from
	// SCRO_PROXY_TOKEN_SET_CREDENTIALS=off (D135). The zero value allows it.
	TokenSetCredentialsOff bool
	// PasskeyOffers serves the passkey offer routes, from
	// SCRO_PROXY_PASSKEY_OFFERS=on (docs/design/ui-merge.md §8). The zero value
	// answers them 404.
	PasskeyOffers bool
	// Intakes holds the intake the agent host serves scro import
	// (docs/intake.md); nil without an agent host, when intake.open,
	// intake.cancel, a put_many naming an intake and the intake read answer
	// 404 intakes_off.
	Intakes Intakes
	// Keys holds the credential offers and requests the agent host takes
	// (docs/design/key-onboarding.md); nil without an agent host, when
	// credential.add naming an offer and the offer and request reads answer
	// 404 keys_off.
	Keys KeyBox
	// HintClient sends the provider reads of the key hint (C472) and of a
	// Google Workspace sign-in's account; nil sends none, so a credential's
	// hint holds only what its secret does, and no such sign-in is stored.
	HintClient *http.Client
	// KeyChecker verifies a candidate key against its service before the store
	// tap; nil answers not_checked.
	KeyChecker KeyChecker
	// JWTTrustChecker verifies JWKS discovery and optional control/foreign
	// tokens at setup time (docs/design/jwt-trust.md §2).
	JWTTrustChecker JWTTrustChecker
	// OnJWTTrustChanged is called after a jwt_trust is added, updated, or
	// removed so the proxy ends live ephemeral tokens minted under it.
	OnJWTTrustChanged func(trustID string)
	// OnPGTargetChanged is called after a pg_target is added, updated, or removed.
	OnPGTargetChanged func(targetID string)
	// DisablePGTargetOffers disables /v1/pg-target-offers* (returning 503) when SCRO_PROXY_PG_BROKER is off.
	DisablePGTargetOffers bool
	// DisableSSHOffers refuses SSH key and SSH target offers and actions: SCRO_PROXY_SSH_BROKER=off.
	DisableSSHOffers bool
	// OnSSHTargetChanged is called after an SSH target is added, edited, or deleted
	// so the SSH broker drops matching in-memory grants and pending logins.
	OnSSHTargetChanged func(targetID string)
	// OnSSHCredentialChanged is called after an SSH key credential is deleted or replaced
	// so the SSH broker drops matching in-memory grants and pending logins.
	OnSSHCredentialChanged func(credentialID string)
	// OnMCPOAuthStored is called after credential.add commits an mcp_oauth
	// offer so the proxy seals pending RAM tokens into oauth_sessions.json
	// and returns the validated harness callback redirect URL.
	OnMCPOAuthStored func(offerID []byte, credID, credStamp string) (string, error)
	// OnMCPOAuthEvict is called after credential.delete or credential.replace
	// commits so any cached OAuth session for credID is purged from memory and disk.
	OnMCPOAuthEvict func(credID string)
	// OnCredentialEvict is called after credential.delete, credential.replace,
	// or credential.set_rules commits so any cached compiled Redactor for credID
	// is immediately evicted and zeroed.
	OnCredentialEvict func(credID string)
	// Blocks keeps the blocks (docs/ARCHITECTURE.md, "Blocks"); nil answers
	// the block routes 404.
	Blocks Blocks
	// Canaries manages breach-canary incidents, policy mirrors, and decoy health.
	Canaries CanaryStore
	// Runs lists connected and recently signed-in runs of a cloud job (within
	// jwttrust.RecentRunWindow), connected first and newest first; nil lists none.
	Runs func(trustID string) []jwttrust.Run
	// Sessions lists recently seen forwarder sessions for a machine name; nil lists none.
	Sessions func(agentID string) []SessionView
	// ReadCookieKey MACs the read cookies (LoadOrCreateReadCookieKey).
	ReadCookieKey []byte
	// Version is the release version baked into the proxy binary (-X main.version=…);
	// "" when unset. GET /v1/status reports it.
	Version string
	// Build is the build id baked into the proxy binary (-X main.build=…);
	// "" when unset. GET /v1/status reports it.
	Build string
	// StartedAt is when the proxy process started; zero leaves started_at out.
	StartedAt time.Time
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// Logger receives one line per action and the setup code; nil means slog.Default().
	Logger *slog.Logger

	// R21 Known-Device Confirmation options (nil/empty leaves R21 off for legacy unit tests).
	DataDir       string
	Fence         devices.FenceBackend
	DeviceMetaKey []byte
	SeamSecret    string
	AdmissionKey  []byte
	VaultOrigin   string
	VaultRPID     string
	DeviceHooks   *R21TestHooks
}

// Handler serves the admin API. Mutations run one at a time.
type Handler struct {
	o      Options
	bootID string
	dev    *deviceManager
	limits limits
	// gates is Options.Gates, sorted.
	gates []string
	// challenges issues stateless nonces for every kind (D77).
	challenges *webauthn.Challenges
	mux        *http.ServeMux

	mu                   sync.Mutex // serializes mutations, the local lock, and guards setup
	setup                setupCode
	hostedSetupUncertain bool
	hostedSetupStopped   bool

	// verified is the passkey list as last verified under the vault key.
	verified verifiedPasskeys
	// offers holds the one passkey offer, in memory only.
	offers offerSlot
	// machineOffers holds waiting 1-tap machine enrollment offers in memory.
	machineOffers *machineOfferBox
	// attestLimits rate-limits GET /v1/attestation per IP and globally.
	attestLimits *attestationRateLimiter
	// pgTargetOffers holds waiting pg.target.v1 enrollment offers in memory.
	pgTargetOffers *PGTargetOfferBox
	// sshKeyOffers and sshTargetOffers hold waiting SSH offers in memory; nil
	// with DisableSSHOffers.
	sshKeyOffers    *sshOffers[keybox.SSHKeyRequest]
	sshTargetOffers *sshOffers[store.SSHTarget]
	// hints sends the key hint's provider reads; nil without a HintClient.
	hints *hintReader
	// genesisRefresh coalesces concurrent proxy->gate first-setup witness
	// refreshes into at most one in-flight call and one queued follow-up call.
	genesisRefreshMu        sync.Mutex
	genesisRefreshStarted   uint64
	genesisRefreshCompleted uint64
	genesisRefreshInFlight  *genesisRefreshRun
	genesisRefreshQueued    *genesisRefreshRun
	// demo is the review demo's switch: an empty struct in every build but
	// the scrodemo one (reviewdemo_off.go, reviewdemo_on.go).
	demo reviewDemoSwitch
}

// verifiedPasskeys holds the passkey list as last verified under the vault
// key, which the passkey read serves (C2, docs/seam.md §4). It is unset from the
// start of the process, and after vault.setup, until the first unlock: no
// record MAC can be checked before then. Each commit sets it, so it changes
// only to a list whose record MACs verified, and it never becomes unset again.
type verifiedPasskeys struct {
	mu   sync.RWMutex
	ok   bool
	list []store.Passkey
}

// set replaces the list with passkeys, which no one modifies afterwards.
func (v *verifiedPasskeys) set(passkeys []store.Passkey) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.ok, v.list = true, passkeys
}

// VerifiedPasskeys returns the passkey list as last verified under the vault
// key; ok is false before the first unlock since the process started. The
// caller must not modify the list.
func (h *Handler) VerifiedPasskeys() (passkeys []store.Passkey, ok bool) {
	h.verified.mu.RLock()
	list, ok := h.verified.list, h.verified.ok
	h.verified.mu.RUnlock()
	// A passkey removed while locked approves nothing from then on
	// (C-cancel-while-locked).
	st := h.o.Store.Snapshot()
	if len(st.SignedWhileLocked) == 0 {
		return list, ok
	}
	return slices.DeleteFunc(slices.Clone(list), func(p store.Passkey) bool { return st.RemovedWhileLocked(p.CredentialID) }), ok
}

// setupCode is the one-time code that authorizes vault.setup (D8, D49, D78).
// An empty code means none is valid.
type setupCode struct {
	code      string
	expiresAt time.Time
}

// New returns the admin handler. An uninitialized self-hosted vault logs a
// generated setup code.
func New(o Options) (*Handler, error) {
	if o.Store == nil || o.Vault == nil || o.Audit == nil || o.RelyingParty == nil || (o.CA == nil && len(o.CAPEM) == 0) {
		return nil, errors.New("admin: Store, Vault, Audit, RelyingParty and CA or CAPEM are required")
	}
	if len(o.ReadCookieKey) != ReadCookieKeySize {
		return nil, errors.New("admin: ReadCookieKey must be 32 bytes")
	}
	if o.MaxWindow == 0 {
		o.MaxWindow = DefaultMaxWindow
	}
	if o.MaxTokenTTL == 0 {
		o.MaxTokenTTL = DefaultMaxTokenTTL
	}
	if o.MaxWindow < time.Second || o.MaxTokenTTL < time.Second {
		return nil, errors.New("admin: MaxWindow and MaxTokenTTL must be at least one second")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	h := &Handler{
		o:      o,
		bootID: devices.RandomB16(),
		limits: limits{
			maxWindowS:   int64(o.MaxWindow / time.Second),
			maxTokenTTLS: int64(o.MaxTokenTTL / time.Second),
		},
		gates:         slices.Sorted(slices.Values(o.Gates)),
		challenges:    webauthn.NewChallenges(o.Now),
		machineOffers: newMachineOfferBox(o.Now),
		attestLimits:  newAttestationRateLimiter(o.Now),
		mux:           http.NewServeMux(),
	}
	if !o.DisableSSHOffers {
		h.sshKeyOffers = newSSHOffers[keybox.SSHKeyRequest](h.o.Now, sshKeyOfferCodeDomain)
		h.sshTargetOffers = newSSHOffers[store.SSHTarget](h.o.Now, sshTargetOfferCodeDomain)
	}
	if !o.DisablePGTargetOffers {
		h.pgTargetOffers = NewPGTargetOfferBox(o.Now)
	}
	if o.Fence != nil {
		dm, err := newDeviceManager(h, o)
		if err != nil {
			return nil, err
		}
		h.dev = dm
		if h.dev.setupInterrupted {
			h.hostedSetupUncertain = true
		}
	}
	if o.HintClient != nil {
		h.hints = &hintReader{client: o.HintClient}
	}
	if err := initHostedClaim(o); err != nil {
		return nil, err
	}
	if o.HostedClaim == nil && o.Vault.State() == vault.Uninitialized {
		if err := h.newSetupCodeLocked(); err != nil {
			return nil, err
		}
	}
	h.mux.HandleFunc("GET /v1/health", h.health)
	h.mux.HandleFunc("GET /v1/status", h.status)
	h.mux.HandleFunc("POST /v1/devices/self", h.handleDeviceSelf)
	h.mux.HandleFunc("POST /v1/devices/ui-key-bind/begin", h.handleUIKeyBindBegin)
	h.mux.HandleFunc("POST /v1/devices/attempts/{attempt_id}/status", h.handleAttemptStatus)
	h.mux.HandleFunc("POST /v1/devices/attempts/{attempt_id}/cancel", h.handleAttemptCancel)
	h.mux.HandleFunc("POST /v1/devices/attempts/{attempt_id}/claim", h.handleAttemptClaim)
	h.mux.HandleFunc("POST /v1/devices/attempts/{attempt_id}/review", h.handleSignedInAttemptReview)
	h.mux.HandleFunc("GET /v1/devices", h.readers(h.handleDeviceList))
	h.mux.HandleFunc("GET /v1/wrapped-vault-keys", h.wrappedVaultKeys)
	h.mux.HandleFunc("GET /v1/credentials", h.readers(h.credentials))
	h.mux.HandleFunc("GET /v1/tokens", h.readers(h.tokens))
	h.mux.HandleFunc("GET /v1/jwt-trusts", h.readers(h.jwtTrusts))
	h.mux.HandleFunc("POST /v1/jwt-trusts/check", h.readers(h.checkJWTTrust))
	h.mux.HandleFunc("GET /v1/ssh-targets", h.readers(h.sshTargetsList))
	h.mux.HandleFunc("GET /v1/ssh-key-offers/{offer_id}", h.readers(h.sshKeyOfferRead))
	h.mux.HandleFunc("GET /v1/ssh-target-offers/{offer_id}", h.readers(h.sshTargetOfferRead))
	h.mux.HandleFunc("DELETE /v1/ssh-key-offers/{offer_id}", h.readers(sshOfferReject(h, h.sshKeyOffers)))
	h.mux.HandleFunc("DELETE /v1/ssh-target-offers/{offer_id}", h.readers(sshOfferReject(h, h.sshTargetOffers)))
	h.mux.HandleFunc("GET /v1/pg-targets", h.readers(h.pgTargetsList))
	h.mux.HandleFunc("GET /v1/pg-target-offers/{offer_id}", h.readers(h.pgTargetOfferRead))
	h.mux.HandleFunc("GET /v1/blocks", h.readers(h.blockList))
	h.mux.HandleFunc("POST /v1/blocks", h.readers(h.blockStart))
	h.mux.HandleFunc("GET /v1/canaries", h.readers(h.canariesRead))
	h.mux.HandleFunc("GET /v1/audit", h.readers(h.auditTail))
	h.mux.HandleFunc("GET /v1/ca.pem", h.caPEM)
	h.mux.HandleFunc("GET /v1/attestation", h.attestation)
	h.mux.HandleFunc("POST /v1/challenges", h.issue)
	h.mux.HandleFunc("POST /v1/actions", h.act)
	h.mux.HandleFunc("GET /v1/presets", h.presetList)
	h.mux.HandleFunc("POST /v1/relay/{name}", h.relay)
	h.mux.HandleFunc("GET /v1/requests/{request_id}", h.approvalReaders(h.requestRecord))
	h.mux.HandleFunc("POST /v1/verify-assertion", h.readers(h.assertionCheck))
	h.mux.HandleFunc("GET /v1/passkey-offers", h.readers(h.offerList))
	h.mux.HandleFunc("POST /v1/passkey-offers", h.openOffer)
	h.mux.HandleFunc("POST /v1/passkey-offers/status", h.readOfferStatus)
	h.mux.HandleFunc("POST /v1/passkey-offers/{offer_id}/possession", h.possessOffer)
	h.mux.HandleFunc("GET /v1/machine-offers/challenge", h.machineOfferChallenge)
	h.mux.HandleFunc("POST /v1/machine-offers", h.machineOfferCreate)
	h.mux.HandleFunc("POST /v1/machine-offers/status", h.machineOfferStatus)
	h.mux.HandleFunc("GET /v1/machine-offers", h.readers(h.machineOfferList))
	h.mux.HandleFunc("DELETE /v1/machine-offers/{offer_id}", h.readers(h.machineOfferDelete))
	h.mux.HandleFunc("GET /v1/intakes/{intake_id}", h.readers(h.intakeRead))
	h.mux.HandleFunc("GET /v1/credential-offers", h.readers(h.credentialOfferList))
	h.mux.HandleFunc("GET /v1/credential-offers/{offer_id}", h.readers(h.credentialOfferRead))
	h.mux.HandleFunc("DELETE /v1/credential-offers/{offer_id}", h.readers(h.credentialOfferReject))
	h.mux.HandleFunc("GET /v1/credential-requests", h.readers(h.credentialRequestList))
	h.mux.HandleFunc("GET /v1/credential-requests/{request_id}", h.readers(h.credentialRequestRead))
	h.mux.HandleFunc("DELETE /v1/credential-requests/{request_id}", h.readers(h.credentialRequestReject))
	h.mux.HandleFunc("POST /v1/check-key", h.readers(h.checkKey))
	h.mux.HandleFunc("GET /{$}", h.page)
	h.mux.HandleFunc("GET /favicon.svg", h.favicon)
	h.mux.HandleFunc("GET /assets/{name}", h.asset)
	h.mux.HandleFunc("GET /robots.txt", h.robots)
	if err := h.checkSignedWhileLocked(); err != nil {
		return nil, err
	}
	return h, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setSecurityHeaders(w.Header())
	h.mux.ServeHTTP(w, r)
}

// RecordExpiry returns the vault's onExpire hook: it appends a vault.expire
// record for each window that ends by expiry.
func RecordExpiry(log AuditAppender, logger *slog.Logger) func(expiresAt time.Time) {
	if logger == nil {
		logger = slog.Default()
	}
	return func(expiresAt time.Time) {
		if err := log.Append(audit.Entry{Time: expiresAt, Kind: audit.KindExpire}); err != nil {
			logger.Error("audit append failed for vault expiry", "err", err)
			return
		}
		logger.Info("vault window expired")
	}
}

// localLockAction is the canonical vault.lock action the local lock records.
var localLockAction = []byte(`{"kind":"` + KindVaultLock + `"}`)

// LocalLock locks an unlocked vault with no assertion and appends a vault.lock
// record with no passkey id (D45, D86). It takes the mutation lock, so a local
// lock that arrives while an admin unlock runs applies after it and the vault
// ends locked. Narrowing must not fail: the vault locks even when the append
// fails. A vault that is not unlocked is left alone and nothing is recorded.
func (h *Handler) LocalLock() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if s := h.o.Vault.State(); s != vault.Unlocked {
		h.o.Logger.Info("local lock: the vault is not unlocked; nothing to do", "vault", s.String())
		return
	}
	if err := h.o.Audit.Append(audit.Entry{Time: h.o.Now(), Kind: KindVaultLock, Action: localLockAction}); err != nil {
		h.o.Logger.Error("local lock: audit append failed; locking anyway", "err", err)
	}
	if slices.ContainsFunc(h.o.Store.Snapshot().PasskeyOfferStatuses, func(o store.PasskeyOfferStatus) bool { return o.State == store.OfferOffered }) {
		if err := h.commit(func(st *store.State) error {
			st.CloseOpenPasskeyOffers(h.o.Now())
			return nil
		}); err != nil {
			h.o.Logger.Error("local lock: offer status commit failed; locking anyway", "err", err)
		}
	}
	if err := h.o.Vault.Lock(vault.EventLocalLock); err != nil && !errors.Is(err, vault.ErrIllegalTransition) {
		h.o.Logger.Error("local lock failed", "err", err)
		return
	}
	h.closeIntake("vault locked")
	h.closeKeys()
	h.machineOffers.closeWaiting(h.o.Now())
	h.o.Logger.Info("local lock: vault locked")
}

// newSetupCodeLocked replaces the setup code with a fresh 128-bit one and logs
// it. Each code is logged exactly once.
func (h *Handler) newSetupCodeLocked() error {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	h.setup = setupCode{
		code:      base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw),
		expiresAt: h.o.Now().Add(SetupCodeTTL),
	}
	h.o.Logger.Warn("vault is not set up: enter this setup code on the vault page with the first passkey",
		"setup_code", h.setup.code, "valid_until", h.setup.expiresAt.UTC().Format(time.RFC3339))
	return nil
}

// rotateExpiredSetupCodeLocked logs a new code when the current one has expired.
func (h *Handler) rotateExpiredSetupCodeLocked() error {
	if h.setup.code != "" && !h.o.Now().Before(h.setup.expiresAt) {
		return h.newSetupCodeLocked()
	}
	return nil
}

// checkSetupCodeLocked compares given with the setup code in constant time. An
// expired code is replaced with a new one. Wrong attempts do not replace it: a
// 128-bit code needs no attempt limit, and replacing it would let anyone keep
// the logged code stale (D78).
func (h *Handler) checkSetupCodeLocked(given string) error {
	if h.setup.code == "" {
		return conflict("already_set_up", "the vault is already set up")
	}
	if !h.o.Now().Before(h.setup.expiresAt) {
		if err := h.newSetupCodeLocked(); err != nil {
			return err
		}
		return &apiError{http.StatusForbidden, "setup_code", "the setup code expired; a new one is in the proxy process log"}
	}
	want := sha256.Sum256([]byte(h.setup.code))
	got := sha256.Sum256([]byte(given))
	if subtle.ConstantTimeCompare(want[:], got[:]) == 1 {
		return nil
	}
	return &apiError{http.StatusForbidden, "setup_code", "wrong setup code"}
}

// apiError is an error response. Its message never contains request data.
type apiError struct {
	status  int
	code    string
	message string
}

func (e *apiError) Error() string { return e.code + ": " + e.message }

func badRequest(message string) error {
	return &apiError{http.StatusBadRequest, "bad_request", message}
}

func conflict(code, message string) error {
	return &apiError{http.StatusConflict, code, message}
}

func unauthorized(code, message string) error {
	return &apiError{http.StatusUnauthorized, code, message}
}

func (h *Handler) writeError(w http.ResponseWriter, err error) {
	var re *richAPIError
	if errors.As(err, &re) {
		writeJSON(w, re.status, re.payload)
		return
	}
	var ae *apiError
	if !errors.As(err, &ae) {
		h.o.Logger.Error("admin request failed", "err", err)
		ae = &apiError{http.StatusInternalServerError, "internal", "internal error; see the proxy process log"}
	}
	writeJSON(w, ae.status, map[string]string{"error": ae.code, "message": ae.message})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		http.Error(w, `{"error":"internal","message":"encoding failed"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

// decodeBody reads a body of at most limit bytes and decodes it strictly:
// unknown members and trailing data are rejected. Decode errors are not
// echoed. It returns the body's length.
func decodeBody(w http.ResponseWriter, r *http.Request, v any, limit int) (int, error) {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(limit)))
	defer clear(data)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return 0, tooLargeError(limit)
		}
		return 0, badRequest("request body could not be read")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return 0, badRequest("request body is not valid JSON with exactly the members of this route")
	}
	if _, err := dec.Token(); err != io.EOF {
		return 0, badRequest("request body has trailing data")
	}
	return len(data), nil
}

func tooLargeError(limit int) error {
	return &apiError{http.StatusRequestEntityTooLarge, "too_large", "request body exceeds " + strconv.Itoa(limit) + " bytes"}
}

// checkBodySize applies the body cap of the action's kind to a challenge or
// action request of n bytes, read under MaxPutManyBodyBytes.
func checkBodySize(kind string, n int) error {
	limit := MaxBodyBytes
	if kind == KindCredentialPutMany || kind == KindCredentialAddMany {
		limit = MaxPutManyBodyBytes
	}
	if n > limit {
		return tooLargeError(limit)
	}
	return nil
}

// Reads. None returns a secret, a vault key, a PRF output, a credential
// ciphertext, a token or token hash, or the setup code (D9). The lists of
// credentials, tokens, audit records, credential offers and credential
// requests go only to a browser with a read cookie (C302).

type passkeyView struct {
	CredentialID webauthn.Base64URL `json:"credential_id"`
	Name         string             `json:"name"`
	Alg          int                `json:"alg"`
	// Kind is the passkey kind, "unlocks" or "approves only" (C2).
	Kind string `json:"kind"`
	// BackupEligible is whether it can sync, absent when not recorded.
	BackupEligible *bool     `json:"backup_eligible,omitempty"`
	SignCount      uint32    `json:"sign_count"`
	CreatedAt      time.Time `json:"created_at"`
	// App is whether it is a scro app passkey: its record holds an unwrap key.
	App bool `json:"app,omitempty"`
	// Recovery is the activation time from the matching verified passkey record.
	Recovery *time.Time `json:"recovery,omitempty"`
}

// UpstreamCAInfo summarizes a configured custom upstream CA bundle without
// exposing certificate PEM contents or full host directory paths.
type UpstreamCAInfo struct {
	Label     string `json:"label,omitempty"`
	CertCount int    `json:"cert_count"`
	SHA256    string `json:"sha256"`
}

// NetworkSubstrate reports optional read-only corporate egress overrides on
// GET /v1/status. Omitted completely when all three overrides are unset.
type NetworkSubstrate struct {
	UpstreamCA       *UpstreamCAInfo `json:"upstream_ca,omitempty"`
	UpstreamProxyURL string          `json:"upstream_proxy_url,omitempty"`
	JWKSAllowCIDRs   []string        `json:"jwks_allow_cidrs,omitempty"`
}

func (h *Handler) networkSubstrate() *NetworkSubstrate {
	var caInfo *UpstreamCAInfo
	if h.o.UpstreamCA != nil && h.o.UpstreamCA.CertCount > 0 {
		copied := *h.o.UpstreamCA
		caInfo = &copied
	}
	proxyURL := ""
	if h.o.UpstreamProxyURL != nil {
		proxyURL = (config.Config{UpstreamProxyURL: h.o.UpstreamProxyURL}).RedactedUpstreamProxyURL()
	}
	var cidrs []string
	for _, prefix := range h.o.JWKSAllowCIDRs {
		if prefix.IsValid() {
			cidrs = append(cidrs, prefix.String())
		}
	}
	if caInfo == nil && proxyURL == "" && len(cidrs) == 0 {
		return nil
	}
	return &NetworkSubstrate{
		UpstreamCA:       caInfo,
		UpstreamProxyURL: proxyURL,
		JWKSAllowCIDRs:   cidrs,
	}
}

type statusView struct {
	Vault        string     `json:"vault"`
	WindowEndsAt *time.Time `json:"window_ends_at"`
	// LockedBy names what locked a locked vault ("start", "upgrade", "setup",
	// "passkey", "local", "window", "error"); absent unless locked.
	LockedBy string `json:"locked_by,omitempty"`
	// LockedSince is when the vault entered the locked state; absent unless locked.
	LockedSince *time.Time `json:"locked_since,omitempty"`
	// UpgradeVersion is the version from planned-restart.json while LockedBy is
	// "upgrade"; absent otherwise.
	UpgradeVersion string `json:"upgrade_version,omitempty"`
	// Version is the proxy binary's version string; absent when unset.
	Version string `json:"version,omitempty"`
	// Build is the proxy binary's build id; absent when unset.
	Build string `json:"build,omitempty"`
	// StartedAt is when the proxy process started (UTC seconds); absent when zero.
	StartedAt    *time.Time `json:"started_at,omitempty"`
	SetupNeeded  bool       `json:"setup_needed"`
	MaxWindowS   int64      `json:"max_window_s"`
	MaxTokenTTLS int64      `json:"max_token_ttl_s"`
	// Gates are the gate ids of Options.Gates, sorted; [] without a gate process.
	Gates    []string      `json:"gates"`
	Passkeys []passkeyView `json:"passkeys"`
	// PasskeysVerified is whether the passkey read serves a list: false from
	// the start of the process, and after vault.setup, until the first unlock.
	// Until then the gate process can check no passkey tap.
	PasskeysVerified bool `json:"passkeys_verified"`
	// SecurityChanges are the passkey changes that wait the security delay (C289).
	SecurityChanges []securityChangeView `json:"security_changes"`
	StateSeq        uint64               `json:"state_seq"`
	// TokenSetCredentials is "on" or "off", SCRO_PROXY_TOKEN_SET_CREDENTIALS (D135).
	TokenSetCredentials string `json:"token_set_credentials"`
	// UIOrigin is SCRO_PROXY_UI_ORIGIN; "" when unset.
	UIOrigin string `json:"ui_origin"`
	// PasskeyOffers is SCRO_PROXY_PASSKEY_OFFERS=on: the vault listener takes
	// passkey offers.
	PasskeyOffers bool `json:"passkey_offers"`
	// BreachCanariesEnabled reports whether SCRO_PROXY_BREACH_CANARIES=on.
	BreachCanariesEnabled bool `json:"breach_canaries_enabled"`
	// ProxyPort is the port agent machines dial, which the setup lines print in
	// HTTPS_PROXY: SCRO_PROXY_PROXY_PORT, else the port of SCRO_PROXY_PROXY_ADDR.
	ProxyPort int `json:"proxy_port"`
	// CAHash is the proxy CA's subject hash, 8 lowercase hex digits, which
	// names it in the agent machine's SSL_CERT_DIR; "" for none.
	CAHash string `json:"ca_hash"`
	// CACurve is the proxy CA key's curve ("P-384" or "P-256"), absent when CA is unset.
	CACurve string `json:"ca_curve,omitempty"`
	// CASHA256 is the lowercase hex SHA-256 of the proxy CA certificate's DER bytes.
	CASHA256 string `json:"ca_sha256,omitempty"`
	// NoProxy are the entries the setup lines put in NO_PROXY; [] for none.
	NoProxy []string `json:"no_proxy"`
	// EgressIPs are the vault egress IPs, which the vault page shows for a
	// provider's IP filter; absent when unknown. bootstrapView never holds
	// them, and no agent host route serves them (C-vault-egress-ips).
	EgressIPs []string `json:"egress_ips,omitempty"`
	// NetworkSubstrate reports optional corporate network overrides; omitted
	// completely when unset so standard installs carry no extra metadata.
	NetworkSubstrate *NetworkSubstrate `json:"network_substrate,omitempty"`
	// SealKey is the seal key's public half while unlocked, absent while
	// locked: the vault page seals a pasted secret to it for credential.add
	// (docs/formats.md, "Seal key").
	SealKey *webauthn.Base64URL `json:"seal_key,omitempty"`

	// R21 fields (present when R21 device confirmation is enabled).
	VaultID               string `json:"vault_id,omitempty"`
	EnforcementMode       string `json:"enforcement_mode,omitempty"`
	EnforcementGeneration string `json:"enforcement_generation,omitempty"`
	GlobalSignoutEpoch    string `json:"global_signout_epoch,omitempty"`
	UIKeyBound            *bool  `json:"ui_key_bound,omitempty"`
	SessionBinding        any    `json:"session_binding,omitempty"`
}

// bootstrapView holds only what a browser needs to choose and run the setup,
// unlock or sign-in ceremony. Non-discoverable passkeys need an allow list.
type bootstrapPasskey struct {
	CredentialID webauthn.Base64URL `json:"credential_id"`
}

type bootstrapView struct {
	Vault                 string             `json:"vault"`
	SetupNeeded           bool               `json:"setup_needed"`
	HostedSetup           bool               `json:"hosted_setup,omitempty"`
	PasskeysVerified      bool               `json:"passkeys_verified"`
	MaxWindowS            int64              `json:"max_window_s"`
	UIOrigin              string             `json:"ui_origin"`
	Passkeys              []bootstrapPasskey `json:"passkeys"`
	UnlockWarning         bool               `json:"unlock_warning,omitempty"`
	PasskeyOfferStatusV1  bool               `json:"passkey_offer_status_v1,omitempty"`
	VaultID               string             `json:"vault_id,omitempty"`
	EnforcementMode       string             `json:"enforcement_mode,omitempty"`
	EnforcementGeneration string             `json:"enforcement_generation,omitempty"`
	GlobalSignoutEpoch    string             `json:"global_signout_epoch,omitempty"`
	SessionBinding        any                `json:"session_binding,omitempty"`
}

func (h *Handler) status(w http.ResponseWriter, r *http.Request) {
	if h.dev != nil {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Vary", "Cookie")
	}
	vs := h.o.Vault.Status()
	state := vs.State
	if state == vault.Uninitialized {
		h.mu.Lock()
		err := h.rotateExpiredSetupCodeLocked()
		h.mu.Unlock()
		if err != nil {
			h.writeError(w, err)
			return
		}
	}
	if !h.canRead(r) {
		_, verified := h.VerifiedPasskeys()
		reason := vs.LockedBy()
		v := bootstrapView{
			Vault: state.String(), SetupNeeded: state == vault.Uninitialized,
			HostedSetup:      state == vault.Uninitialized && h.o.HostedClaim != nil,
			PasskeysVerified: verified, MaxWindowS: h.limits.maxWindowS, UIOrigin: h.o.UIOrigin,
			PasskeyOfferStatusV1: h.o.RelyingPartyOrigin() != "",
			Passkeys:             []bootstrapPasskey{},
			UnlockWarning:        reason == "start" || reason == "error",
		}
		st := h.o.Store.Snapshot()
		for _, p := range st.Passkeys {
			if !st.RemovedWhileLocked(p.CredentialID) {
				v.Passkeys = append(v.Passkeys, bootstrapPasskey{CredentialID: p.CredentialID})
			}
		}
		if h.dev != nil {
			h.mu.Lock()
			mode, gen, vid, gse := h.r21StatusSummaryLocked()
			h.mu.Unlock()
			v.VaultID = vid
			v.EnforcementMode = mode
			v.EnforcementGeneration = gen
			v.GlobalSignoutEpoch = gse
		}
		writeJSON(w, http.StatusOK, v)
		return
	}
	caHash, caCurve, caSHA256 := h.caInfo()
	v := statusView{
		Vault:                 state.String(),
		Version:               h.o.Version,
		Build:                 h.o.Build,
		SetupNeeded:           state == vault.Uninitialized,
		MaxWindowS:            h.limits.maxWindowS,
		MaxTokenTTLS:          h.limits.maxTokenTTLS,
		Gates:                 append([]string{}, h.gates...),
		Passkeys:              []passkeyView{},
		TokenSetCredentials:   "on",
		UIOrigin:              h.o.UIOrigin,
		PasskeyOffers:         h.o.PasskeyOffers,
		BreachCanariesEnabled: h.o.Canaries != nil,
		ProxyPort:             h.o.ProxyPort,
		CAHash:                caHash,
		CACurve:               caCurve,
		CASHA256:              caSHA256,
		NoProxy:               append([]string{}, h.o.NoProxy...),
		NetworkSubstrate:      h.networkSubstrate(),
	}
	if h.o.EgressIPs != nil {
		v.EgressIPs = h.o.EgressIPs()
	}
	if !h.o.StartedAt.IsZero() {
		started := h.o.StartedAt.UTC().Truncate(time.Second)
		v.StartedAt = &started
	}
	if state == vault.Locked {
		v.LockedBy = vs.LockedBy()
		since := vs.Since.UTC().Truncate(time.Second)
		v.LockedSince = &since
		v.UpgradeVersion = vs.UpgradeVersion
	}
	if h.o.TokenSetCredentialsOff {
		v.TokenSetCredentials = "off"
	}
	if state == vault.Unlocked && !vs.WindowEndsAt.IsZero() {
		end := vs.WindowEndsAt
		v.WindowEndsAt = &end
	}
	if k, err := h.o.Vault.SealKey(); err == nil {
		sk := webauthn.Base64URL(k)
		v.SealKey = &sk
	}
	st := h.o.Store.Snapshot()
	if presets.AnyCredentialOverlapsReleaseAssets(st.Credentials) {
		v.NoProxy = slices.DeleteFunc(v.NoProxy, func(e string) bool { return e == presets.ReleaseAssetsHost })
	}
	verified, ok := h.VerifiedPasskeys()
	v.PasskeysVerified = ok
	for _, p := range st.Passkeys {
		if st.RemovedWhileLocked(p.CredentialID) {
			continue
		}
		var recovery *time.Time
		i := slices.IndexFunc(verified, func(key store.Passkey) bool {
			return bytes.Equal(key.CredentialID, p.CredentialID) && bytes.Equal(key.MAC, p.MAC) &&
				bytes.Equal(key.PublicKey, p.PublicKey) && key.Alg == p.Alg
		})
		if i >= 0 {
			recovery = verified[i].Recovery
		}
		v.Passkeys = append(v.Passkeys, passkeyView{p.CredentialID, p.Name, p.Alg, p.Kind(), p.BackupEligible, p.SignCount, p.CreatedAt, len(p.UnwrapKey) > 0, recovery})
	}
	v.SecurityChanges = []securityChangeView{}
	for _, c := range st.SecurityChangeViews(h.o.Now()) {
		v.SecurityChanges = append(v.SecurityChanges, securityChangeView{c.ID, c.Kind, c.Target, c.TargetName, c.Signer, c.SignerName, c.StartedAt, c.EarliestFinishAt, c.LatestFinishAt})
	}
	v.StateSeq = st.StateSeq
	if h.dev != nil {
		h.mu.Lock()
		mode, gen, vid, gse := h.r21StatusSummaryLocked()
		v.VaultID = vid
		v.EnforcementMode = mode
		v.EnforcementGeneration = gen
		v.GlobalSignoutEpoch = gse
		if c, ok := h.parseReadCookieV3(r); ok && h.dev.state != nil {
			if kd, _ := findKnownDevice(&h.dev.state.Projection, c.DeviceID); kd != nil && kd.Status == devices.DeviceStatusKnown {
				bound := kd.UIDeviceID != nil
				v.UIKeyBound = &bound
				v.SessionBinding = map[string]any{
					"device_id":                 kd.DeviceID,
					"device_revocation_version": kd.DeviceRevocationVersion,
					"enforcement_generation":    gen,
					"global_signout_epoch":      gse,
					"ui_key_bound":              bound,
					"vault_binding_id":          c.VaultBindingID,
					"vault_id":                  vid,
				}
			}
		}
		h.mu.Unlock()
	}
	writeJSON(w, http.StatusOK, v)
}

// securityChangeView is a pending security change in GET /v1/status.
type securityChangeView struct {
	ID               webauthn.Base64URL `json:"id"`
	Kind             string             `json:"kind"`
	Target           webauthn.Base64URL `json:"target"`
	TargetName       string             `json:"target_name"`
	Signer           webauthn.Base64URL `json:"signer"`
	SignerName       string             `json:"signer_name"`
	StartedAt        time.Time          `json:"started_at"`
	EarliestFinishAt time.Time          `json:"earliest_finish_at"`
	LatestFinishAt   time.Time          `json:"latest_finish_at"`
}

// SecurityChanges returns the passkey changes that wait now, for the vault
// state read (C289).
func (h *Handler) SecurityChanges() []store.SecurityChangeView {
	return h.o.Store.Snapshot().SecurityChangeViews(h.o.Now())
}

// VaultStateSnapshot is one serialized view of the vault's status, R21
// authority, store identity/counts/security changes, audit count, and active
// blocks captured under h.mu so GET /v1/vault-state cannot straddle an
// in-flight mutation such as blockLift or startBlock.
type VaultStateSnapshot struct {
	Vault                 vault.Status
	StateSeq              uint64
	AuditRecords          int
	VaultID               string
	SecurityChanges       []store.SecurityChangeView
	Blocks                []blocks.Block
	RecentBlocks          []blocks.Block
	BlocksRev             string
	BlocksErr             error
	EnforcementMode       string
	EnforcementGeneration string
	GlobalSignoutEpoch    string
	FenceSeq              string
}

// VaultStateSnapshot captures authority, vault status, store state, active
// blocks (with their monotonic revision), pending security changes, and audit
// record count under one h.mu lock acquisition and one common observation time
// consistent with admin mutations and Vault expiry. If auditRecords is nil and
// Options.Audit exposes Records(), it falls back to that method.
func (h *Handler) VaultStateSnapshot(auditRecords func() int) VaultStateSnapshot {
	h.mu.Lock()
	defer h.mu.Unlock()
	var mode, gen, gse, fseq string
	if h.dev != nil {
		mode, gen, _, gse = h.r21StatusSummaryLocked()
		if h.dev.state != nil {
			fseq = h.dev.state.Projection.FenceSeq
		}
	}
	st := h.o.Store.Snapshot()
	readAudit := func() int {
		if auditRecords != nil {
			return auditRecords()
		}
		if r, ok := h.o.Audit.(interface{ Records() int }); ok {
			return r.Records()
		}
		return 0
	}
	var vs vault.Status
	var obsAt time.Time
	var recCount int
	if ss, ok := h.o.Vault.(interface {
		SnapshotStatus(func(vault.Status, time.Time))
	}); ok {
		ss.SnapshotStatus(func(s vault.Status, at time.Time) {
			vs = s
			obsAt = at
			recCount = readAudit()
		})
	} else {
		obsAt = h.o.Now()
		vs = h.o.Vault.Status()
		recCount = readAudit()
	}
	var activeBlocks []blocks.Block
	var recentBlocks []blocks.Block
	var blocksRev string
	var bErr error
	if h.o.Blocks != nil {
		var rev uint64
		var hasRev bool
		switch br := h.o.Blocks.(type) {
		case interface {
			ActiveWithRevAt(time.Time) ([]blocks.Block, uint64, error)
		}:
			activeBlocks, rev, bErr = br.ActiveWithRevAt(obsAt)
			hasRev = bErr == nil
		case interface {
			ActiveWithRev() ([]blocks.Block, uint64, error)
		}:
			activeBlocks, rev, bErr = br.ActiveWithRev()
			hasRev = bErr == nil
		default:
			activeBlocks, bErr = blocksActiveAtomic(h.o.Blocks)
		}
		if bErr == nil {
			if rb, ok := h.o.Blocks.(interface{ Recent() []blocks.Block }); ok {
				recentBlocks = rb.Recent()
			}
		}
		// Only Fence-backed R21 producers with an established devices/Fence
		// state (where server.Run enforces RequireSidecar=true from
		// devices.json or a non-uninitialized external Fence) publish
		// blocks_rev on the wire. No-Fence producers and pre-setup /
		// uninitialized authorities omit blocks_rev so sidecar loss before
		// RequireSidecar applies can never reset a Gate-accepted revision.
		if bErr == nil && hasRev && h.dev != nil && h.dev.state != nil && mode != devices.ModeUninitialized {
			blocksRev = strconv.FormatUint(rev, 10)
		}
	}
	return VaultStateSnapshot{
		Vault:                 vs,
		StateSeq:              st.StateSeq,
		AuditRecords:          recCount,
		VaultID:               st.VaultID(),
		SecurityChanges:       st.SecurityChangeViews(obsAt),
		Blocks:                activeBlocks,
		RecentBlocks:          recentBlocks,
		BlocksRev:             blocksRev,
		BlocksErr:             bErr,
		EnforcementMode:       mode,
		EnforcementGeneration: gen,
		GlobalSignoutEpoch:    gse,
		FenceSeq:              fseq,
	}
}

// wrappedVaultKeyView holds prf_salt for a passkey the vault page unwraps
// with, and unwrap_key in its place for a scro app passkey, whose
// wrapped_vault_key is the vault key sealed to it.
type wrappedVaultKeyView struct {
	CredentialID    webauthn.Base64URL `json:"credential_id"`
	PRFSalt         webauthn.Base64URL `json:"prf_salt,omitempty"`
	UnwrapKey       webauthn.Base64URL `json:"unwrap_key,omitempty"`
	WrappedVaultKey webauthn.Base64URL `json:"wrapped_vault_key"`
}

// wrappedVaultKeys serves what the vault page needs to turn a passkey's PRF
// output into the vault key: the PRF salt to evaluate and the wrapped vault key
// to unwrap, for each passkey that unlocks. Both are useless without the
// authenticator. A passkey that approves only holds neither and is not listed.
func (h *Handler) wrappedVaultKeys(w http.ResponseWriter, _ *http.Request) {
	out := []wrappedVaultKeyView{}
	st := h.o.Store.Snapshot()
	for _, p := range st.Passkeys {
		if p.Unlocks() && !st.RemovedWhileLocked(p.CredentialID) {
			out = append(out, wrappedVaultKeyView{p.CredentialID, p.PRFSalt, p.UnwrapKey, p.WrappedVaultKey})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"wrapped_vault_keys": out})
}

type credentialView struct {
	ID          string            `json:"id"`
	Allow       []allowlist.Rule  `json:"allow"`
	Ask         []allowlist.Rule  `json:"ask"`
	Deny        []allowlist.Rule  `json:"deny"`
	Inject      []store.Injection `json:"inject"`
	Gate        string            `json:"gate"`
	Group       string            `json:"group"`
	Env         []string          `json:"env"`
	Placeholder string            `json:"placeholder"`
	Folder      string            `json:"folder"`
	Label       string            `json:"label"`
	Hint        store.KeyHint     `json:"hint"`
	// Azure names an Azure credential's service principal, null for others.
	Azure     *store.AzureIdentity `json:"azure"`
	UpdatedAt time.Time            `json:"updated_at"`
	// GoogleGrant is absent off the gate googleworkspace.
	GoogleGrant *store.GoogleGrant `json:"google_grant,omitempty"`
	// Fields are absent from a credential with a single secret. A secret
	// field carries no value.
	Fields []store.Field `json:"fields,omitempty"`
	// SSH is the public half of an SSH key, absent for any other credential.
	SSH *store.SSHKeyMeta `json:"ssh,omitempty"`
}

// credentials lists the stored credentials and the retired credential ids,
// which the vault page never assigns again (C149).
func (h *Handler) credentials(w http.ResponseWriter, _ *http.Request) {
	st := h.o.Store.Snapshot()
	out := []credentialView{}
	for _, c := range st.Credentials {
		out = append(out, credentialView{c.ID, c.Allow, nonNilRules(c.Ask), c.Deny, c.Inject, c.Gate, c.Group, nonNilStrings(c.Env), c.Placeholder, c.Folder, c.Label, c.Hint, c.Azure, c.UpdatedAt.UTC(), c.GoogleGrant, c.Fields, c.SSH})
	}
	writeJSON(w, http.StatusOK, map[string]any{"credentials": out, "retired_credential_ids": nonNilStrings(st.RetiredCredentialIDs)})
}

// nonNilStrings returns s, or an empty list for nil, so JSON carries [] and not null.
func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// SessionView describes a recently active forwarder session on a machine.
type SessionView struct {
	InstanceID  string    `json:"instance_id"`
	GroupID     string    `json:"group_id"`
	DisplayHint string    `json:"display_hint,omitempty"`
	LastSeen    time.Time `json:"last_seen"`
}

type tokenView struct {
	ID          string   `json:"id"`
	AgentID     string   `json:"agent_id"`
	Label       string   `json:"label"`
	Credentials []string `json:"credentials"`
	SourceCIDRs []string `json:"source_cidrs"`
	// BindFirstUse: the token waits for its first use; BoundAt: when its
	// first use bound it, absent otherwise (C159).
	BindFirstUse bool      `json:"bind_first_use"`
	BoundAt      time.Time `json:"bound_at,omitzero"`
	// Alerts are the token's expiry alerts, [] for none (C179).
	Alerts    []int64   `json:"alerts_s"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	// Stamp is the token stamp, which credential.set_tokens names the token with.
	Stamp string `json:"stamp"`
	// KeyTier is "secure_enclave", "tpm2", or "forwarder" for key-bound tokens,
	// absent for plain tokens.
	KeyTier string `json:"key_tier,omitempty"`
	// PublicKeySHA256 is the hex SHA-256 of the enrolled public key, absent for plain tokens.
	PublicKeySHA256 string `json:"public_key_sha256,omitempty"`
	// CanaryPolicy is the opt-in breach-canary response policy ("alert" default).
	CanaryPolicy string `json:"canary_policy"`
	// Sessions are recently active forwarder sessions on this machine.
	Sessions []SessionView `json:"sessions,omitempty"`
}

// nonNilAlerts is alerts, or [] for none.
func nonNilAlerts(alerts []int64) []int64 {
	if alerts == nil {
		return []int64{}
	}
	return alerts
}

func (h *Handler) tokens(w http.ResponseWriter, _ *http.Request) {
	out := []tokenView{}
	for _, t := range h.o.Store.Snapshot().Tokens {
		cidrs := []string{}
		for _, p := range t.SourceCIDRs {
			cidrs = append(cidrs, p.String())
		}
		stamp, err := t.Stamp(h.o.Now())
		if err != nil {
			h.writeError(w, err)
			return
		}
		var pkHash string
		if len(t.PublicKey) > 0 {
			sum := sha256.Sum256(t.PublicKey)
			pkHash = hex.EncodeToString(sum[:])
		}
		var sessions []SessionView
		if h.o.Sessions != nil {
			tokPrefix := store.ForwarderInstancePrefix + t.ID + ":"
			for _, sv := range h.o.Sessions(t.CanonicalAgentID()) {
				if strings.HasPrefix(sv.InstanceID, tokPrefix) {
					sessions = append(sessions, sv)
				}
			}
		}
		out = append(out, tokenView{
			ID:              t.ID,
			AgentID:         t.CanonicalAgentID(),
			Label:           t.Label,
			Credentials:     t.Credentials,
			SourceCIDRs:     cidrs,
			BindFirstUse:    t.BindFirstUse,
			BoundAt:         t.BoundAt,
			Alerts:          nonNilAlerts(t.Alerts),
			CreatedAt:       t.CreatedAt,
			ExpiresAt:       t.ExpiresAt,
			Stamp:           stamp,
			KeyTier:         t.KeyTier,
			PublicKeySHA256: pkHash,
			CanaryPolicy:    store.EffectiveCanaryPolicy(t.CanaryPolicy),
			Sessions:        sessions,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": out})
}

// auditDigestMembers are action members the audit read replaces with their
// SHA-256, so the wrapped vault key is served only by /v1/wrapped-vault-keys.
var auditDigestMembers = []string{"wrapped_vault_key", "vault_check"}

func (h *Handler) auditTail(w http.ResponseWriter, r *http.Request) {
	n := defaultAuditTail
	if q := r.URL.Query().Get("limit"); q != "" {
		v, err := strconv.Atoi(q)
		if err != nil || v < 1 || v > maxAuditTail {
			h.writeError(w, badRequest("limit must be from 1 to "+strconv.Itoa(maxAuditTail)))
			return
		}
		n = v
	}
	hasBefore := r.URL.Query().Has("before")
	before := 0
	if hasBefore {
		q := r.URL.Query().Get("before")
		if q == "" || !allDigits(q) {
			h.writeError(w, badRequest("before must be a non-negative integer"))
			return
		}
		v, err := strconv.Atoi(q)
		if err != nil {
			h.writeError(w, badRequest("before must be a non-negative integer"))
			return
		}
		before = v
	}
	keep := func(string) bool { return true }
	if q := r.URL.Query().Get("fetch"); q != "" {
		f, ok := auditFetchFilters[q]
		if !ok {
			h.writeError(w, badRequest("fetch must be exclude or only"))
			return
		}
		keep = f
	}
	lines, err := h.o.Audit.Tail(-1)
	if err != nil {
		h.writeError(w, err)
		return
	}
	start := len(lines) - 1
	if hasBefore {
		start = min(before, len(lines)) - 1
	}
	var kept []json.RawMessage
	oldestIdx := -1
	hasMore := false
	for i := start; i >= 0; i-- {
		var rec struct {
			Kind string `json:"kind"`
		}
		if err := json.Unmarshal(lines[i], &rec); err != nil {
			h.writeError(w, err)
			return
		}
		if !keep(rec.Kind) {
			continue
		}
		if len(kept) == n {
			hasMore = true
			break
		}
		kept = append(kept, lines[i])
		oldestIdx = i
	}
	out := make([]map[string]json.RawMessage, len(kept))
	for i, line := range kept {
		rec, err := redactAuditRecord(line)
		if err != nil {
			h.writeError(w, err)
			return
		}
		out[len(kept)-1-i] = rec
	}
	var nextBefore *int
	if hasMore && oldestIdx > 0 {
		nextBefore = &oldestIdx
	}
	writeJSON(w, http.StatusOK, map[string]any{"records": out, "next_before": nextBefore})
}

func allDigits(s string) bool {
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// auditFetchFilters are the values of the audit read's fetch parameter. Each
// keeps a record by its kind, so fetch.get and fetch.call records (D118)
// cannot push vault transitions and access changes out of the tail, and still
// read on their own.
var auditFetchFilters = map[string]func(kind string) bool{
	"exclude": func(kind string) bool { return !fetchRecord(kind) },
	"only":    fetchRecord,
}

// fetchRecord reports whether a record of the kind is a read-through fetch's.
func fetchRecord(kind string) bool {
	return kind == audit.KindFetchGet || kind == audit.KindFetchCall
}

func redactAuditRecord(line json.RawMessage) (map[string]json.RawMessage, error) {
	var rec map[string]json.RawMessage
	if err := json.Unmarshal(line, &rec); err != nil {
		return nil, err
	}
	raw, ok := rec["action"]
	if !ok {
		return rec, nil
	}
	var action map[string]json.RawMessage
	if err := json.Unmarshal(raw, &action); err != nil {
		return nil, err
	}
	for _, m := range auditDigestMembers {
		v, ok := action[m]
		if !ok {
			continue
		}
		var b webauthn.Base64URL
		if err := json.Unmarshal(v, &b); err != nil {
			return nil, err
		}
		sum := sha256.Sum256(b)
		action[m+"_sha256"], _ = json.Marshal(hex.EncodeToString(sum[:]))
		delete(action, m)
	}
	var err error
	if rec["action"], err = json.Marshal(action); err != nil {
		return nil, err
	}
	return rec, nil
}

func (h *Handler) caInfo() (hash, curve, sha256Hex string) {
	if h.o.CA != nil {
		hash, curve, sha256Hex, err := h.o.CA.Info()
		if err != nil {
			return "", "", ""
		}
		return hash, curve, sha256Hex
	}
	return h.o.CAHash, "", ""
}

func (h *Handler) caPEM(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/x-pem-file")
	if h.o.CA != nil {
		_, _ = w.Write(h.o.CA.PEM())
		return
	}
	_, _ = w.Write(h.o.CAPEM)
}

func (h *Handler) attestation(w http.ResponseWriter, r *http.Request) {
	if h.o.Attestation == nil {
		h.writeError(w, &apiError{http.StatusServiceUnavailable, "attestation_unavailable", "attestation is not available on this host"})
		return
	}
	addr, _ := viewerAddr(r, h.o.TrustedProxy)
	if allowed, retryAfter := h.attestLimits.allow(addr); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		h.writeError(w, &apiError{http.StatusTooManyRequests, "rate_limited", "too many attestation requests; try again later"})
		return
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		h.writeError(w, badRequest("query string is invalid"))
		return
	}
	nonces := q["nonce"]
	if len(q) != 1 || len(nonces) != 1 || !attestation.ValidateNonce(nonces[0]) {
		h.writeError(w, badRequest("nonce must be a single 1..128 byte URL-safe value"))
		return
	}
	bundle, err := h.o.Attestation.BuildBundle(nonces[0])
	if err != nil {
		switch {
		case errors.Is(err, attestation.ErrInvalidNonce):
			h.writeError(w, badRequest("nonce must be a single 1..128 byte URL-safe value"))
		case errors.Is(err, attestation.ErrBusy):
			h.writeError(w, &apiError{http.StatusServiceUnavailable, "attestation_busy", "another attestation request is in progress"})
		default:
			h.o.Logger.Warn("attestation request failed", "err", err)
			h.writeError(w, &apiError{http.StatusServiceUnavailable, "attestation_unavailable", "attestation is not available on this host"})
		}
		return
	}
	writeJSON(w, http.StatusOK, bundle)
}

// issue serves POST /v1/challenges.
func (h *Handler) issue(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(MaxPutManyBodyBytes)))
	defer clear(raw)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			h.writeError(w, tooLargeError(MaxPutManyBodyBytes))
			return
		}
		h.writeError(w, badRequest("request body could not be read"))
		return
	}
	// Reject duplicate keys (top-level or nested) and trailing tokens independently at Proxy.
	if _, err := devices.CanonicalRawJSON(raw); err != nil {
		h.writeError(w, badRequest("request body is not valid duplicate-free JSON"))
		return
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(raw, &rawMap); err != nil || rawMap == nil {
		h.writeError(w, badRequest("request body must be a JSON object"))
		return
	}
	for k := range rawMap {
		if k != "action" && k != "reset_code" {
			h.writeError(w, badRequest("request body has unknown member"))
			return
		}
	}
	rawAction, hasAction := rawMap["action"]
	if !hasAction {
		h.writeError(w, badRequest("request has no action"))
		return
	}
	reader := h.canRead(r)
	a, err := parseAction(rawAction, h.actionLimits(reader))
	if err == nil {
		err = checkBodySize(a.kind, len(raw))
	}
	rawResetCode, hasResetCode := rawMap["reset_code"]
	if err == nil && a.kind == KindVaultResetEnroll {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		if !hasResetCode {
			h.writeError(w, badRequest("vault.reset_enroll challenge requires reset_code"))
			return
		}
		var rcStr *string
		if uerr := json.Unmarshal(rawResetCode, &rcStr); uerr != nil || rcStr == nil || *rcStr == "" {
			h.writeError(w, badRequest("reset_code must be a non-empty string"))
			return
		}
		body, ok := a.body.(*vaultResetEnrollAction)
		if !ok {
			h.writeError(w, badRequest("invalid vault.reset_enroll action"))
			return
		}
		resp, rerr := h.issueResetEnrollChallenge(a, body, *rcStr)
		if rerr != nil {
			h.writeError(w, rerr)
			return
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}
	if err == nil && hasResetCode {
		// Explicit null or "" reset_code on any non-reset action is strictly forbidden.
		h.writeError(w, badRequest("reset_code is permitted only for vault.reset_enroll"))
		return
	}
	if err == nil && reader {
		err = h.checkActionAllowed(a)
	}
	if err == nil && h.dev != nil && a.kind == KindDeviceEnrollRecover {
		if body, ok := a.body.(*deviceEnrollRecoverAction); ok {
			err = h.prepareRecoverChallenge(body)
		}
	}
	if err != nil {
		h.writeError(w, err)
		return
	}
	issued, err := h.challenges.Issue(a.canonical)
	if err != nil {
		h.writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, issued)
}

func (h *Handler) actionLimits(reader bool) limits {
	l := h.limits
	if !reader {
		l.maxTokenTTLS = math.MaxInt64 / int64(time.Second)
	}
	return l
}

// checkActionAllowed refuses token.set_credentials and credential.set_tokens
// when the VM's environment turns them off (D135), a credential.set_tokens
// that setTokens refuses, a passkey.add that names an offer while passkey
// offers are off, a credential.set_rules or credential.set_env that
// setRules or setEnv refuses, and a token.mint, token.replace or
// token.set_credentials that gives a token a placeholder name another of its
// credentials holds (checkNamesOnce), at the challenge already so no tap is
// spent on it.
func (h *Handler) checkActionAllowed(a parsedAction) error {
	if a.kind == KindTokenSetCredentials && h.o.TokenSetCredentialsOff {
		return &apiError{http.StatusForbidden, "action_off", "token.set_credentials is off on this proxy process (SCRO_PROXY_TOKEN_SET_CREDENTIALS=off); revoke the token and mint a new one"}
	}
	if body, ok := a.body.(*credentialSetTokensAction); ok {
		if h.o.TokenSetCredentialsOff {
			return &apiError{http.StatusForbidden, "action_off", "token.set_credentials is off on this proxy process (SCRO_PROXY_TOKEN_SET_CREDENTIALS=off), and so is credential.set_tokens; add the machine again with the credential"}
		}
		_, err := setTokens(h.o.Store.Snapshot(), body, h.o.Now())
		return err
	}
	var listed []string
	agent, had := "", ""
	switch body := a.body.(type) {
	case *tokenMintAction:
		listed, agent = body.Credentials, body.AgentID
		if len(body.Offer) > 0 {
			if err := h.checkMachineOffer(body, ""); err != nil {
				return err
			}
		}
	case *tokenReplaceAction:
		listed, agent, had = body.Credentials, body.AgentID, body.Revokes
		if len(body.Offer) > 0 {
			if err := h.checkMachineOffer(&body.tokenMintAction, body.Revokes); err != nil {
				return err
			}
			st := h.o.Store.Snapshot()
			idx := slices.IndexFunc(st.Tokens, func(t store.Token) bool { return t.ID == body.Revokes })
			if idx < 0 {
				return &apiError{http.StatusNotFound, "not_found", "revokes names no stored token"}
			}
			if st.Tokens[idx].CanonicalAgentID() != strings.ToLower(body.AgentID) {
				return badRequest("machine offer replacement must target the same machine name as the revoked token")
			}
		}
	case *tokenSetCredentialsAction:
		listed, had = body.Credentials, body.ID
	case *tokenSetCIDRsAction:
		st := h.o.Store.Snapshot()
		if i := slices.IndexFunc(st.Tokens, func(t store.Token) bool { return t.ID == body.ID }); i >= 0 {
			if len(st.Tokens[i].PublicKey) > 0 {
				if body.BindFirstUse {
					return badRequest("key-bound machine tokens do not use bind_first_use")
				}
			} else if _, err := checkCIDRs(body.SourceCIDRs, body.BindFirstUse); err != nil {
				return badRequest(err.Error())
			}
		} else if _, err := checkCIDRs(body.SourceCIDRs, body.BindFirstUse); err != nil {
			return badRequest(err.Error())
		}
	}
	st := h.o.Store.Snapshot()
	switch body := a.body.(type) {
	case *tokenMintAction:
		if err := checkCredentialsNoProxy(st.Credentials, body.Credentials); err != nil {
			return err
		}
	case *tokenReplaceAction:
		if err := checkCredentialsNoProxy(st.Credentials, body.Credentials); err != nil {
			return err
		}
	case *tokenSetCredentialsAction:
		if err := checkCredentialsNoProxy(st.Credentials, addedCredentials(st, body.ID, body.Credentials)); err != nil {
			return err
		}
	case *jwtTrustPutAction:
		if err := checkCredentialsNoProxy(st.Credentials, body.Credentials); err != nil {
			return err
		}
	}
	if err := checkNamesOnce([]store.Token{{AgentID: agent, Credentials: listed}}, st.Credentials, addedCredentials(st, had, listed)...); err != nil {
		return err
	}
	if add, ok := a.body.(*passkeyAddAction); ok && len(add.Offer) > 0 && len(add.UnwrapKey) == 0 && !h.o.PasskeyOffers {
		return offersOff()
	}
	if rules, ok := a.body.(*credentialSetRulesAction); ok {
		cred, err := setRules(h.o.Store.Snapshot(), rules)
		if err != nil {
			return err
		}
		if len(cred.Fields) > 0 && h.o.Vault.State() == vault.Unlocked {
			return h.checkFieldsSecret(cred)
		}
		return nil
	}
	if env, ok := a.body.(*credentialSetEnvAction); ok {
		_, err := setEnv(h.o.Store.Snapshot(), env)
		return err
	}
	if put, ok := a.body.(*credentialPutAction); ok {
		return checkNamesOnce(st.Tokens, putCredentials(st.Credentials, put.credential()), put.ID)
	}
	if add, ok := a.body.(*credentialAddAction); ok {
		_, err := h.checkAdd(h.o.Store.Snapshot(), add)
		return err
	}
	if many, ok := a.body.(*credentialAddManyAction); ok {
		_, err := h.checkAddMany(h.o.Store.Snapshot(), many)
		return err
	}
	if rep, ok := a.body.(*credentialReplaceAction); ok {
		_, _, err := h.checkReplace(h.o.Store.Snapshot(), rep)
		return err
	}
	if gen, ok := a.body.(*sshKeyGenerateAction); ok {
		return h.checkSSHKeyGenerate(h.o.Store.Snapshot(), gen)
	}
	if put, ok := a.body.(*sshTargetPutAction); ok {
		return h.checkSSHTargetPutAction(h.o.Store.Snapshot(), put)
	}
	if del, ok := a.body.(*sshTargetDeleteAction); ok {
		return checkSSHTargetDelete(h.o.Store.Snapshot(), del.ID)
	}
	return h.checkIntakeAllowed(a)
}

// checkIntakeAllowed refuses an intake kind, and a put_many naming an intake,
// without an intake box, and a put_many whose intake is not uploaded, at the
// challenge already so no tap is spent on it.
func (h *Handler) checkIntakeAllowed(a parsedAction) error {
	pm, isPutMany := a.body.(*credentialPutManyAction)
	named := isPutMany && pm.Intake != nil
	if (a.kind == KindIntakeOpen || a.kind == KindIntakeCancel || named) && h.o.Intakes == nil {
		return intakesOff()
	}
	if named {
		return intakeError(h.o.Intakes.Sealable(pm.Intake.ID))
	}
	return nil
}

func passkeyIDString(id []byte) string {
	return base64.RawURLEncoding.EncodeToString(id)
}
