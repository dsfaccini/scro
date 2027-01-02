package admin

import (
	"bytes"
	"crypto/ecdh"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/audit"
	"github.com/dsfaccini/scro/proxy/internal/azure"
	"github.com/dsfaccini/scro/proxy/internal/cloudflare"
	"github.com/dsfaccini/scro/proxy/internal/fly"
	"github.com/dsfaccini/scro/proxy/internal/gcp"
	"github.com/dsfaccini/scro/proxy/internal/intake"
	"github.com/dsfaccini/scro/proxy/internal/keybox"
	"github.com/dsfaccini/scro/proxy/internal/llm"
	"github.com/dsfaccini/scro/proxy/internal/mcp"
	"github.com/dsfaccini/scro/proxy/internal/oauthcache"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/sigv4"
	"github.com/dsfaccini/scro/proxy/internal/slack"
	"github.com/dsfaccini/scro/proxy/internal/ssbroker"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
	"github.com/dsfaccini/scro/proxy/internal/workspace"
)

// Action kinds (docs/formats.md, "Actions and challenges").
const (
	KindVaultSetup  = "vault.setup"
	KindVaultUnlock = "vault.unlock"
	KindVaultExtend = "vault.extend"
	KindVaultLock   = "vault.lock"
	// KindVaultRead changes nothing: its tap sets the read cookie of the
	// browser that sends it, as every tap does (C302).
	KindVaultRead = "vault.read"
	// KindCAReplace replaces the proxy CA with a newly generated ECDSA P-384
	// CA and clears the leaf cache without restarting the proxy process.
	KindCAReplace        = "ca.replace"
	KindCredentialPut    = "credential.put"
	KindCredentialDelete = "credential.delete"
	// KindCredentialPutMany stores several credentials with one assertion
	// (docs/design/credential-sets.md, section 3).
	KindCredentialPutMany = "credential.put_many"
	KindTokenMint         = "token.mint"
	KindTokenRevoke       = "token.revoke"
	KindTokenRenew        = "token.renew"
	// KindTokenReplace mints a token and revokes a stored one with one
	// assertion: "Mint again like this" with the revoke (C176).
	KindTokenReplace = "token.replace"
	// KindTokenSetCredentials changes a stored token's credential list (D135).
	KindTokenSetCredentials = "token.set_credentials"
	// KindCredentialSetFolder moves credentials into a folder or out of one,
	// KindTokenSetLabel changes a token's label and KindTokenSetCIDRs its
	// source CIDRs (docs/design/import-and-mint.md §3, §4).
	KindCredentialSetFolder = "credential.set_folder"
	KindTokenSetLabel       = "token.set_label"
	KindTokenSetCIDRs       = "token.set_cidrs"
	// KindTokenSetAlerts changes a token's expiry alerts (C179).
	KindTokenSetAlerts = "token.set_alerts"
	// KindTokenSetCanaryPolicy sets a token's opt-in breach-canary response policy.
	KindTokenSetCanaryPolicy = "token.set_canary_policy"
	// KindCanaryAckIncident acknowledges a redacted security incident.
	KindCanaryAckIncident = "canary.ack_incident"
	// KindCanaryRotateRemote advances a token's canary generation and retires stale decoys.
	KindCanaryRotateRemote = "canary.rotate_remote"
	// KindCredentialSetLabel changes a credential's display label, which is
	// not part of its record (C149).
	KindCredentialSetLabel = "credential.set_label"
	// KindCredentialSetRules replaces a stored credential's allow rules, deny
	// rules and injections and keeps its sealed secret (C205).
	KindCredentialSetRules = "credential.set_rules"
	// KindCredentialSetEnv replaces a stored credential's placeholder names
	// and keeps its sealed secret (C209).
	KindCredentialSetEnv = "credential.set_env"
	// KindCredentialSetTokens gives a stored credential to some capability
	// tokens and takes it from others, with one tap.
	KindCredentialSetTokens = "credential.set_tokens"
	// KindCredentialAdd stores a new credential from a secret sealed to the
	// seal key and adds it to the tokens it names, with one tap (C219).
	KindCredentialAdd = "credential.add"
	// KindCredentialAddMany stores every credential of a batch offer with one
	// assertion, or none of them (C-batch-key-add).
	KindCredentialAddMany = "credential.add_many"
	// KindCredentialReplace replaces a stored credential's secret in place from
	// a secret sealed to the seal key, keeping its id, rules, placeholder names,
	// tokens and policies.
	KindCredentialReplace = "credential.replace"
	KindPasskeyAdd        = "passkey.add"
	KindPasskeyRemove     = "passkey.remove"
	KindRecoveryEnable    = store.KindRecoveryEnable
	KindRecoveryDisable   = store.KindRecoveryDisable
	// KindIntakeOpen opens the intake for the page's one-time HPKE public
	// key, and KindIntakeCancel closes it (docs/intake.md §1).
	KindIntakeOpen   = "intake.open"
	KindIntakeCancel = "intake.cancel"
	// KindSecurityCancel cancels a pending security change and
	// KindSecurityFinish finishes one (C289). KindSecurityStart is the audit
	// record of a passkey.add or passkey.remove that became one; no action
	// has that kind.
	KindSecurityCancel = "security.cancel"
	KindSecurityFinish = "security.finish"
	KindSecurityStart  = "security.start"
	// KindJWTTrustPut and KindJWTTrustRemove manage passkey-signed inbound JWT
	// trusts (docs/design/jwt-trust.md §1). Both require an unlocks passkey.
	KindJWTTrustPut    = "jwt_trust.put"
	KindJWTTrustRemove = "jwt_trust.remove"
	// KindPGTargetPut and KindPGTargetRemove manage passkey-signed PostgreSQL
	// operation targets (pg.target.v1). Both require an unlocks passkey.
	KindPGTargetPut    = "pg_target.put"
	KindPGTargetRemove = "pg_target.remove"
	// KindSSHKeyGenerate makes an SSH key inside the vault; KindSSHTargetPut
	// and KindSSHTargetDelete manage SSH targets (ssh.target.v1). Each
	// requires an unlocks passkey (docs/design/ssh-keys.md).
	KindSSHKeyGenerate  = "ssh_key.generate"
	KindSSHTargetPut    = "ssh_target.put"
	KindSSHTargetDelete = "ssh_target.delete"
	// KindBlockLift lifts a block before its end; it needs an unlocks passkey.
	KindBlockLift = audit.KindBlockLift
)

// limits are the configured caps an action is checked against.
type limits struct {
	maxWindowS   int64
	maxTokenTTLS int64
}

const (
	prfSaltSize        = 32
	wrappedVaultKeyLen = 12 + vault.KeySize + 16
	maxCredentialIDLen = 1023
	maxNameLen         = 64
	recordMACLen       = 32
)

var (
	credentialIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	agentIDPattern      = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	tokenIDPattern      = regexp.MustCompile(`^[A-Za-z0-9_-]{11}$`)
	tokenStampPattern   = regexp.MustCompile(`^[0-9a-f]{32}$`)
	sha256HexPattern    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	httpTokenPattern    = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}$")
	basicUserPattern    = regexp.MustCompile(`^[!-9;-~]{1,64}$`) // printable ASCII without ':'
)

// kindField is the "kind" member every action carries.
type kindField struct {
	Kind string `json:"kind"`
}

type setupAction struct {
	kindField
	CredentialID webauthn.Base64URL `json:"credential_id"`
	Name         string             `json:"name"`
	PublicKey    webauthn.Base64URL `json:"public_key"`
	Alg          int                `json:"alg"`
	// PRFSalt and WrappedVaultKey are required: the first passkey unlocks
	// (C2). They omit when empty only so that an action without them reaches
	// check, which names why it is refused.
	PRFSalt         webauthn.Base64URL `json:"prf_salt,omitempty"`
	WrappedVaultKey webauthn.Base64URL `json:"wrapped_vault_key,omitempty"`
	VaultCheck      webauthn.Base64URL `json:"vault_check"`

	// Optional R21 atomic setup fields (required when R21 device confirmation is enabled, §3.1).
	SetupAuthDigest string `json:"setup_auth_digest,omitempty"`
	DeviceID        string `json:"device_id,omitempty"`
	DeviceKeyAlg    string `json:"device_key_alg,omitempty"`
	DevicePublicKey string `json:"device_public_key,omitempty"`
	DeviceKind      string `json:"device_kind,omitempty"`
}

type unlockAction struct {
	kindField
	DurationS int64 `json:"duration_s"`
}

// extendAction sets the open window to end duration_s from now.
type extendAction struct {
	kindField
	DurationS int64 `json:"duration_s"`
}

type lockAction struct {
	kindField
}

type readAction struct {
	kindField
}

type caReplaceAction struct {
	kindField
}

// credentialFields are the members credential.put and each credential.put_many
// item share.
type credentialFields struct {
	ID               string            `json:"id"`
	CiphertextSHA256 string            `json:"ciphertext_sha256"`
	Allow            []allowlist.Rule  `json:"allow"`
	Ask              []allowlist.Rule  `json:"ask,omitempty"`
	Deny             []allowlist.Rule  `json:"deny"`
	Inject           []store.Injection `json:"inject"`
	// Gate is the gate the credential carries, from its preset (C4); "" for none.
	Gate string `json:"gate"`
	// Group names a credential group (D106); "" for none.
	Group string `json:"group"`
	// Env are the credential's placeholder names, sorted; [] for none (D160).
	Env []string `json:"env"`
	// Placeholder is the credential's placeholder and Folder its folder;
	// each is absent for none, so the canonical action of a put without
	// them stays.
	Placeholder string `json:"placeholder,omitempty"`
	Folder      string `json:"folder,omitempty"`
	// Fields are the named fields of a credential with several values, absent
	// for one with a single secret.
	Fields      []store.Field      `json:"fields,omitempty"`
	MCPOAuth    *store.MCPOAuth    `json:"mcp_oauth,omitempty"`
	PGPrincipal *store.PGPrincipal `json:"pg_principal,omitempty"`
	// SSH is the public half of an SSH key. Only credential.add and
	// ssh_key.generate set it: a put has no member for it.
	SSH *store.SSHKeyMeta `json:"-"`
}

// credential is the store.Credential record f describes, without its
// ciphertext, label, updated_at or MAC: every field state checks read.
func (f credentialFields) credential() store.Credential {
	return store.Credential{
		ID:          f.ID,
		Allow:       f.Allow,
		Ask:         f.Ask,
		Deny:        f.Deny,
		Inject:      f.Inject,
		Gate:        f.Gate,
		Group:       f.Group,
		Env:         f.Env,
		Placeholder: f.Placeholder,
		Folder:      f.Folder,
		Fields:      f.Fields,
		MCPOAuth:    f.MCPOAuth,
		PGPrincipal: f.PGPrincipal,
		SSH:         f.SSH,
	}
}

// newCredentialFields are the members a put of a new credential may add to
// its record, and a put that replaces one never carries.
type newCredentialFields struct {
	// Label is the new credential's display label, absent for none (C149).
	// It is not part of the record: a put that replaces keeps the stored
	// label, which only credential.set_label changes.
	Label string `json:"label,omitempty"`
}

// checkNew refuses a label on a put that replaces, and one ValidateLabel refuses.
func (f newCredentialFields) checkNew(replaces bool) error {
	if replaces && f.Label != "" {
		return errors.New("a put that replaces a credential keeps its label; change the label with credential.set_label")
	}
	return store.ValidateLabel(f.Label)
}

type credentialPutAction struct {
	kindField
	credentialFields
	newCredentialFields
	// Replaces is true when the put stores over the credential with its id,
	// which must be stored, and absent when the id must be new: neither
	// stored nor retired (C149). The person signs which it is.
	Replaces bool `json:"replaces,omitempty"`
}

// maxPutManyItems bounds credential.put_many's credentials.
const maxPutManyItems = 32

type credentialPutManyAction struct {
	kindField
	// Credentials are sorted by id, ids unique.
	Credentials []putManyItem `json:"credentials"`
	// Intake names the intake this import seals and which of its entries
	// each credential holds (docs/intake.md §4); absent when the import is
	// not from an intake, so every other put_many keeps its canonical action.
	Intake *putManyIntake `json:"intake,omitempty"`
}

// putManyIntake is credential.put_many's intake member.
type putManyIntake struct {
	ID webauthn.Base64URL `json:"id"`
	// Entries are sorted by index, each index once.
	Entries []intakeSeal `json:"entries"`
}

// intakeSeal maps one uploaded entry to the credential it becomes and the
// placeholder name, one of that credential's env, its value answers to.
type intakeSeal struct {
	CredentialID string `json:"credential_id"`
	Index        int    `json:"index"`
	EnvName      string `json:"env_name"`
}

type putManyItem struct {
	credentialFields
	newCredentialFields
	// Replaces is true when the item overwrites the stored credential with its
	// id and false when the id must be new, neither stored nor retired
	// (C149): the person signs which it is.
	Replaces bool `json:"replaces"`
}

type credentialDeleteAction struct {
	kindField
	ID string `json:"id"`
}

type tokenMintAction struct {
	kindField
	AgentID     string   `json:"agent_id"`
	Credentials []string `json:"credentials"`
	TTLS        int64    `json:"ttl_s"`
	SourceCIDRs []string `json:"source_cidrs"`
	// BindFirstUse, with source_cidrs [], mints a token that binds to the
	// address of its first use (C159). Absent when false, so the canonical
	// action of a mint that names its CIDRs stays.
	BindFirstUse bool `json:"bind_first_use,omitempty"`
	// Label is absent for none, so the canonical action of a mint without
	// one stays.
	Label string `json:"label,omitempty"`
	// Alerts are the token's expiry alerts, absent for none, so the
	// canonical action of a mint without them stays (C179).
	Alerts []int64 `json:"alerts_s,omitempty"`
	// Offer, PublicKey, KeyTier and SecretSHA256 enroll a key-bound machine
	// token (1-tap machine offer). Absent for plain tokens so their canonical
	// actions and test vectors stay unchanged.
	Offer        webauthn.Base64URL `json:"offer,omitempty"`
	PublicKey    webauthn.Base64URL `json:"public_key,omitempty"`
	KeyTier      string             `json:"key_tier,omitempty"`
	SecretSHA256 webauthn.Base64URL `json:"secret_sha256,omitempty"`
}

type tokenRevokeAction struct {
	kindField
	ID string `json:"id"`
}

// tokenReplaceAction is token.mint's members and revokes, the id of the
// stored token the same change revokes (C176).
type tokenReplaceAction struct {
	tokenMintAction
	Revokes string `json:"revokes"`
}

type tokenRenewAction struct {
	kindField
	ID   string `json:"id"`
	TTLS int64  `json:"ttl_s"`
}

type tokenSetCredentialsAction struct {
	kindField
	ID string `json:"id"`
	// Credentials replace the token's credential list, in the given order.
	Credentials []string `json:"credentials"`
	// Request is the credential request id this change answers, omitted when
	// not from a request (docs/design/credential-prompts.md §5.3).
	Request webauthn.Base64URL `json:"request,omitempty"`
	// Stamp is the token stamp the page read before it built the list, with
	// Request alone: the list replaces the stored one, so a token that changed
	// since is refused.
	Stamp string `json:"stamp,omitempty"`
}

// credentialSetFolderAction moves the credentials ids names into folder; ""
// moves them out of every folder.
type credentialSetFolderAction struct {
	kindField
	// IDs are sorted, unique.
	IDs    []string `json:"ids"`
	Folder string   `json:"folder"`
}

type tokenSetLabelAction struct {
	kindField
	ID    string `json:"id"`
	Label string `json:"label"`
}

// credentialSetLabelAction sets a stored credential's display label; ""
// clears it.
type credentialSetLabelAction struct {
	kindField
	ID    string `json:"id"`
	Label string `json:"label"`
}

// credentialSetRulesAction replaces a stored credential's allow rules, deny
// rules and injections; the rest of its record stays (C205), but for a gate
// it adds to a credential stored with none (C366).
type credentialSetRulesAction struct {
	kindField
	ID     string            `json:"id"`
	Allow  []allowlist.Rule  `json:"allow"`
	Ask    []allowlist.Rule  `json:"ask,omitempty"`
	Deny   []allowlist.Rule  `json:"deny"`
	Inject []store.Injection `json:"inject"`
	// Gate is the gate the change adds to a credential stored with none,
	// and Group the credential group the gate puts it in; each is absent
	// for none, so a set_rules that adds no gate keeps its canonical action.
	Gate  string `json:"gate,omitempty"`
	Group string `json:"group,omitempty"`
}

// credentialSetEnvAction replaces a stored credential's placeholder names;
// [] clears them. The rest of its record stays (C209).
type credentialSetEnvAction struct {
	kindField
	ID  string   `json:"id"`
	Env []string `json:"env"`
}

// credentialSetTokensAction gives a stored credential to the tokens in Add
// and takes it from those in Remove, all of them or none.
type credentialSetTokensAction struct {
	kindField
	ID string `json:"id"`
	// Add and Remove are each sorted by token id, ids unique, and absent for
	// none.
	Add    []readToken `json:"add,omitempty"`
	Remove []readToken `json:"remove,omitempty"`
}

// readToken names a stored token as the person read it: Stamp is the token
// stamp GET /v1/tokens served, so the change fails once the token is not what
// they read.
type readToken struct {
	ID    string `json:"id"`
	Stamp string `json:"stamp"`
}

// tokenSetAlertsAction replaces a stored token's expiry alerts; [] clears
// them (C179).
type tokenSetAlertsAction struct {
	kindField
	ID     string  `json:"id"`
	Alerts []int64 `json:"alerts_s"`
}

type tokenSetCanaryPolicyAction struct {
	kindField
	ID           string `json:"id"`
	CanaryPolicy string `json:"canary_policy"`
}

type canaryAckIncidentAction struct {
	kindField
	IncidentID string `json:"incident_id"`
}

type canaryRotateRemoteAction struct {
	kindField
	ID string `json:"id"`
}

type tokenSetCIDRsAction struct {
	kindField
	ID string `json:"id"`
	// SourceCIDRs replace the token's source CIDRs, under mint's checks.
	SourceCIDRs []string `json:"source_cidrs"`
	// BindFirstUse, with source_cidrs [], makes the token wait for its next
	// first use, which binds it again (C159).
	BindFirstUse bool `json:"bind_first_use,omitempty"`
}

type passkeyAddAction struct {
	kindField
	CredentialID webauthn.Base64URL `json:"credential_id"`
	Name         string             `json:"name"`
	PublicKey    webauthn.Base64URL `json:"public_key"`
	Alg          int                `json:"alg"`
	// PRFSalt and WrappedVaultKey are both present for a passkey that unlocks
	// and both absent for one that approves only (C2).
	PRFSalt         webauthn.Base64URL `json:"prf_salt,omitempty"`
	WrappedVaultKey webauthn.Base64URL `json:"wrapped_vault_key,omitempty"`
	// UnwrapKey is the scro app's key-agreement point, 65 bytes, present only
	// with Offer: the app passkey unlocks, and WrappedVaultKey is the vault
	// key sealed to UnwrapKey (docs/formats.md, "Vault crypto").
	UnwrapKey webauthn.Base64URL `json:"unwrap_key,omitempty"`
	// Offer is the id of the passkey offer whose passkey this adds; absent
	// when the add carries its own registration and possession, so the
	// canonical action of every other passkey.add stays (docs/formats.md).
	Offer webauthn.Base64URL `json:"offer,omitempty"`
}

type passkeyRemoveAction struct {
	kindField
	CredentialID webauthn.Base64URL `json:"credential_id"`
}

type recoveryRoleAction struct{ passkeyRemoveAction }

type intakeOpenAction struct {
	kindField
	// PublicKey is the page's one-time HPKE public key: an uncompressed P-256 point.
	PublicKey webauthn.Base64URL `json:"public_key"`
}

type intakeCancelAction struct {
	kindField
	IntakeID webauthn.Base64URL `json:"intake_id"`
}

// securityChangeAction is security.cancel and security.finish: the pending
// security change's id.
type securityChangeAction struct {
	kindField
	ID webauthn.Base64URL `json:"id"`
}

// actionBody is a typed action. check validates what can be validated without
// state.
type actionBody interface {
	check(l limits) error
}

var actionKinds = map[string]func() actionBody{
	KindVaultSetup:               func() actionBody { return &setupAction{} },
	KindVaultUnlock:              func() actionBody { return &unlockAction{} },
	KindVaultExtend:              func() actionBody { return &extendAction{} },
	KindVaultLock:                func() actionBody { return &lockAction{} },
	KindVaultRead:                func() actionBody { return &readAction{} },
	KindCAReplace:                func() actionBody { return &caReplaceAction{} },
	KindCredentialPut:            func() actionBody { return &credentialPutAction{} },
	KindCredentialDelete:         func() actionBody { return &credentialDeleteAction{} },
	KindCredentialPutMany:        func() actionBody { return &credentialPutManyAction{} },
	KindTokenMint:                func() actionBody { return &tokenMintAction{} },
	KindTokenRevoke:              func() actionBody { return &tokenRevokeAction{} },
	KindTokenRenew:               func() actionBody { return &tokenRenewAction{} },
	KindTokenReplace:             func() actionBody { return &tokenReplaceAction{} },
	KindTokenSetCredentials:      func() actionBody { return &tokenSetCredentialsAction{} },
	KindCredentialSetFolder:      func() actionBody { return &credentialSetFolderAction{} },
	KindTokenSetLabel:            func() actionBody { return &tokenSetLabelAction{} },
	KindTokenSetCIDRs:            func() actionBody { return &tokenSetCIDRsAction{} },
	KindTokenSetAlerts:           func() actionBody { return &tokenSetAlertsAction{} },
	KindTokenSetCanaryPolicy:     func() actionBody { return &tokenSetCanaryPolicyAction{} },
	KindCanaryAckIncident:        func() actionBody { return &canaryAckIncidentAction{} },
	KindCanaryRotateRemote:       func() actionBody { return &canaryRotateRemoteAction{} },
	KindCredentialSetLabel:       func() actionBody { return &credentialSetLabelAction{} },
	KindCredentialSetRules:       func() actionBody { return &credentialSetRulesAction{} },
	KindCredentialSetEnv:         func() actionBody { return &credentialSetEnvAction{} },
	KindCredentialSetTokens:      func() actionBody { return &credentialSetTokensAction{} },
	KindCredentialAdd:            func() actionBody { return &credentialAddAction{} },
	KindCredentialAddMany:        func() actionBody { return &credentialAddManyAction{} },
	KindCredentialReplace:        func() actionBody { return &credentialReplaceAction{} },
	KindPasskeyAdd:               func() actionBody { return &passkeyAddAction{} },
	KindPasskeyRemove:            func() actionBody { return &passkeyRemoveAction{} },
	KindRecoveryEnable:           func() actionBody { return &recoveryRoleAction{} },
	KindRecoveryDisable:          func() actionBody { return &recoveryRoleAction{} },
	KindIntakeOpen:               func() actionBody { return &intakeOpenAction{} },
	KindIntakeCancel:             func() actionBody { return &intakeCancelAction{} },
	KindSecurityCancel:           func() actionBody { return &securityChangeAction{} },
	KindSecurityFinish:           func() actionBody { return &securityChangeAction{} },
	KindJWTTrustPut:              func() actionBody { return &jwtTrustPutAction{} },
	KindJWTTrustRemove:           func() actionBody { return &jwtTrustRemoveAction{} },
	KindPGTargetPut:              func() actionBody { return &pgTargetPutAction{} },
	KindPGTargetRemove:           func() actionBody { return &pgTargetRemoveAction{} },
	KindSSHKeyGenerate:           func() actionBody { return &sshKeyGenerateAction{} },
	KindSSHTargetPut:             func() actionBody { return &sshTargetPutAction{} },
	KindSSHTargetDelete:          func() actionBody { return &sshTargetDeleteAction{} },
	KindBlockLift:                func() actionBody { return &blockLiftAction{} },
	KindDeviceEnrollInitialStart: func() actionBody { return &deviceEnrollInitialStartAction{} },
	KindDeviceEnrollStart:        func() actionBody { return &deviceEnrollStartAction{} },
	KindDeviceAttemptRefresh:     func() actionBody { return &deviceAttemptRefreshAction{} },
	KindDeviceEnrollConfirm:      func() actionBody { return &deviceEnrollConfirmAction{} },
	KindDeviceEnrollRecover:      func() actionBody { return &deviceEnrollRecoverAction{} },
	KindDeviceReviewRead:         func() actionBody { return &deviceReviewReadAction{} },
	KindDeviceEnrollStop:         func() actionBody { return &deviceEnrollStopAction{} },
	KindDeviceForget:             func() actionBody { return &deviceForgetAction{} },
	KindSessionEndAll:            func() actionBody { return &sessionEndAllAction{} },
	KindDeviceUIKeyRebind:        func() actionBody { return &deviceUIKeyRebindAction{} },
	KindVaultResetEnroll:         func() actionBody { return &vaultResetEnrollAction{} },
}

// parsedAction is an action as the proxy process will apply it: the canonical bytes
// the challenge is computed from, and the typed body decoded from those bytes.
type parsedAction struct {
	kind      string
	canonical []byte
	body      actionBody
}

// parseAction canonicalizes raw, decodes it into the typed body for its kind,
// and requires that re-encoding the typed body gives the same canonical bytes.
// So every member the person signed is a member the proxy process applies, by exact
// name: no unknown, missing, case-folded or duplicate member slips through.
func parseAction(raw json.RawMessage, l limits) (parsedAction, error) {
	if len(raw) == 0 {
		return parsedAction{}, badRequest("request has no action")
	}
	canonical, err := webauthn.CanonicalAction(raw)
	if err != nil {
		return parsedAction{}, badRequest("action is not canonicalizable JSON")
	}
	var head kindField
	if err := json.Unmarshal(canonical, &head); err != nil {
		return parsedAction{}, badRequest("action has no kind")
	}
	newBody, ok := actionKinds[head.Kind]
	if !ok {
		return parsedAction{}, badRequest("unknown action kind")
	}
	body := newBody()
	dec := json.NewDecoder(bytes.NewReader(canonical))
	dec.DisallowUnknownFields()
	if err := dec.Decode(body); err != nil {
		return parsedAction{}, badRequest("action members do not match its kind")
	}
	if _, err := dec.Token(); err != io.EOF {
		return parsedAction{}, badRequest("action has trailing data")
	}
	again, err := json.Marshal(body)
	if err != nil {
		return parsedAction{}, err
	}
	reCanonical, err := webauthn.CanonicalAction(again)
	if err != nil || !bytes.Equal(reCanonical, canonical) {
		return parsedAction{}, badRequest("action must carry exactly the members of its kind (docs/formats.md)")
	}
	if err := body.check(l); err != nil {
		return parsedAction{}, badRequest(err.Error())
	}
	return parsedAction{kind: head.Kind, canonical: canonical, body: body}, nil
}

func (a *setupAction) check(limits) error {
	if len(a.PRFSalt) == 0 || len(a.WrappedVaultKey) == 0 {
		return errors.New("the first passkey must unlock the vault: vault.setup needs prf_salt and wrapped_vault_key")
	}
	return checkPasskeyFields(a.CredentialID, a.Name, a.PublicKey, a.Alg, a.PRFSalt, a.WrappedVaultKey,
		func() error {
			if vault.CheckWellFormed(a.VaultCheck) != nil {
				return errors.New("vault_check is malformed")
			}
			return nil
		})
}

func (a *passkeyAddAction) check(limits) error {
	if len(a.UnwrapKey) > 0 {
		if len(a.Offer) == 0 {
			return errors.New("unwrap_key comes only with offer: a scro app passkey joins through a passkey offer")
		}
		if err := checkUnwrapKey(a.UnwrapKey); err != nil {
			return err
		}
		if len(a.PRFSalt) > 0 || len(a.WrappedVaultKey) != sealedVaultKeyLen {
			return errors.New("a scro app passkey carries no prf_salt and a wrapped_vault_key of 113 bytes, the vault key sealed to its unwrap_key")
		}
		if len(a.Offer) != webauthn.OfferIDSize {
			return errors.New("offer must be a 16-byte passkey offer id")
		}
		return checkPasskeyFields(a.CredentialID, a.Name, a.PublicKey, a.Alg, nil, nil, nil)
	}
	if len(a.Offer) > 0 {
		if len(a.Offer) != webauthn.OfferIDSize {
			return errors.New("offer must be a 16-byte passkey offer id")
		}
		if len(a.PRFSalt) > 0 || len(a.WrappedVaultKey) > 0 {
			return errors.New("a passkey from the testkit's offer approves only: a passkey.add with offer and no unwrap_key carries no prf_salt and no wrapped_vault_key")
		}
	}
	return checkPasskeyFields(a.CredentialID, a.Name, a.PublicKey, a.Alg, a.PRFSalt, a.WrappedVaultKey, nil)
}

// sealedVaultKeyLen is a scro app passkey's wrapped vault key: HPKE's enc,
// a 65-byte point, then the 32-byte vault key and its 16-byte tag.
const sealedVaultKeyLen = 65 + 32 + 16

// checkUnwrapKey accepts an uncompressed P-256 point on the curve.
func checkUnwrapKey(key []byte) error {
	if len(key) != 65 || key[0] != 4 {
		return errors.New("unwrap_key must be an uncompressed P-256 point, 65 bytes")
	}
	if _, err := ecdh.P256().NewPublicKey(key); err != nil {
		return errors.New("unwrap_key is not a point on P-256")
	}
	return nil
}

func checkPasskeyFields(id []byte, name string, publicKey []byte, alg int, salt, wrapped []byte, extra func() error) error {
	if len(id) == 0 || len(id) > maxCredentialIDLen {
		return errors.New("credential_id must be 1 to 1023 bytes")
	}
	if err := checkName(name); err != nil {
		return err
	}
	if webauthn.CheckPublicKey(publicKey, alg) != nil {
		return errors.New("public_key is not an SPKI key for alg (ES256 on P-256 or Ed25519)")
	}
	// Neither member: a passkey that approves only (C2).
	if len(salt) > 0 || len(wrapped) > 0 {
		if len(salt) != prfSaltSize {
			return errors.New("prf_salt must be 32 bytes, or absent with wrapped_vault_key for a passkey that approves only")
		}
		if len(wrapped) != wrappedVaultKeyLen {
			return errors.New("wrapped_vault_key must be 60 bytes, or absent with prf_salt for a passkey that approves only")
		}
	}
	if extra != nil {
		return extra()
	}
	return nil
}

func checkName(name string) error {
	if name == "" || len(name) > maxNameLen || !utf8.ValidString(name) {
		return errors.New("name must be 1 to 64 bytes of UTF-8")
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return errors.New("name must not contain control characters")
		}
	}
	return nil
}

// check bounds duration_s as an integer, before any conversion to time.Duration (D51).
func (a *unlockAction) check(l limits) error {
	if a.DurationS < 1 || a.DurationS > l.maxWindowS {
		return fmt.Errorf("duration_s must be from 1 to %d", l.maxWindowS)
	}
	return nil
}

// check bounds duration_s as unlock does: the new end is at most
// SCRO_PROXY_MAX_WINDOW from now.
func (a *extendAction) check(l limits) error {
	if a.DurationS < 1 || a.DurationS > l.maxWindowS {
		return fmt.Errorf("duration_s must be from 1 to %d", l.maxWindowS)
	}
	return nil
}

func (a *lockAction) check(limits) error { return nil }

func (a *readAction) check(limits) error { return nil }

func (a *caReplaceAction) check(limits) error { return nil }

func (a *credentialPutAction) check(limits) error {
	if err := a.credentialFields.check(); err != nil {
		return err
	}
	return a.checkNew(a.Replaces)
}

// check refuses an item on a host that carries a gate (D134), but a new
// credential with gate aws (C31, which amends C11 and partly supersedes
// D134), then checks each item as credential.put does. checkReplaces still
// refuses to replace a stored credential that carries a gate (D149).
func (a *credentialPutManyAction) check(limits) error {
	if len(a.Credentials) == 0 || len(a.Credentials) > maxPutManyItems {
		return fmt.Errorf("credentials must hold 1 to %d credentials", maxPutManyItems)
	}
	for i, c := range a.Credentials {
		host, gate, where := presetGates.gatedHost(slices.Concat(c.Allow, c.Ask))
		switch {
		case host != "" && gate != sigv4.Gate && gate != gcp.Gate:
			return fmt.Errorf("credentials[%d]: %s is %s; store it with credential.put, not credential.put_many (D134)", i, host, where)
		case host != "" && c.Replaces:
			return fmt.Errorf("credentials[%d]: %s is %s, and credential.put_many takes a credential with gate %s or %s only as a new one (C31); replace it with credential.put", i, host, where, sigv4.Gate, gcp.Gate)
		}
		if err := c.credentialFields.check(); err != nil {
			return fmt.Errorf("credentials[%d]: %w", i, err)
		}
		if err := c.checkNew(c.Replaces); err != nil {
			return fmt.Errorf("credentials[%d]: %w", i, err)
		}
		if i > 0 && a.Credentials[i-1].ID >= c.ID {
			return errors.New("credentials must be sorted by id, ids unique")
		}
		if c.Placeholder != "" && slices.ContainsFunc(a.Credentials[:i], func(o putManyItem) bool { return o.Placeholder == c.Placeholder }) {
			return fmt.Errorf("credentials[%d]: another credential of this action holds the same placeholder", i)
		}
	}
	if a.Intake != nil {
		return a.Intake.check(a.Credentials)
	}
	return nil
}

// check refuses an intake member that names a credential not in the items,
// an index twice or out of order, or an env_name not in its item's env
// (docs/intake.md §4). Whether the intake is uploaded is the box's to say.
func (in *putManyIntake) check(items []putManyItem) error {
	if len(in.ID) != intake.IDSize {
		return errors.New("intake: id must be a 16-byte intake id")
	}
	if len(in.Entries) == 0 || len(in.Entries) > intake.MaxEntries {
		return fmt.Errorf("intake: entries must hold 1 to %d entries", intake.MaxEntries)
	}
	for i, e := range in.Entries {
		if e.Index < 0 || e.Index >= intake.MaxEntries {
			return fmt.Errorf("intake.entries[%d]: index must be from 0 to %d", i, intake.MaxEntries-1)
		}
		if i > 0 && in.Entries[i-1].Index >= e.Index {
			return fmt.Errorf("intake.entries[%d]: entries must be sorted by index, each index once", i)
		}
		j := slices.IndexFunc(items, func(c putManyItem) bool { return c.ID == e.CredentialID })
		if j < 0 {
			return fmt.Errorf("intake.entries[%d]: credential_id names no credential of this action", i)
		}
		if !slices.Contains(items[j].Env, e.EnvName) {
			return fmt.Errorf("intake.entries[%d]: env_name is not one of credentials[%d]'s env", i, j)
		}
	}
	return nil
}

// check validates what credential.put and a credential.put_many item share.
func (a *credentialFields) check() error {
	if !credentialIDPattern.MatchString(a.ID) {
		return errors.New("id must be 1 to 64 of a-z, 0-9, '.', '_', '-', starting with a letter or digit")
	}
	if !sha256HexPattern.MatchString(a.CiphertextSHA256) {
		return errors.New("ciphertext_sha256 must be 64 lowercase hex digits")
	}
	if a.SSH != nil || a.Gate == store.SSHGate {
		if a.SSH == nil {
			return errors.New("an SSH key is stored with scro ssh key create or scro ssh key import, not with this action")
		}
		if a.Group != "" {
			return errors.New("an SSH key credential joins no group")
		}
		if a.Deny == nil || a.Inject == nil || a.Env == nil {
			return errors.New("an SSH key credential's deny, inject and env are empty lists")
		}
		if err := store.ValidateSSHCredential(a.credential()); err != nil {
			return err
		}
		return store.ValidateFolder(a.Folder)
	}
	if a.PGPrincipal != nil || a.Gate == "pg" {
		if a.Gate != "pg" || a.PGPrincipal == nil {
			return errors.New("pg_principal requires gate \"pg\" and gate \"pg\" requires pg_principal")
		}
		if a.PGPrincipal.DBUser == "" || (a.PGPrincipal.RoleKind != store.PGRoleRead && a.PGPrincipal.RoleKind != store.PGRoleExec) {
			return errors.New("pg_principal requires non-empty db_user and role_kind read or exec")
		}
		if len(a.Allow) != 0 || len(a.Ask) != 0 || len(a.Inject) != 0 || a.Deny == nil || len(a.Deny) != 0 {
			return errors.New("pg_principal credential must have empty allow, ask, deny, and inject lists")
		}
	} else if err := checkRules(a.Allow, a.Ask, a.Deny, a.Inject, a.Gate); err != nil {
		return err
	}
	if a.Group != "" && !credentialIDPattern.MatchString(a.Group) {
		return errors.New("group must be empty or 1 to 64 of a-z, 0-9, '.', '_', '-', starting with a letter or digit")
	}
	if a.Group != "" && a.Gate == "" {
		return errors.New("a credential in a group needs a gate")
	}
	if a.Env == nil {
		return errors.New("env must be a list")
	}
	if err := store.ValidatePlaceholder(a.Placeholder); err != nil {
		return err
	}
	if err := presets.CheckPlaceholderFormatEligibility(store.CredentialPlaceholderFormat(a.credential()), a.Gate, a.Allow, a.Ask, a.Deny, a.Inject, a.Fields); err != nil {
		return err
	}
	if err := store.ValidateFolder(a.Folder); err != nil {
		return err
	}
	if err := store.ValidateMCPOAuth(a.MCPOAuth); err != nil {
		return err
	}
	if err := checkMCPOAuthBinding(a.Inject, a.Gate, a.MCPOAuth); err != nil {
		return err
	}
	if err := store.ValidateFields(a.credential()); err != nil {
		return err
	}
	if err := store.ValidatePlacementBounds(a.credential()); err != nil {
		return err
	}
	return checkEnv(a.Env)
}

// checkEnv checks the placeholder names an action gives a credential, at the
// challenge and again at the action (presets.CheckEnv).
func checkEnv(env []string) error { return presets.CheckEnv(env) }

// checkRules checks a credential's allow rules, deny rules and injections
// against the gate it carries: at credential.put, each credential.put_many
// item and credential.set_rules (C205).
func checkRules(allow, ask, deny []allowlist.Rule, inject []store.Injection, gate string) error {
	if len(allow) == 0 && len(ask) == 0 {
		return errors.New("allow must name at least one rule")
	}
	if err := allowlist.ValidateRules(allow); err != nil {
		return fmt.Errorf("allow: %w", err)
	}
	if err := allowlist.ValidateRules(ask); err != nil {
		return fmt.Errorf("ask: %w", err)
	}
	if deny == nil {
		return errors.New("deny must be a list")
	}
	if err := allowlist.ValidateRules(deny); err != nil {
		return fmt.Errorf("deny: %w", err)
	}
	covered := slices.Concat(allow, ask)
	if err := checkNoProxyHosts(allow, ask, deny, inject); err != nil {
		return err
	}
	if err := presetGates.check(covered, gate); err != nil {
		return err
	}
	if err := checkLlmGate(covered, gate); err != nil {
		return err
	}
	if err := checkReservedBuckets(covered); err != nil {
		return err
	}
	if err := checkInjections(covered, inject); err != nil {
		return err
	}
	if err := checkSigV4(inject, gate); err != nil {
		return err
	}
	if err := checkMCP(inject, gate); err != nil {
		return err
	}
	if err := checkSSBroker(slices.Concat(covered, deny), inject, gate); err != nil {
		return err
	}
	if err := checkGoogle(inject, gate); err != nil {
		return err
	}
	return checkAzure(inject, gate)
}

// checkMCP checks that a credential carrying Gate: "mcp" uses only bearer,
// header, basic, token, or mcp_oauth injections.
func checkMCP(inject []store.Injection, gate string) error {
	if gate != mcp.Gate {
		for i, inj := range inject {
			if inj.Scheme == store.SchemeMCPOAuth {
				return fmt.Errorf("inject %d: mcp_oauth requires gate %s", i, mcp.Gate)
			}
		}
		return nil
	}
	for i, inj := range inject {
		if inj.Scheme != store.SchemeMCPOAuth && !mcp.IsAllowedScheme(string(inj.Scheme)) {
			return fmt.Errorf("inject %d: gate %s supports bearer, header, basic, token and mcp_oauth injections only, not %s", i, mcp.Gate, inj.Scheme)
		}
	}
	return nil
}

// checkSSBroker checks that a credential carrying the gate ssbroker names one
// host in its rules, in the shape of a broker's admin host, covers only the
// broker's admin routes, and sends its key as a bearer token.
func checkSSBroker(rules []allowlist.Rule, inject []store.Injection, gate string) error {
	if gate != ssbroker.Gate {
		return nil
	}
	host := rules[0].Host
	if !ssbroker.ValidHost(host) {
		return fmt.Errorf("gate %s takes a broker's admin host as a lowercase DNS name with no port, such as broker-admin.example.com", ssbroker.Gate)
	}
	for _, r := range rules {
		if r.Host != host {
			return fmt.Errorf("gate %s takes one host per credential, not %s and %s", ssbroker.Gate, host, r.Host)
		}
		if !strings.HasPrefix(r.Path, ssbroker.AdminPrefix) {
			return fmt.Errorf("gate %s covers paths under %s only, not %s", ssbroker.Gate, ssbroker.AdminPrefix, r.Path)
		}
	}
	for i, inj := range inject {
		if inj.Scheme != store.SchemeBearer {
			return fmt.Errorf("inject %d: gate %s supports a bearer injection only, not %s", i, ssbroker.Gate, inj.Scheme)
		}
	}
	return nil
}

func checkMCPOAuthBinding(inject []store.Injection, gate string, oauth *store.MCPOAuth) error {
	hasOAuth := slices.ContainsFunc(inject, func(i store.Injection) bool { return i.Scheme == store.SchemeMCPOAuth })
	if !hasOAuth {
		if oauth != nil {
			return errors.New("mcp_oauth metadata requires an mcp_oauth injection")
		}
		return nil
	}
	if gate != mcp.Gate {
		return fmt.Errorf("mcp_oauth requires gate %s", mcp.Gate)
	}
	if oauth == nil {
		return errors.New("mcp_oauth injection requires mcp_oauth binding metadata")
	}
	for i, inj := range inject {
		if inj.Scheme != store.SchemeMCPOAuth {
			return fmt.Errorf("inject %d: every injection of an mcp_oauth credential must use mcp_oauth", i)
		}
	}
	return nil
}

// gateRules are what a credential's gate is checked against (C4): hosts maps
// the canonical host:port of every host a preset with a gate names to that
// gate, and gates are the gates the presets and the sigv4 host table name.
// A host of the sigv4 host table carries the AWS gate (docs/design/aws-proxy.md §3).
type gateRules struct {
	hosts map[string]string
	gates []string
}

// checkLlmGate validates credentials opting into gate "llm": every host in
// allow/ask must be in the pinned Tier-1 host set, and all rules of one
// credential must target a single Tier-1 provider.
func checkLlmGate(allow []allowlist.Rule, gate string) error {
	if gate != llm.Gate {
		return nil
	}
	return llm.CheckAllow(allow)
}

// presetGates are the gate rules of the built-in presets and the sigv4 host table.
var presetGates = gateRules{
	hosts: presets.GatedHosts(),
	gates: slices.Compact(slices.Sorted(slices.Values(append(presets.Gates(), sigv4.Gate, gcp.Gate, azure.Gate, llm.Gate)))),
}

// gateOf returns the gate a credential on the canonical host h must carry and
// where that comes from; "", "" for none.
func (g gateRules) gateOf(h string) (gate, where string) {
	if gate := g.hosts[h]; gate != "" {
		return gate, "a host of a preset with gate " + gate
	}
	if _, ok := sigv4.Lookup(h); ok {
		return sigv4.Gate, "a host of the sigv4 host table, whose credentials carry gate " + sigv4.Gate
	}
	if _, ok := sigv4.LookupR2(h); ok {
		return cloudflare.Gate, "an R2 S3 host, whose credentials carry gate " + cloudflare.Gate
	}
	if _, ok := gcp.Lookup(h); ok || gcp.IsToken(h) {
		return gcp.Gate, "a host of the Google host table or its token host, whose credentials carry gate " + gcp.Gate
	}
	if _, ok := azure.Lookup(h); ok || azure.IsToken(h) {
		return azure.Gate, "a host of the Azure host table or its token host, whose credentials carry gate " + azure.Gate
	}
	return "", ""
}

// gatedHost returns the first host, in rule order, that an allow rule names
// and that carries a gate, with that gate and where it comes from; "", "", ""
// for none. Google's token host, which the presets gcp, google-workspace and
// google-search-console share, is that host only when no rule names another
// Google OAuth host.
func (g gateRules) gatedHost(allow []allowlist.Rule) (host, gate, where string) {
	hasSearchConsole := false
	for _, r := range allow {
		h, err := allowlist.CanonicalHost(r.Host)
		if err != nil {
			continue
		}
		if gcp.IsSearchConsole(h) {
			hasSearchConsole = true
			continue
		}
		if found, from := g.gateOf(h); found != "" {
			if !gcp.IsToken(h) {
				return h, found, from
			}
			host, gate, where = h, found, from
		}
	}
	if hasSearchConsole && gcp.IsToken(host) {
		return "", "", ""
	}
	return host, gate, where
}

// check checks a credential's gate against its allow rules: the gate is empty
// or a gate the rules know; allow rules that name a host that carries a gate
// need that gate; and they may not name hosts of different gates. A gate on
// hosts that carry none is allowed.
func (g gateRules) check(allow []allowlist.Rule, gate string) error {
	if err := store.ValidateGate(gate); err != nil {
		return err
	}
	if gate != "" && !slices.Contains(g.gates, gate) {
		return fmt.Errorf("gate %s is not a gate the proxy process knows; the gates are %s", gate, strings.Join(g.gates, ", "))
	}
	host, need, where := g.gatedHost(allow)
	hasSearchConsole := slices.ContainsFunc(allow, func(r allowlist.Rule) bool {
		h, err := allowlist.CanonicalHost(r.Host)
		return err == nil && gcp.IsSearchConsole(h)
	})
	for _, r := range allow {
		h, err := allowlist.CanonicalHost(r.Host)
		if err != nil {
			continue
		}
		if (need == workspace.Gate || need == "" && hasSearchConsole) && gcp.IsToken(h) {
			continue
		}
		if other, _ := g.gateOf(h); other != "" && other != need {
			return fmt.Errorf("allow rules name %s, %s, and %s, one with gate %s; store them as separate credentials", host, where, h, other)
		}
	}
	if need != "" && gate != need {
		msg := fmt.Sprintf("allow rules name %s, %s, so the credential must carry gate %s", host, where, need)
		if g.hosts[host] != "" {
			msg += "; store it from that preset"
		}
		return errors.New(msg)
	}
	return nil
}

// checkSigV4 checks a credential's sigv4 injections (docs/design/aws-proxy.md
// §6): a host of the sigv4 host table takes sigv4, sigv4 takes no other host,
// every injection of a credential is sigv4 or none is, and gate aws goes with
// sigv4 only, so that a credential with gate aws is signed on every host.
// checkInjectionName refuses a sigv4 name.
func checkSigV4(inject []store.Injection, gate string) error {
	n := 0
	for i, inj := range inject {
		h, err := allowlist.CanonicalHost(inj.Host)
		if err != nil {
			return fmt.Errorf("inject %d: %w", i, err)
		}
		_, table := sigv4.Lookup(h)
		_, r2 := sigv4.LookupR2(h)
		switch sig := inj.Scheme == store.SchemeSigV4; {
		case table && !sig:
			return fmt.Errorf("inject %d: %s is a host of the sigv4 host table, so its injection must be sigv4", i, h)
		case r2 && !sig:
			return fmt.Errorf("inject %d: %s is an R2 S3 host, so its injection must be sigv4", i, h)
		case r2 && gate != cloudflare.Gate, table && gate == cloudflare.Gate:
			return fmt.Errorf("inject %d: an R2 S3 host takes gate %s, and a host of the sigv4 host table gate %s", i, cloudflare.Gate, sigv4.Gate)
		case sig && !table && !r2:
			return fmt.Errorf("inject %d: sigv4 signs only on a host of the sigv4 host table or an R2 S3 host", i)
		case sig:
			n++
		}
	}
	if n > 0 && n < len(inject) {
		return errors.New("every injection of a credential with a sigv4 injection must be sigv4")
	}
	if gate == sigv4.Gate && n == 0 {
		return fmt.Errorf("a credential with gate %s must sign with sigv4 on hosts of the sigv4 host table", sigv4.Gate)
	}
	return nil
}

// checkGoogle checks a credential's google_oauth injections
// (docs/design/google-cloud.md §5.1): a host of the Google host table, a
// Google Workspace host, Google Search Console and the token host take
// google_oauth, google_oauth takes no other host, every injection of a
// credential is google_oauth or none is, the gates gcp and googleworkspace go
// with google_oauth only, and searchconsole.googleapis.com stays separate from
// gated credentials. checkInjectionName refuses a google_oauth name.
func checkGoogle(inject []store.Injection, gate string) error {
	n := 0
	for i, inj := range inject {
		h, err := allowlist.CanonicalHost(inj.Host)
		if err != nil {
			return fmt.Errorf("inject %d: %w", i, err)
		}
		_, table := gcp.Lookup(h)
		sc := gcp.IsSearchConsole(h)
		table = table || gcp.IsToken(h) || workspace.IsHost(h) || sc
		if sc && gate != "" {
			return fmt.Errorf("inject %d: %s must be stored separately from gate %s using the google-search-console preset", i, h, gate)
		}
		switch g := inj.Scheme == store.SchemeGoogleOAuth; {
		case table && !g:
			return fmt.Errorf("inject %d: %s is a host of the Google host table, Google Workspace, Google Search Console or their token host, so its injection must be google_oauth", i, h)
		case g && !table:
			return fmt.Errorf("inject %d: google_oauth attaches only on a host of the Google host table, Google Workspace, Google Search Console or their token host", i)
		case g:
			n++
		}
	}
	if n > 0 && n < len(inject) {
		return errors.New("every injection of a credential with a google_oauth injection must be google_oauth")
	}
	if workspace.SealsRoot(gate) && n == 0 {
		return fmt.Errorf("a credential with gate %s must attach with google_oauth on that gate's hosts", gate)
	}
	return nil
}

// checkAzure checks a credential's azure_oauth injections as checkGoogle does
// google_oauth: a host of the Azure host table and the token host take
// azure_oauth, azure_oauth takes no other host, every injection of a
// credential is azure_oauth or none is, and gate azure goes with azure_oauth
// only.
func checkAzure(inject []store.Injection, gate string) error {
	n := 0
	for i, inj := range inject {
		h, err := allowlist.CanonicalHost(inj.Host)
		if err != nil {
			return fmt.Errorf("inject %d: %w", i, err)
		}
		_, table := azure.Lookup(h)
		table = table || azure.IsToken(h)
		switch a := inj.Scheme == store.SchemeAzureOAuth; {
		case table && !a:
			return fmt.Errorf("inject %d: %s is a host of the Azure host table or its token host, so its injection must be azure_oauth", i, h)
		case a && !table:
			return fmt.Errorf("inject %d: azure_oauth attaches only on a host of the Azure host table or its token host", i)
		case a:
			n++
		}
	}
	if n > 0 && n < len(inject) {
		return errors.New("every injection of a credential with an azure_oauth injection must be azure_oauth")
	}
	if gate == azure.Gate && n == 0 {
		return fmt.Errorf("a credential with gate %s must attach with azure_oauth on hosts of the Azure host table", azure.Gate)
	}
	return nil
}

// checkNoProxyHosts refuses any credential host that overlaps
// presets.ReleaseAssetsHost under curl's NO_PROXY suffix rules (exact host or
// any subdomain on any port), so NO_PROXY can never silently bypass a
// credentialed route.
func checkNoProxyHosts(allow, ask, deny []allowlist.Rule, inject []store.Injection) error {
	for i, r := range allow {
		if presets.OverlapsReleaseAssetsHost(r.Host) {
			return fmt.Errorf("allow %d: %s overlaps %s, which scro puts in NO_PROXY for direct public GitHub release downloads; credentials cannot target it or its subdomains", i, r.Host, presets.ReleaseAssetsHost)
		}
	}
	for i, r := range ask {
		if presets.OverlapsReleaseAssetsHost(r.Host) {
			return fmt.Errorf("ask %d: %s overlaps %s, which scro puts in NO_PROXY for direct public GitHub release downloads; credentials cannot target it or its subdomains", i, r.Host, presets.ReleaseAssetsHost)
		}
	}
	for i, r := range deny {
		if presets.OverlapsReleaseAssetsHost(r.Host) {
			return fmt.Errorf("deny %d: %s overlaps %s, which scro puts in NO_PROXY for direct public GitHub release downloads; credentials cannot target it or its subdomains", i, r.Host, presets.ReleaseAssetsHost)
		}
	}
	for i, in := range inject {
		if presets.OverlapsReleaseAssetsHost(in.Host) {
			return fmt.Errorf("inject %d: %s overlaps %s, which scro puts in NO_PROXY for direct public GitHub release downloads; credentials cannot target it or its subdomains", i, in.Host, presets.ReleaseAssetsHost)
		}
	}
	return nil
}

// checkReservedBuckets refuses an allow rule on a bucket host of the sigv4
// host table whose bucket ends with a suffix S3 reserves for another kind of
// resource, such as an access point alias (docs/design/aws-proxy.md §5). The
// proxy process refuses every request to one anyway (C35, C39).
func checkReservedBuckets(allow []allowlist.Rule) error {
	for i, r := range allow {
		h, err := allowlist.CanonicalHost(r.Host)
		if err == nil && sigv4.ReservedBucket(h, "/") {
			return fmt.Errorf("allow %d: %s names a bucket ending with a suffix S3 reserves for another kind of resource (%s), which no request reaches", i, h, strings.Join(sigv4.ReservedBucketSuffixes(), ", "))
		}
	}
	return nil
}

// usesSigV4 reports whether a credential checked by checkSigV4 signs with
// sigv4, whose secret is an AWS key pair.
func usesSigV4(inject []store.Injection) bool {
	return len(inject) > 0 && inject[0].Scheme == store.SchemeSigV4
}

// secretCheck returns the check a credential's secret must pass for its
// gate and injections, and the name of what it must be: an AWS key pair for sigv4
// (sigv4.ParseSecret), a Google root for google_oauth (gcp.ParseRoot), an
// Azure root for azure_oauth (azure.ParseRoot), a Fly
// token without its scheme word for a credential with a flyv1 injection
// (fly.CheckToken), since its basic injection on the registry sends the
// secret as it is; a token of the kind the placeholder names for the gate
// slack (slack.CheckToken); the secret fields of a credential with fields
// (store.FieldValues); nil for any other. The check keeps its error in
// *failed.
func secretCheck(c store.Credential, failed *error) (func([]byte) error, string) {
	gate, placeholder, inject := c.Gate, c.Placeholder, c.Inject
	if c.SSH != nil {
		return sshSecretCheck(*c.SSH, failed), "the private half of the SSH key shown"
	}
	if len(inject) == 0 {
		return nil, ""
	}
	if len(c.Fields) > 0 {
		return func(s []byte) error { _, *failed = store.FieldValues(c, s); return *failed }, "the credential's secret fields"
	}
	if gate == slack.Gate {
		kind := slack.KindOfPlaceholder(placeholder)
		return func(s []byte) error { *failed = slack.CheckToken(s, kind); return *failed }, kind.Name()
	}
	if slices.ContainsFunc(inject, func(i store.Injection) bool { return i.Scheme == store.SchemeFlyV1 }) {
		return func(s []byte) error { *failed = fly.CheckToken(s); return *failed }, "a Fly token"
	}
	switch inject[0].Scheme {
	case store.SchemeSigV4:
		what := "an AWS key pair sigv4 can sign with"
		if _, ok := sigv4.LookupR2(inject[0].Host); ok {
			what = "an R2 key pair sigv4 can sign with"
		}
		return func(s []byte) error { _, *failed = sigv4.ParseSecretOn(inject[0].Host, s); return *failed }, what
	case store.SchemeGoogleOAuth:
		return func(s []byte) error { _, *failed = gcp.ParseRoot(s); return *failed }, "a Google root, an authorized_user or service_account file"
	case store.SchemeAzureOAuth:
		return func(s []byte) error { _, *failed = azure.ParseRoot(s); return *failed }, "an Azure root, a service principal's client secret or certificate"
	case store.SchemeMCPOAuth:
		return func(s []byte) error { _, *failed = oauthcache.ParseMCPRoot(s); return *failed }, "an MCP OAuth enrollment root"
	}
	return nil, ""
}

// checkInjections requires exactly one injection per host named in an allow rule.
func checkInjections(allow []allowlist.Rule, inject []store.Injection) error {
	allowHosts := map[string]bool{}
	for _, r := range allow {
		h, err := allowlist.CanonicalHost(r.Host)
		if err != nil {
			return err
		}
		allowHosts[h] = true
	}
	seen := map[string]bool{}
	for i, inj := range inject {
		if inj.Host != "" && inj.Host != toLowerASCII(inj.Host) {
			return fmt.Errorf("inject %d: host must be lowercase", i)
		}
		h, err := allowlist.CanonicalHost(inj.Host)
		if err != nil {
			return fmt.Errorf("inject %d: %w", i, err)
		}
		if !allowHosts[h] {
			return fmt.Errorf("inject %d: host is not named in an allow rule", i)
		}
		if seen[h] {
			return fmt.Errorf("inject %d: host already has an injection", i)
		}
		seen[h] = true
		if err := checkInjectionName(inj); err != nil {
			return fmt.Errorf("inject %d: %w", i, err)
		}
	}
	for h := range allowHosts {
		if !seen[h] {
			return errors.New("every host named in an allow rule needs one injection")
		}
	}
	return nil
}

func checkInjectionName(inj store.Injection) error {
	switch inj.Scheme {
	case store.SchemeBearer, store.SchemeToken, store.SchemeKey, store.SchemeSigV4, store.SchemeGoogleOAuth, store.SchemeAzureOAuth, store.SchemeFlyV1, store.SchemeMCPOAuth:
		if inj.Name != "" {
			return errors.New("name must be empty for this scheme")
		}
	case store.SchemeBasic:
		if !basicUserPattern.MatchString(inj.Name) {
			return errors.New("basic name must be 1 to 64 printable ASCII characters without ':'")
		}
	case store.SchemeHeader:
		if !httpTokenPattern.MatchString(inj.Name) {
			return errors.New("header name must be an HTTP token")
		}
	case store.SchemeFields:
		// store.ValidateFields checks the placements against the fields.
	default:
		return errors.New("unknown scheme")
	}
	return nil
}

func toLowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

func (a *credentialDeleteAction) check(limits) error {
	if !credentialIDPattern.MatchString(a.ID) {
		return errors.New("id is not a credential id")
	}
	return nil
}

func (a *tokenMintAction) check(l limits) error {
	if !agentIDPattern.MatchString(a.AgentID) {
		return errors.New("agent_id must be 1 to 64 of a-z, 0-9, '.', '_', '-', starting with a lowercase letter or digit")
	}
	if err := checkCredentialIDs(a.Credentials); err != nil {
		return err
	}
	if err := checkTTL(a.TTLS, l); err != nil {
		return err
	}
	if err := store.ValidateLabel(a.Label); err != nil {
		return err
	}
	if err := checkAlerts(a.Alerts, l); err != nil {
		return err
	}
	keyBound := len(a.PublicKey) > 0 || a.KeyTier != "" || len(a.Offer) > 0 || len(a.SecretSHA256) > 0
	if keyBound {
		if err := store.ValidateMachinePublicKey(a.PublicKey); err != nil {
			return err
		}
		if a.KeyTier == "" || store.ValidateKeyTier(a.KeyTier) != nil {
			return errors.New("key_tier must be secure_enclave, tpm2, or forwarder")
		}
		if len(a.Offer) > 0 {
			if len(a.Offer) != MachineOfferIDSize {
				return errors.New("offer must be a 16-byte machine offer id")
			}
			if len(a.SecretSHA256) != 32 {
				return errors.New("secret_sha256 must be 32 bytes when enrolling a machine offer")
			}
		} else if len(a.SecretSHA256) > 0 && len(a.SecretSHA256) != 32 {
			return errors.New("secret_sha256 must be 32 bytes")
		}
		if a.BindFirstUse {
			return errors.New("key-bound machine tokens do not use bind_first_use")
		}
		if a.SourceCIDRs == nil {
			return errors.New("source_cidrs must be a list, [] for any address")
		}
		_, err := parseCIDRs(a.SourceCIDRs)
		return err
	}
	_, err := checkCIDRs(a.SourceCIDRs, a.BindFirstUse)
	return err
}

// checkAlerts checks a token's expiry alerts, at mint and token.set_alerts:
// store.ValidateAlerts, and none earlier than the longest lifetime before
// the expiry, where it would fire at the mint.
func checkAlerts(alerts []int64, l limits) error {
	if err := store.ValidateAlerts(alerts); err != nil {
		return err
	}
	if len(alerts) > 0 && alerts[0] > l.maxTokenTTLS {
		return fmt.Errorf("an alert must be at most %d seconds before the expiry, the longest lifetime", l.maxTokenTTLS)
	}
	return nil
}

// checkCIDRs checks a token's source CIDRs, at mint and token.set_cidrs: at
// least one, each canonical; or none with bindFirstUse, for a token that binds
// to the address of its first use (C159).
func checkCIDRs(cidrs []string, bindFirstUse bool) ([]netip.Prefix, error) {
	if bindFirstUse {
		if cidrs == nil || len(cidrs) != 0 {
			return nil, errors.New("source_cidrs must be [] with bind_first_use: the first use binds the token")
		}
		return nil, nil
	}
	if len(cidrs) == 0 {
		return nil, errors.New("source_cidrs must name at least one prefix; 0.0.0.0/0 and ::/0 must be explicit")
	}
	return parseCIDRs(cidrs)
}

// checkCredentialIDs checks a token's credential list: a list, [] for a token
// with no credentials, which reaches only the agent host and blind tunnels,
// so scro import can bring in the first credential; each id valid, none twice.
func checkCredentialIDs(ids []string) error {
	if ids == nil {
		return errors.New("credentials must be a list, [] for none")
	}
	seen := map[string]bool{}
	for _, id := range ids {
		if !credentialIDPattern.MatchString(id) {
			return errors.New("credentials holds an invalid credential id")
		}
		if seen[id] {
			return errors.New("credentials holds a duplicate")
		}
		seen[id] = true
	}
	return nil
}

// checkTTL bounds ttl_s as an integer, before any conversion to time.Duration.
func checkTTL(ttlS int64, l limits) error {
	if ttlS < 1 || ttlS > l.maxTokenTTLS {
		return fmt.Errorf("ttl_s must be from 1 to %d", l.maxTokenTTLS)
	}
	return nil
}

// parseCIDRs accepts only prefixes in canonical form, e.g. "203.0.113.0/24".
func parseCIDRs(cidrs []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, s := range cidrs {
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Masked().String() != s {
			return nil, errors.New("source_cidrs must be canonical prefixes such as 203.0.113.0/24")
		}
		out = append(out, p)
	}
	return out, nil
}

func (a *tokenRevokeAction) check(limits) error {
	if !tokenIDPattern.MatchString(a.ID) {
		return errors.New("id is not a token id")
	}
	return nil
}

func (a *tokenReplaceAction) check(l limits) error {
	if !tokenIDPattern.MatchString(a.Revokes) {
		return errors.New("revokes is not a token id")
	}
	return a.tokenMintAction.check(l)
}

func (a *tokenRenewAction) check(l limits) error {
	if !tokenIDPattern.MatchString(a.ID) {
		return errors.New("id is not a token id")
	}
	return checkTTL(a.TTLS, l)
}

func (a *tokenSetCredentialsAction) check(limits) error {
	if !tokenIDPattern.MatchString(a.ID) {
		return errors.New("id is not a token id")
	}
	if len(a.Request) > 0 && len(a.Request) != keybox.IDSize {
		return errors.New("request must be a 16-byte credential request id")
	}
	// An audit log may hold a request without a stamp, from an earlier version;
	// the commit refuses a new one.
	if a.Stamp != "" && len(a.Request) == 0 {
		return errors.New("stamp goes with request")
	}
	if a.Stamp != "" && !tokenStampPattern.MatchString(a.Stamp) {
		return errors.New("stamp must be 32 lowercase hex digits")
	}
	return checkCredentialIDs(a.Credentials)
}

// check requires at least one credential id, sorted and unique, and a folder
// by store.ValidateFolder.
func (a *credentialSetFolderAction) check(limits) error {
	if len(a.IDs) == 0 {
		return errors.New("ids must name at least one credential")
	}
	for i, id := range a.IDs {
		if !credentialIDPattern.MatchString(id) {
			return errors.New("ids holds an invalid credential id")
		}
		if i > 0 && a.IDs[i-1] >= id {
			return errors.New("ids must be sorted and unique")
		}
	}
	return store.ValidateFolder(a.Folder)
}

func (a *tokenSetLabelAction) check(limits) error {
	if !tokenIDPattern.MatchString(a.ID) {
		return errors.New("id is not a token id")
	}
	return store.ValidateLabel(a.Label)
}

func (a *credentialSetLabelAction) check(limits) error {
	if !credentialIDPattern.MatchString(a.ID) {
		return errors.New("id is not a credential id")
	}
	return store.ValidateLabel(a.Label)
}

// check checks the id and the group's form: the rules and the gate are
// checked against the stored credential (setRules).
func (a *credentialSetRulesAction) check(limits) error {
	if !credentialIDPattern.MatchString(a.ID) {
		return errors.New("id is not a credential id")
	}
	if a.Group != "" && !credentialIDPattern.MatchString(a.Group) {
		return errors.New("group must be absent or 1 to 64 of a-z, 0-9, '.', '_', '-', starting with a letter or digit")
	}
	if a.Group != "" && a.Gate == "" {
		return errors.New("a group comes only with the gate the change adds")
	}
	return nil
}

// check checks the id and the names as credential.put checks its env, C204's
// refused names included.
func (a *credentialSetEnvAction) check(limits) error {
	if !credentialIDPattern.MatchString(a.ID) {
		return errors.New("id is not a credential id")
	}
	if a.Env == nil {
		return errors.New("env must be a list, [] for none")
	}
	return checkEnv(a.Env)
}

// check requires a change, and each list sorted by token id, with no token
// twice. The tokens are checked against the state (setTokens).
func (a *credentialSetTokensAction) check(limits) error {
	if !credentialIDPattern.MatchString(a.ID) {
		return errors.New("id is not a credential id")
	}
	if len(a.Add) == 0 && len(a.Remove) == 0 {
		return errors.New("add or remove must name at least one token")
	}
	for _, toks := range [][]readToken{a.Add, a.Remove} {
		for i, t := range toks {
			if !tokenIDPattern.MatchString(t.ID) {
				return errors.New("add and remove must hold token ids")
			}
			if !tokenStampPattern.MatchString(t.Stamp) {
				return errors.New("stamp must be 32 lowercase hex digits")
			}
			if i > 0 && toks[i-1].ID >= t.ID {
				return errors.New("add and remove must each be sorted by token id, ids unique")
			}
		}
	}
	for _, t := range a.Add {
		if slices.ContainsFunc(a.Remove, func(r readToken) bool { return r.ID == t.ID }) {
			return errors.New("add and remove name the same token")
		}
	}
	return nil
}

func (a *tokenSetAlertsAction) check(l limits) error {
	if !tokenIDPattern.MatchString(a.ID) {
		return errors.New("id is not a token id")
	}
	if a.Alerts == nil {
		return errors.New("alerts_s must be a list, [] for none")
	}
	return checkAlerts(a.Alerts, l)
}

func (a *tokenSetCanaryPolicyAction) check(limits) error {
	if !tokenIDPattern.MatchString(a.ID) {
		return errors.New("id is not a token id")
	}
	if a.CanaryPolicy == "" {
		return errors.New("canary_policy is required")
	}
	return store.ValidateCanaryPolicy(a.CanaryPolicy)
}

func (a *canaryAckIncidentAction) check(limits) error {
	if !strings.HasPrefix(a.IncidentID, "inc_") || len(a.IncidentID) != 36 {
		return errors.New("incident_id is not a valid incident id")
	}
	return nil
}

func (a *canaryRotateRemoteAction) check(limits) error {
	if !tokenIDPattern.MatchString(a.ID) {
		return errors.New("id is not a token id")
	}
	return nil
}

func (a *tokenSetCIDRsAction) check(limits) error {
	if !tokenIDPattern.MatchString(a.ID) {
		return errors.New("id is not a token id")
	}
	if a.SourceCIDRs == nil {
		return errors.New("source_cidrs must be a list")
	}
	if a.BindFirstUse {
		if len(a.SourceCIDRs) != 0 {
			return errors.New("source_cidrs must be [] with bind_first_use: the first use binds the token")
		}
		return nil
	}
	_, err := parseCIDRs(a.SourceCIDRs)
	return err
}

func (a *intakeOpenAction) check(limits) error {
	if intake.CheckPoint(a.PublicKey) != nil {
		return errors.New("public_key must be an uncompressed P-256 point, 65 bytes")
	}
	return nil
}

func (a *securityChangeAction) check(limits) error {
	if len(a.ID) != 16 {
		return errors.New("id must be a 16-byte security change id")
	}
	return nil
}

func (a *intakeCancelAction) check(limits) error {
	if len(a.IntakeID) != intake.IDSize {
		return errors.New("intake_id must be a 16-byte intake id")
	}
	return nil
}

func (a *passkeyRemoveAction) check(limits) error {
	if len(a.CredentialID) == 0 || len(a.CredentialID) > maxCredentialIDLen {
		return errors.New("credential_id must be 1 to 1023 bytes")
	}
	return nil
}
