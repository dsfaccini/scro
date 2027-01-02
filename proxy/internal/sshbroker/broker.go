package sshbroker

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/gate"
	"github.com/dsfaccini/scro/proxy/internal/sshkey"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

const (
	// VirtualHost is the host the broker answers on, inside the proxy process.
	VirtualHost = "ssh.scro.agent"
	// SignURL is the request URL an approval of an SSH login names.
	SignURL = "https://" + VirtualHost + "/v1/sign"

	// ActionConnect is a login to an enrolled SSH target.
	ActionConnect = "ssh.connect"
	// ActionConnectUnknown is a login to a server no target names.
	ActionConnectUnknown = "ssh.connect_unknown_host"
	// ActionForward is a login through a forwarded agent.
	ActionForward = "ssh.forward_auth"

	// unknownTarget stands for the server no target names.
	unknownTarget = store.SSHUnknownTarget

	// HoldTimeout bounds one login: OpenSSH's server drops a login after 120 s.
	HoldTimeout = 92 * time.Second
	// LeaseTTL is how long a dial-check answer keeps a dialed connection.
	LeaseTTL = 15 * time.Second

	outcomeTimeout = 3 * time.Second
	hostLookup     = 2 * time.Second

	// maxPeerHint bounds the command line a client's machine reports.
	maxPeerHint = 512
)

// Caller is the machine session a request came from, as the proxy process
// verified it.
type Caller struct {
	AgentID     string
	TokenID     string
	InstanceID  string
	DisplayHint string
	AgentAddr   string
	// Ancestors are the instance ids of the sessions this one was spawned
	// from: a block of any of them stops this one too.
	Ancestors []string
	// AllowedCreds are the credential ids the session may use.
	AllowedCreds []string
	// CheckStillAllowed checks the token, the blocks and the vault again.
	CheckStillAllowed func(credentialID string) error
}

func (c Caller) sessions() []string { return append([]string{c.InstanceID}, c.Ancestors...) }

// Store reads the stored keys and targets.
type Store interface {
	SSHTargets() []store.SSHTarget
	Credentials() []store.Credential
}

// Vault opens an SSH key while the vault is unlocked.
type Vault interface {
	Unlocked() bool
	OpenSecret(c store.Credential) ([]byte, error)
}

// Authorizer asks the gate process about a login and reports what became of it.
type Authorizer interface {
	AuthorizeAction(ctx context.Context, action gate.ActionV1) (gate.ActionV1Decision, error)
	ReportOutcome(ctx context.Context, report gate.ActionOutcomeReport) error
}

// Resolver resolves a host name to its addresses.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Options wires a Broker. All members but Logger are required.
type Options struct {
	Store      Store
	Vault      Vault
	Authorizer Authorizer
	Approvers  Approvers
	SeamSecret string
	Now        func() time.Time
	// WindowEndsAt is when the unlock window closes, zero while locked.
	WindowEndsAt func() time.Time
	Resolver     Resolver
	// IsLocal reports whether a non-loopback address is this machine's own.
	IsLocal func(netip.Addr) bool
	// AllowLoopback lets a test log in to an SSH server on loopback.
	AllowLoopback bool
	// LocalHostKeys are the host key blobs of this machine's own SSH server.
	LocalHostKeys func() [][]byte
	// ApproverFloor, when non-empty, is the minimum approver requirement
	// enforced in scro-proxy (stricter of ApproverFloor and target/unknown).
	ApproverFloor string
	Logger        *slog.Logger
}

// Broker serves ssh.scro.agent.
type Broker struct {
	o      Options
	memory *memory
	log    *slog.Logger
}

// New creates a Broker.
func New(o Options) *Broker {
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	return &Broker{o: o, memory: newMemory(o.Now), log: o.Logger}
}

// Clear ends every waiting login and every grant (Vault.OnClose).
func (b *Broker) Clear() { b.memory.clear() }

// ClearBlock ends what a block that just started stops (blocks.List.OnStart):
// the waiting logins and grants of the machine, or with instanceID those of
// that session group or session.
func (b *Broker) ClearBlock(agentID, instanceID string) {
	b.memory.clearBlock(blocked{agentID, instanceID})
}

// ClearTarget ends the waiting logins and grants of an edited or deleted SSH target.
func (b *Broker) ClearTarget(targetID string) { b.memory.clearTarget(targetID) }

// ClearCredential ends the waiting logins and grants of a deleted or replaced SSH key.
func (b *Broker) ClearCredential(credentialID string) { b.memory.clearCredential(credentialID) }

// Refusal is a request the broker refuses, as its caller reads it.
type Refusal struct {
	Status      int
	Code        string
	Message     string
	ApprovalID  string
	ApprovalURL string
}

func (r *Refusal) Error() string { return r.Code + ": " + r.Message }

func refuse(status int, code, message string) *Refusal {
	return &Refusal{Status: status, Code: code, Message: message}
}

func forbidden(code, message string) *Refusal {
	return refuse(http.StatusForbidden, code, message)
}

var errLocked = refuse(http.StatusServiceUnavailable, "vault_locked", "the vault is locked; ask the person to unlock it on the vault page")

// Identity is one SSH key the caller may ask to log in with.
type Identity struct {
	CredentialID      string `json:"credential_id"`
	Algorithm         string `json:"algorithm"`
	PublicKeyBlob     []byte `json:"public_key_blob_b64"`
	PublicKeyLine     string `json:"public_key_line"`
	FingerprintSHA256 string `json:"fingerprint_sha256"`
	Comment           string `json:"comment"`
	DeprecatedAfter   string `json:"deprecated_after,omitempty"`
}

// Identities lists the caller's SSH keys. It opens none.
func (b *Broker) Identities(c Caller) ([]Identity, error) {
	out := []Identity{}
	for _, cred := range b.o.Store.Credentials() {
		if cred.SSH == nil || !slices.Contains(c.AllowedCreds, cred.ID) {
			continue
		}
		pub, err := cred.SSH.Key()
		if err != nil {
			return nil, refuse(http.StatusInternalServerError, "internal", "a stored SSH key does not parse")
		}
		comment := "scro:" + cred.ID
		out = append(out, Identity{
			CredentialID: cred.ID, Algorithm: cred.SSH.Algorithm, PublicKeyBlob: pub.Blob(), PublicKeyLine: pub.AuthorizedKey(comment),
			FingerprintSHA256: cred.SSH.FingerprintSHA256, Comment: comment, DeprecatedAfter: cred.SSH.DeprecatedAfter,
		})
	}
	return out, nil
}

// Targets lists the enrolled targets one of the caller's SSH keys can reach.
func (b *Broker) Targets(c Caller) ([]store.SSHTargetSummary, error) {
	ids, err := b.Identities(c)
	if err != nil {
		return nil, err
	}
	out := []store.SSHTargetSummary{}
	for _, t := range b.o.Store.SSHTargets() {
		if !slices.ContainsFunc(ids, func(i Identity) bool { return allowsCredential(t, i.CredentialID) }) {
			continue
		}
		s, err := t.Summary()
		if err != nil {
			return nil, refuse(http.StatusInternalServerError, "internal", "a stored SSH target does not encode")
		}
		out = append(out, s)
	}
	return out, nil
}

func allowsCredential(t store.SSHTarget, id string) bool {
	return len(t.AllowedCredentialIDs) == 0 || slices.Contains(t.AllowedCredentialIDs, id)
}

// DialRequest is POST /v1/dial-check: the address a machine is about to dial,
// or still holds open, for an SSH client.
type DialRequest struct {
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Forwarder bool   `json:"forwarder,omitempty"`
	Confined  bool   `json:"confined,omitempty"`
}

var (
	unspecifiedV4     = netip.MustParsePrefix("0.0.0.0/8")
	azureMetadataV4   = netip.MustParseAddr("168.63.129.16")
	alibabaMetadataV4 = netip.MustParseAddr("100.100.100.200")
)

func isBlockedDialAddr(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsUnspecified() ||
		unspecifiedV4.Contains(a) ||
		a.IsMulticast() ||
		a.IsLinkLocalUnicast() ||
		a.IsLinkLocalMulticast() ||
		a == azureMetadataV4 ||
		a == alibabaMetadataV4
}

func (b *Broker) resolveHostAddrs(ctx context.Context, host string) []netip.Addr {
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr.Unmap()}
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return []netip.Addr{netip.AddrFrom4([4]byte{127, 0, 0, 1})}
	}
	ctx, cancel := context.WithTimeout(ctx, hostLookup)
	defer cancel()
	addrs, err := b.o.Resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil
	}
	for i := range addrs {
		addrs[i] = addrs[i].Unmap()
	}
	return addrs
}

// DialCheck refuses an address that is this machine's own, blocked by network
// policy, or outside enrolled targets for a confined session.
func (b *Broker) DialCheck(ctx context.Context, c Caller, r DialRequest) error {
	host, err := store.CanonicalSSHHost(strings.ToLower(r.Host))
	if err != nil || r.Port < 1 || r.Port > 65535 {
		return refuse(http.StatusBadRequest, "bad_request", "host must be a host name or an IP address, and port from 1 to 65535")
	}
	if !b.o.Vault.Unlocked() {
		return errLocked
	}
	ids, err := b.Identities(c)
	if err != nil {
		return err
	}
	if len(ids) == 0 {
		return forbidden("no_ssh_credentials", "this machine or session holds no vaulted SSH key")
	}
	if r.Confined {
		enrolled := slices.ContainsFunc(b.o.Store.SSHTargets(), func(t store.SSHTarget) bool {
			if t.DialHost == "" || t.Port != r.Port {
				return false
			}
			targetHost, err := store.CanonicalSSHHost(strings.ToLower(t.DialHost))
			if err != nil || targetHost != host {
				return false
			}
			return slices.ContainsFunc(ids, func(i Identity) bool { return allowsCredential(t, i.CredentialID) })
		})
		if !enrolled {
			return forbidden("target_not_enrolled", "confined sessions may dial only enrolled SSH targets")
		}
	}
	addrs := b.resolveHostAddrs(ctx, host)
	if b.localAddrs(c, addrs) {
		return errSelf
	}
	if r.Forwarder && !b.o.AllowLoopback && slices.ContainsFunc(addrs, func(a netip.Addr) bool { return a.IsLoopback() }) {
		return errSelf
	}
	if slices.ContainsFunc(addrs, isBlockedDialAddr) {
		return forbidden("address_forbidden", "scro refuses SSH connections to unspecified, link-local, metadata, or multicast addresses")
	}
	return nil
}

var errSelf = forbidden("self_ssh_forbidden", "scro signs no login to the machine it runs on: an agent there could reach scro itself")

func (b *Broker) localAddrs(c Caller, addrs []netip.Addr) bool {
	return slices.ContainsFunc(addrs, func(a netip.Addr) bool {
		a = a.Unmap()
		if a.IsLoopback() || a.IsUnspecified() {
			return !b.o.AllowLoopback && b.sharesMachine(c.AgentAddr)
		}
		return b.o.IsLocal(a)
	})
}

// local reports whether host is this machine. A name that does not resolve
// here, such as one only the caller's network knows, is not.
func (b *Broker) local(ctx context.Context, c Caller, host string) bool {
	return b.localAddrs(c, b.resolveHostAddrs(ctx, host))
}

var (
	tailscaleV4 = netip.MustParsePrefix("100.64.0.0/10")
	tailscaleV6 = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

// sharesMachine reports whether a caller at addr may run on the machine that
// runs scro, so that its loopback is scro's too. A container's caller comes
// from a private address of its host, so every private address counts, as does
// any address the host itself holds, while Tailscale peers name another machine.
func (b *Broker) sharesMachine(addr string) bool {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return true
	}
	a = a.Unmap()
	if b.o.IsLocal != nil && b.o.IsLocal(a) {
		return true
	}
	if tailscaleV4.Contains(a) || tailscaleV6.Contains(a) {
		return false
	}
	return a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast()
}

// ReadLocalHostKeys reads the host key blobs of an SSH server whose public
// key files match glob. A file it cannot read names no key.
func ReadLocalHostKeys(glob string) [][]byte {
	files, err := filepath.Glob(glob)
	if err != nil {
		return nil
	}
	var out [][]byte
	for _, f := range files {
		line, err := os.ReadFile(f)
		if err != nil || len(line) > 16<<10 {
			continue
		}
		if pub, _, err := sshkey.ParseAuthorizedKey(string(line)); err == nil {
			out = append(out, pub.Blob())
		}
	}
	return out
}

// SignRequest is POST /v1/sign.
type SignRequest struct {
	// KeyBlob is the public key the client asks to sign with.
	KeyBlob []byte `json:"public_key_blob_b64"`
	// Data is what the client wants signed.
	Data []byte `json:"data_b64"`
	// Flags are the ssh-agent signature flags.
	Flags uint32        `json:"flags"`
	Binds []SessionBind `json:"session_binds"`
	// DialHost is the host the client's machine says it dials, DialPort the
	// port when it knows one, and PeerHint the command it says asked. All are
	// unverified: the address can only refuse a login, and PeerHint is only
	// shown.
	DialHost string `json:"dial_host,omitempty"`
	DialPort int    `json:"dial_port,omitempty"`
	PeerHint string `json:"peer_hint,omitempty"`
}

// login is one verified login request, from its checks to its signature.
type login struct {
	caller             Caller
	scope              loginScope
	action             string
	target             *store.SSHTarget
	key                *sshkey.PublicKey
	credential         store.Credential
	sigAlg             string
	requirement        string
	hostKeyFingerprint string
	dataSHA256         string
	facts              []Fact
	// bodyHMAC and commitment name the action.v1 call.
	bodyHMAC   string
	commitment string
}

func (l login) targetID() string {
	if l.target == nil {
		return unknownTarget
	}
	return l.target.ID
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// resolve checks r without asking anyone: what it signs, with which key, for
// which server.
func (b *Broker) resolve(ctx context.Context, c Caller, r SignRequest) (login, error) {
	u, err := parseUserauth(r.Data)
	if err != nil {
		return login{}, forbidden("not_a_login", err.Error())
	}
	creds := b.o.Store.Credentials()
	i := slices.IndexFunc(creds, func(cred store.Credential) bool {
		if cred.SSH == nil || !slices.Contains(c.AllowedCreds, cred.ID) {
			return false
		}
		pub, err := cred.SSH.Key()
		return err == nil && slices.Equal(pub.Blob(), r.KeyBlob)
	})
	if i < 0 {
		return login{}, forbidden("unknown_key", "this machine may use no SSH key with that public key")
	}
	cred := creds[i]
	key, err := cred.SSH.Key()
	if err != nil {
		return login{}, refuse(http.StatusInternalServerError, "internal", "a stored SSH key does not parse")
	}
	if !slices.Equal(u.KeyBlob, r.KeyBlob) {
		return login{}, forbidden("not_a_login", "the login names another key than the one asked to sign")
	}
	sigAlg, err := signatureAlgorithm(key, u.SigAlg, r.Flags)
	if err != nil {
		return login{}, forbidden("signature_algorithm", err.Error())
	}
	bound, err := checkBinds(r.Binds, u)
	if err != nil {
		return login{}, forbidden("host_not_proven", err.Error())
	}
	if u.Method == methodPublicKey && !cred.SSH.AllowLegacyUnbound {
		return login{}, forbidden("host_not_proven", "this login used plain publickey, which does not name the server's host key, and "+cred.ID+" signs only host-bound logins. Check PubkeyAuthentication in the SSH config of the client, and whether the server supports host-bound logins (OpenSSH 8.9 or later)")
	}
	targets := b.o.Store.SSHTargets()
	target, err := findTarget(targets, bound.hostKey, cred, u.Method)
	if err != nil {
		return login{}, err
	}
	l := login{
		caller: c, key: key, credential: cred, sigAlg: sigAlg, target: target, dataSHA256: sha256Hex(r.Data),
		requirement: store.ApproverIOSIfPaired, action: ActionConnectUnknown,
		scope: loginScope{
			agentID: c.AgentID, tokenID: c.TokenID, groupID: store.GroupOfInstance(c.InstanceID),
			credentialID: cred.ID, credentialStamp: cred.Stamp(), targetID: unknownTarget, contractSHA256: sha256Hex(nil), remoteUser: u.User,
			hostBound: u.Method == methodHostbound && bound.hostKey != nil,
		},
	}
	if bound.hostKey != nil {
		l.hostKeyFingerprint = sshkey.Fingerprint(bound.hostKey)
		if slices.ContainsFunc(b.o.LocalHostKeys(), func(k []byte) bool { return slices.Equal(k, bound.hostKey) }) {
			return login{}, errSelf
		}
	}
	dialHost := strings.ToLower(r.DialHost)
	if r.DialPort < 0 || r.DialPort > 65535 || dialHost == "" && r.DialPort != 0 {
		return login{}, refuse(http.StatusBadRequest, "bad_request", "dial_port goes with dial_host and is from 1 to 65535")
	}
	if dialHost != "" {
		canonicalHost, err := store.CanonicalSSHHost(dialHost)
		if err != nil {
			return login{}, refuse(http.StatusBadRequest, "bad_request", "dial_host is not a host name or an IP address")
		}
		dialHost = canonicalHost
		if b.local(ctx, c, dialHost) {
			return login{}, errSelf
		}
	}
	if target != nil {
		contract, err := target.ContractSHA256()
		if err != nil {
			return login{}, refuse(http.StatusInternalServerError, "internal", "the SSH target does not encode")
		}
		l.action, l.requirement = ActionConnect, target.ApproverRequirement
		l.scope.targetID, l.scope.targetCreatedAt, l.scope.contractSHA256 = target.ID, target.CreatedAt.UnixNano(), contract
		if target.DialHost != "" {
			targetHost, err := store.CanonicalSSHHost(strings.ToLower(target.DialHost))
			if err != nil {
				targetHost = strings.ToLower(target.DialHost)
			}
			if b.local(ctx, c, targetHost) {
				return login{}, errSelf
			}
		}
		if !slices.Contains(target.AllowedUsers, u.User) {
			return login{}, forbidden("user_not_allowed", "the SSH target "+target.ID+" does not allow the remote user "+u.User+"; scro ssh target add proposes a change")
		}
		if !allowsCredential(*target, cred.ID) {
			return login{}, forbidden("key_not_allowed", "the SSH target "+target.ID+" does not take the SSH key "+cred.ID)
		}
	} else if t := slices.IndexFunc(targets, func(t store.SSHTarget) bool {
		// Another port is another service. A client that knows no port may mean any.
		if dialHost == "" || t.DialHost == "" || r.DialPort != 0 && r.DialPort != t.Port {
			return false
		}
		targetHost, err := store.CanonicalSSHHost(strings.ToLower(t.DialHost))
		return err == nil && targetHost == dialHost
	}); t >= 0 {
		return login{}, forbidden("hostkey_changed", "the server at "+dialAddress(dialHost, r.DialPort)+" shows a host key that no SSH target there has, though "+targets[t].ID+
			" is enrolled there; it may be another server in its place. If the person replaced the server, or this is a second SSH service on that host, run scro ssh target add with its host key")
	}
	if bound.forwarded {
		l.action = ActionForward
	}
	l.facts = l.describe(u, dialAddress(dialHost, r.DialPort))
	return l, nil
}

// findTarget returns the target whose host key the server proved. A login
// that proves none takes the one target its key is pinned to.
func findTarget(targets []store.SSHTarget, hostKey []byte, cred store.Credential, method string) (*store.SSHTarget, error) {
	var found *store.SSHTarget
	if hostKey != nil {
		for _, t := range targets {
			if t.HasHostKey(hostKey) {
				found = &t
				break
			}
		}
	}
	if method != methodPublicKey {
		return found, nil
	}
	i := slices.IndexFunc(targets, func(t store.SSHTarget) bool { return t.ID == cred.SSH.PinnedTargetID })
	if i < 0 {
		return nil, forbidden("host_not_proven", "the SSH target "+cred.SSH.PinnedTargetID+", the only one "+cred.ID+" signs older logins for, is not enrolled")
	}
	if hostKey != nil && (found == nil || found.ID != targets[i].ID) {
		return nil, forbidden("hostkey_changed", "the server is not "+targets[i].ID+", the only one "+cred.ID+" signs older logins for")
	}
	return &targets[i], nil
}

// dialAddress is the address the client's machine says it dials, without a
// port when it does not know one.
func dialAddress(host string, port int) string {
	if port == 0 {
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// describe writes the lines the person reads and signs.
func (l login) describe(u userauth, dialed string) []Fact {
	var f []Fact
	add := func(key, label, value string, code bool) {
		f = append(f, Fact{Key: "ssh:" + key, Label: label, Value: value, Code: code})
	}
	if l.target != nil {
		add("target", "Target", l.target.Label, false)
		add("target_id", "Target id", l.target.ID, true)
		add("environment", "Environment", l.target.Env, false)
		if l.target.DialHost != "" {
			add("address", "Address", dialAddress(l.target.DialHost, l.target.Port), true)
		}
	} else {
		add("target", "Target", "Not enrolled", false)
		if dialed != "" {
			add("address", "Address, as the machine says", dialed, true)
		}
	}
	if l.hostKeyFingerprint != "" {
		add("host_key", "Host key", l.hostKeyFingerprint, true)
	} else {
		add("host_key", "Host key", "Not proven by the server", false)
	}
	add("user", "Remote user", u.User, true)
	add("key", "SSH key", l.credential.ID+" ("+l.key.Algorithm()+")", true)
	if l.action == ActionForward {
		add("forwarded", "Forwarded agent", "Yes: another server asks for this login", false)
	}
	add("authority", "Authority", "Full SSH connection", false)
	return f
}

// actionV1 is the call that asks the gate process about l.
func (b *Broker) actionV1(l login, nonce [32]byte, peerHint string, grants []string) (gate.ActionV1, error) {
	args, err := json.Marshal(struct {
		Facts               []Fact `json:"facts"`
		TargetLabel         string `json:"target_label"`
		RemoteUser          string `json:"remote_user"`
		KeyAlgorithm        string `json:"key_algorithm"`
		HostKeyFingerprint  string `json:"host_key_fingerprint"`
		ApproverRequirement string `json:"approver_requirement"`
		ApproverFloor       string `json:"approver_floor,omitempty"`
		PhonePaired         bool   `json:"phone_paired"`
	}{l.facts, l.label(), l.scope.remoteUser, l.key.Algorithm(), l.hostKeyFingerprint, l.requirement, b.o.ApproverFloor, b.o.Approvers.PhonePaired()})
	if err != nil {
		return gate.ActionV1{}, err
	}
	env, endpoint, revision, mode := "unknown", unknownTarget, int64(0), "single_use_only"
	if l.target != nil {
		env, endpoint, revision = l.target.Env, dialAddress(l.target.DialHost, l.target.Port), l.target.Revision
	}
	if l.action == ActionConnect && l.scope.hostBound {
		mode = "policy_or_grant"
	}
	now := b.o.Now()
	hostDigest := sha256Hex([]byte(l.hostKeyFingerprint))
	a := gate.ActionV1{
		Schema: gate.ActionV1Schema,
		Gate:   store.SSHGate,
		Identity: gate.ActionIdentity{
			TenantID: "owner", TenantLabel: "owner", AgentID: l.caller.AgentID, TokenID: l.caller.TokenID, InstanceID: l.caller.InstanceID,
			SessionGeneration: 1, DisplayHint: l.caller.DisplayHint, AgentAddr: l.caller.AgentAddr, OriginTool: "ssh",
			TargetID: l.targetID(), TargetRevision: revision, Environment: env, EndpointHostPortDB: endpoint,
			Protocol: "ssh", DialectVersion: "2.0", AdapterRevision: "sshbroker.v1",
		},
		Operation: gate.ActionOperation{
			RequestID: randomID("req_"), ActionID: randomID("act_"), Sequence: 1, Kind: "mutation", OperationID: l.action, MCPToolName: "sign",
			ResourceType: "ssh_target", ResourceID: l.targetID(), ArgTypes: map[string]string{}, DisplayArgs: args,
			DisplayEffect: "SSH login · " + l.scope.remoteUser + "@" + l.label(), RequestedRole: "exec",
			CredentialID: l.scope.credentialID, CredentialStamp: l.scope.credentialStamp, OutputSchemaSHA256: sha256Hex(nil),
			Limits: gate.ActionLimits{TimeoutMs: int(HoldTimeout / time.Millisecond)},
		},
		State: gate.ActionState{
			ConnectionEpoch: 1, ContractSHA256: l.scope.contractSHA256, OpSHA256: l.dataSHA256, SQLRevision: l.sigAlg,
			ExpectedObjectSHA256: hostDigest, TLSCASHA256: hostDigest,
		},
		Authority:             gate.ActionAuthority{IssuedAtMs: now.UnixMilli(), DeadlineAtMs: now.Add(HoldTimeout).UnixMilli(), GrantMode: mode},
		SSHNonce:              base64.RawURLEncoding.EncodeToString(nonce[:]),
		ProxyVerifiedGrantIDs: grants,
		PeerHint:              peerHint,
	}
	digest, err := gate.ActionDigestFromAction(a)
	if err != nil {
		return gate.ActionV1{}, err
	}
	a.State.RequestCommitment = gate.ActionRequestCommitment(b.o.SeamSecret, digest)
	return a, nil
}

func (l login) label() string {
	if l.target == nil {
		return "unenrolled host"
	}
	return l.target.Label
}

func randomID(prefix string) string {
	var buf [16]byte
	_, _ = rand.Read(buf[:])
	return prefix + base64.RawURLEncoding.EncodeToString(buf[:])
}

// clip keeps the printable start of an unverified hint.
func clip(hint string) string {
	hint = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(hint, ""))
	if len(hint) > maxPeerHint {
		hint = strings.ToValidUTF8(hint[:maxPeerHint], "")
	}
	return hint
}

// Sign signs one login, after the gate process allows it and a passkey
// assertion the broker verified covers it.
func (b *Broker) Sign(ctx context.Context, c Caller, r SignRequest) ([]byte, error) {
	started := b.o.Now()
	callerEpoch := b.memory.currentCaller(c.AgentID, c.sessions())
	if !b.o.Vault.Unlocked() {
		return nil, errLocked
	}
	l, err := b.resolve(ctx, c, r)
	if err != nil {
		return nil, err
	}
	epoch := b.memory.current(l.scope, c.sessions())
	if b.memory.currentCaller(c.AgentID, c.sessions()) != callerEpoch {
		return nil, b.ended()
	}
	var p pending
	if _, err := rand.Read(p.nonce[:]); err != nil {
		return nil, refuse(http.StatusInternalServerError, "internal", "scro could not make a nonce")
	}
	grants := []string{}
	if l.action == ActionConnect && l.scope.hostBound {
		grants = b.memory.live(l.scope)
	}
	action, err := b.actionV1(l, p.nonce, clip(r.PeerHint), grants)
	if err != nil {
		return nil, refuse(http.StatusInternalServerError, "internal", "scro could not describe this login")
	}
	if l.bodyHMAC, err = gate.ActionBodyHMAC(b.o.SeamSecret, action); err != nil {
		return nil, refuse(http.StatusInternalServerError, "internal", "scro could not describe this login")
	}
	l.commitment = action.State.RequestCommitment

	requestID := action.Operation.RequestID
	ctx, p.cancel = context.WithTimeout(ctx, HoldTimeout)
	defer p.cancel()
	p.scope, p.sessions, p.epoch, p.deadline = l.scope, c.sessions(), epoch, started.Add(HoldTimeout).Round(0)
	switch b.memory.hold(requestID, p) {
	case holdEnded:
		return nil, b.ended()
	case holdFull:
		return nil, refuse(http.StatusTooManyRequests, "too_many_logins", "too many SSH logins wait for the person; try again once they are decided")
	}
	decision, err := b.o.Authorizer.AuthorizeAction(ctx, action)
	p, waiting := b.memory.take(requestID)
	if !waiting {
		return nil, b.ended()
	}
	if err != nil {
		b.log.Warn("ssh login not decided", "credential", l.scope.credentialID, "target", l.targetID(), "err", err)
		return nil, refuse(http.StatusServiceUnavailable, "gate_unavailable", "the gate process did not answer, so scro signed nothing")
	}
	if decision.Decision != "allow" {
		return nil, gateRefusal(decision)
	}
	var signature []byte
	// An allow for a client that left signs nothing.
	signErr := clientLeft(ctx)
	if signErr == nil {
		signature, signErr = b.signAllowed(ctx, l, p, decision, r.Data)
	}
	state, reason := "succeeded", ""
	if signErr != nil {
		state, reason = "refused_pre_exec", "proxy_refused"
		if refusal, ok := errors.AsType[*Refusal](signErr); ok {
			reason = refusal.Code
		}
	}
	b.report(ctx, gate.ActionOutcomeReport{
		ActionID: action.Operation.ActionID, RequestID: requestID, State: state,
		DurationMs: b.o.Now().Sub(started).Milliseconds(), RefusalReason: reason,
	})
	return signature, signErr
}

func clientLeft(ctx context.Context) error {
	if errors.Is(ctx.Err(), context.Canceled) {
		return refuse(http.StatusServiceUnavailable, "client_gone", "the SSH client closed the connection, so scro signed nothing")
	}
	return nil
}

// ended explains a login that a lock or a block ended while it waited.
func (b *Broker) ended() error {
	if !b.o.Vault.Unlocked() {
		return errLocked
	}
	return forbidden("ended", "a lock or a block ended this login; ask the person, then try again")
}

func (b *Broker) report(ctx context.Context, r gate.ActionOutcomeReport) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), outcomeTimeout)
	defer cancel()
	if err := b.o.Authorizer.ReportOutcome(ctx, r); err != nil {
		b.log.Warn("ssh login outcome not recorded", "err", err)
	}
}

// signAllowed checks the proof or the grant behind an allow, then opens the
// key and signs data.
func (b *Broker) signAllowed(ctx context.Context, l login, p pending, decision gate.ActionV1Decision, data []byte) ([]byte, error) {
	if err := b.stillHolds(ctx, l, p); err != nil {
		return nil, err
	}
	var verifiedGrant *grant
	switch {
	case decision.Proof != nil:
		var err error
		verifiedGrant, err = b.verify(l, p, decision)
		if err != nil {
			b.log.Warn("ssh approval refused", "credential", l.scope.credentialID, "target", l.targetID(), "reason", err.Error())
			return nil, forbidden("approval_not_proven", err.Error())
		}
	case l.action == ActionConnect && l.scope.hostBound && decision.GrantID != "" && b.memory.use(decision.GrantID, l.scope):
	default:
		b.log.Warn("ssh allow without a verified approval refused", "credential", l.scope.credentialID, "target", l.targetID())
		return nil, forbidden("approval_not_proven", errProof.Error())
	}
	if err := b.stillHolds(ctx, l, p); err != nil {
		return nil, err
	}
	secret, err := b.o.Vault.OpenSecret(l.credential)
	if err != nil {
		if !b.o.Vault.Unlocked() {
			return nil, errLocked
		}
		return nil, refuse(http.StatusInternalServerError, "internal", "scro could not open the SSH key")
	}
	defer clear(secret)
	if err := clientLeft(ctx); err != nil {
		return nil, err
	}
	key, err := sshkey.ParsePrivateKey(secret)
	if err != nil {
		return nil, refuse(http.StatusInternalServerError, "internal", "the stored SSH key does not parse")
	}
	defer key.Destroy()
	signature, err := key.Sign(data, l.sigAlg)
	if err != nil {
		return nil, refuse(http.StatusInternalServerError, "internal", "scro could not sign with the SSH key")
	}
	if _, err := l.key.Verify(data, signature); err != nil {
		return nil, refuse(http.StatusInternalServerError, "internal", "the SSH key's signature does not verify")
	}
	if err := b.stillHolds(ctx, l, p); err != nil {
		clear(signature)
		return nil, err
	}
	if verifiedGrant != nil && !b.memory.add(decision.GrantID, *verifiedGrant, p) {
		clear(signature)
		if err := b.stillHolds(ctx, l, p); err != nil {
			return nil, err
		}
		return nil, forbidden("approval_not_proven", errProof.Error())
	}
	return signature, nil
}

// stillHolds checks again, right before and after the key is used, that
// nothing ended the login: a disconnect, a lock, a block, the token, or a
// change of the key or the target.
func (b *Broker) stillHolds(ctx context.Context, l login, p pending) error {
	if err := clientLeft(ctx); err != nil {
		return err
	}
	if !b.o.Vault.Unlocked() {
		return errLocked
	}
	if p.epoch != b.memory.current(l.scope, p.sessions) {
		return b.ended()
	}
	if !b.o.Now().Before(p.deadline) {
		return refuse(http.StatusGatewayTimeout, "approval_too_late", "the approval came after this login timed out; run the command again")
	}
	if err := l.caller.CheckStillAllowed(l.scope.credentialID); err != nil {
		return forbidden("no_longer_allowed", err.Error())
	}
	stored := b.o.Store.Credentials()
	if !slices.ContainsFunc(stored, func(c store.Credential) bool {
		return c.ID == l.scope.credentialID && c.Stamp() == l.scope.credentialStamp && c.SSH != nil
	}) {
		return forbidden("key_changed", "the SSH key changed while the login waited; try again")
	}
	if l.target != nil && !slices.ContainsFunc(b.o.Store.SSHTargets(), func(t store.SSHTarget) bool {
		contract, err := t.ContractSHA256()
		return err == nil && t.ID == l.target.ID && t.CreatedAt.UnixNano() == l.scope.targetCreatedAt && contract == l.scope.contractSHA256
	}) {
		return forbidden("target_changed", "the SSH target changed while the login waited; try again")
	}
	return nil
}

// gateRefusal is the gate process's refusal as the caller reads it.
func gateRefusal(d gate.ActionV1Decision) *Refusal {
	status := d.Status
	if status < 400 || status > 599 {
		status = http.StatusForbidden
	}
	code, message := d.Reason, strings.TrimPrefix(d.Message, "scro: ")
	if code == "" {
		code = "denied"
	}
	if message == "" {
		message = "the gate process refused this login"
	}
	return &Refusal{Status: status, Code: code, Message: message, ApprovalID: d.ApprovalID, ApprovalURL: d.ApprovalURL}
}
