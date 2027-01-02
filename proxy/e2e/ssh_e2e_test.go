//go:build e2e

package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/blocks"
	"github.com/dsfaccini/scro/proxy/internal/gate"
	"github.com/dsfaccini/scro/proxy/internal/sshbroker"
	"github.com/dsfaccini/scro/proxy/internal/sshkey"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/testing/softpasskey"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

const (
	sshE2ERP     = "vault.example.com"
	sshE2EOrigin = "https://vault.example.com"
	sshE2ESeam   = "0123456789abcdef0123456789abcdef"

	agentRequestIdentities = 11
	agentIdentitiesAnswer  = 12
	agentSignRequest       = 13
	agentSignResponse      = 14
	agentFailure           = 5
	agentSuccess           = 6
	agentExtension         = 27
)

// runSSHE2EBridge acts as a zero-dependency ProxyCommand for real ssh when
// TestMain sees SCRO_E2E_TCP_BRIDGE=127.0.0.1:<port>, bypassing the binary
// build and test runner so no output leaks onto the SSH byte stream.
func runSSHE2EBridge(addr string) int {
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return 2
	}
	defer conn.Close()
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(conn, os.Stdin)
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(os.Stdout, conn)
		done <- struct{}{}
	}()
	<-done
	return 0
}

func findSSHBinary(name string, fallbacks ...string) (string, bool) {
	if p, err := exec.LookPath(name); err == nil {
		return p, true
	}
	for _, p := range fallbacks {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p, true
		}
	}
	return "", false
}

// needSSHBinary finds name, and skips the test without it, except in CI, whose
// jobs install OpenSSH.
func needSSHBinary(t *testing.T, name string, fallbacks ...string) string {
	t.Helper()
	p, ok := findSSHBinary(name, fallbacks...)
	if !ok && os.Getenv("CI") == "true" {
		t.Fatalf("%s not found: install openssh-client and openssh-server in this job", name)
	}
	if !ok {
		t.Skipf("%s not found", name)
	}
	return p
}

func sshSupportsAlgorithm(sshBin, alg string) bool {
	out, err := exec.Command(sshBin, "-F", "/dev/null", "-Q", "key").Output()
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.TrimSpace(line) == alg {
			return true
		}
	}
	return false
}

func sshdSupportsOption(sshdBin, tmpDir, hostKeyPath, optionLine string) bool {
	cfgPath := filepath.Join(tmpDir, "probe_sshd_config")
	cfg := fmt.Sprintf("Port 2222\nHostKey %s\n%s\n", hostKeyPath, optionLine)
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		return false
	}
	defer os.Remove(cfgPath)
	err := exec.Command(sshdBin, "-t", "-f", cfgPath).Run()
	return err == nil
}

type runningSSHD struct {
	port    int
	hostPub *sshkey.PublicKey
	stderr  *bytes.Buffer
	cmd     *exec.Cmd
}

func startUnprivilegedSSHD(t *testing.T, sshdBin, dir, name, hostKeyType string, authorizedKeys []string) *runningSSHD {
	t.Helper()
	sub := filepath.Join(dir, name)
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	hostKey, err := sshkey.Generate(hostKeyType)
	if err != nil {
		t.Fatalf("generate host key %s: %v", hostKeyType, err)
	}
	t.Cleanup(hostKey.Destroy)
	hostPEM, err := hostKey.MarshalOpenSSH(name + "@test")
	if err != nil {
		t.Fatal(err)
	}
	hostKeyPath := filepath.Join(sub, "host_key")
	if err := os.WriteFile(hostKeyPath, hostPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hostKeyPath+".pub", []byte(hostKey.Public().AuthorizedKey(name+"@test")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	authPath := filepath.Join(sub, "authorized_keys")
	if err := os.WriteFile(authPath, []byte(strings.Join(authorizedKeys, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	var cfg strings.Builder
	fmt.Fprintf(&cfg, "Port %d\n", port)
	fmt.Fprintf(&cfg, "ListenAddress 127.0.0.1\n")
	fmt.Fprintf(&cfg, "HostKey %s\n", hostKeyPath)
	fmt.Fprintf(&cfg, "AuthorizedKeysFile %s\n", authPath)
	fmt.Fprintf(&cfg, "PidFile %s\n", filepath.Join(sub, "sshd.pid"))
	cfg.WriteString("StrictModes no\n")
	cfg.WriteString("UsePAM no\n")
	cfg.WriteString("PasswordAuthentication no\n")
	cfg.WriteString("KbdInteractiveAuthentication no\n")
	cfg.WriteString("PubkeyAuthentication yes\n")
	cfg.WriteString("AllowAgentForwarding yes\n")
	cfg.WriteString("PermitTTY no\n")
	cfg.WriteString("LogLevel VERBOSE\n")
	if sshdSupportsOption(sshdBin, sub, hostKeyPath, "PerSourcePenalties no") {
		cfg.WriteString("PerSourcePenalties no\n")
	}
	cfgPath := filepath.Join(sub, "sshd_config")
	if err := os.WriteFile(cfgPath, []byte(cfg.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	var stderr bytes.Buffer
	cmd := exec.Command(sshdBin, "-D", "-e", "-f", cfgPath)
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sshd %s: %v", name, err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})

	// Wait for sshd to accept TCP connections and emit its SSH- banner.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 150*time.Millisecond)
		if err == nil {
			_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			banner, rerr := bufio.NewReader(conn).ReadString('\n')
			_ = conn.Close()
			if rerr == nil && strings.HasPrefix(banner, "SSH-") {
				return &runningSSHD{port: port, hostPub: hostKey.Public(), stderr: &stderr, cmd: cmd}
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("sshd %s did not become ready on port %d; stderr:\n%s", name, port, stderr.String())
	return nil
}

// sshE2EHarness wires a real vault.Vault, real blocks.List, real sshbroker.Broker,
// real webauthn passkeys (phone + browser), and a real AF_UNIX SSH agent socket.
type sshE2EHarness struct {
	t      *testing.T
	dir    string
	user   string
	sshBin string

	v         *vault.Vault
	vaultKey  []byte
	blockList *blocks.List
	broker    *sshbroker.Broker

	mu             sync.Mutex
	now            time.Time
	creds          []store.Credential
	targets        []store.SSHTarget
	opened         int
	paired         bool
	dialHost       string
	lastSignErr    error
	lastAction     *gate.ActionV1
	gateCalls      int
	phoneTaps      int
	decide         func(gate.ActionV1) (gate.ActionV1Decision, error)
	browser, phone *softpasskey.Credential
	passkeys       map[string]webauthn.Passkey

	agentSock string
	agentLn   net.Listener
}

func newSSHE2EHarness(t *testing.T, sshBin string) *sshE2EHarness {
	t.Helper()
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	// Use /tmp directly so AF_UNIX socket paths stay well under macOS's 104-byte sun_path limit.
	dir, err := os.MkdirTemp("/tmp", "scro-sshd-e2e-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	vaultKey := make([]byte, vault.KeySize)
	if _, err := rand.Read(vaultKey); err != nil {
		t.Fatal(err)
	}
	check, err := vault.SealVaultCheck(vaultKey)
	if err != nil {
		t.Fatal(err)
	}
	v := vault.New(check, vault.SystemClock(), nil)
	if err := v.Unlock(vaultKey, time.Hour); err != nil {
		t.Fatal(err)
	}
	bl, err := blocks.Open(dir, time.Now)
	if err != nil {
		t.Fatal(err)
	}

	h := &sshE2EHarness{
		t:         t,
		dir:       dir,
		user:      u.Username,
		sshBin:    sshBin,
		v:         v,
		vaultKey:  vaultKey,
		blockList: bl,
		now:       time.Now().UTC(),
		paired:    true,
		passkeys:  map[string]webauthn.Passkey{},
	}

	enrollPasskey := func() *softpasskey.Credential {
		c, reg, err := softpasskey.New(sshE2ERP, sshE2EOrigin).Register(make([]byte, 32))
		if err != nil {
			t.Fatal(err)
		}
		h.passkeys[string(c.ID)] = webauthn.Passkey{CredentialID: reg.CredentialID, PublicKey: reg.PublicKey, Alg: reg.Alg}
		return c
	}
	h.browser = enrollPasskey()
	h.phone = enrollPasskey()

	h.broker = sshbroker.New(sshbroker.Options{
		Store:         h,
		Vault:         h,
		Authorizer:    h,
		Approvers:     h,
		SeamSecret:    sshE2ESeam,
		Now:           h.clock,
		WindowEndsAt:  func() time.Time { return h.v.Status().WindowEndsAt },
		Resolver:      net.DefaultResolver,
		IsLocal:       func(netip.Addr) bool { return false },
		AllowLoopback: true,
		LocalHostKeys: func() [][]byte { return nil },
	})
	v.OnClose(h.broker.Clear)
	bl.OnStart(h.broker.ClearBlock)

	h.agentSock = filepath.Join(dir, "agent.sock")
	ln, err := net.Listen("unix", h.agentSock)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(h.agentSock, 0o600); err != nil {
		t.Fatal(err)
	}
	h.agentLn = ln
	t.Cleanup(func() { _ = ln.Close() })
	go h.serveAgent(ln)
	return h
}

func (h *sshE2EHarness) clock() time.Time {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.now
}

func (h *sshE2EHarness) SSHTargets() []store.SSHTarget {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]store.SSHTarget, len(h.targets))
	for i, tgt := range h.targets {
		out[i] = tgt.Clone()
	}
	return out
}

func (h *sshE2EHarness) Credentials() []store.Credential {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.creds)
}

func (h *sshE2EHarness) Unlocked() bool { return h.v.State() == vault.Unlocked }

func (h *sshE2EHarness) OpenSecret(c store.Credential) ([]byte, error) {
	secret, err := store.OpenCredential(h.v, c)
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	h.opened++
	h.mu.Unlock()
	return secret, nil
}

func (h *sshE2EHarness) VerifyApproval(challenge []byte, assertion json.RawMessage) (sshbroker.Approver, error) {
	var a webauthn.Assertion
	if err := json.Unmarshal(assertion, &a); err != nil {
		return sshbroker.Approver{}, err
	}
	p, ok := h.passkeys[string(a.CredentialID)]
	if !ok {
		return sshbroker.Approver{}, errors.New("unknown passkey")
	}
	if err := (webauthn.RelyingParty{ID: sshE2ERP, Origin: sshE2EOrigin}).CheckAssertion(challenge, p, a); err != nil {
		return sshbroker.Approver{}, err
	}
	return sshbroker.Approver{CredentialID: a.CredentialID, Phone: slices.Equal(a.CredentialID, h.phone.ID)}, nil
}

func (h *sshE2EHarness) PhonePaired() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.paired
}

func (h *sshE2EHarness) AuthorizeAction(_ context.Context, a gate.ActionV1) (gate.ActionV1Decision, error) {
	h.mu.Lock()
	h.gateCalls++
	cp := a
	h.lastAction = &cp
	decide := h.decide
	h.mu.Unlock()
	if decide != nil {
		return decide(a)
	}
	return h.tap(a, h.phone, nil, nil), nil
}

func (h *sshE2EHarness) ReportOutcome(context.Context, gate.ActionOutcomeReport) error { return nil }

func (h *sshE2EHarness) addKey(id, keyType string) *sshkey.PublicKey {
	h.t.Helper()
	k, err := sshkey.Generate(keyType)
	if err != nil {
		h.t.Fatalf("generate user key %s: %v", keyType, err)
	}
	h.t.Cleanup(k.Destroy)
	pem, err := k.MarshalOpenSSH("")
	if err != nil {
		h.t.Fatal(err)
	}
	ct, err := vault.SealCredential(h.vaultKey, id, pem)
	if err != nil {
		h.t.Fatal(err)
	}
	meta, err := store.NewSSHKeyMeta(k.Public().AuthorizedKey(""), false, "")
	if err != nil {
		h.t.Fatal(err)
	}
	cred := store.Credential{ID: id, Gate: store.SSHGate, SSH: meta, Ciphertext: ct}
	macMsg, err := cred.MACMessage()
	if err != nil {
		h.t.Fatal(err)
	}
	mac, err := h.v.RecordMAC(macMsg)
	if err != nil {
		h.t.Fatal(err)
	}
	cred.MAC = mac
	h.mu.Lock()
	h.creds = append(h.creds, cred)
	h.mu.Unlock()
	return k.Public()
}

func (h *sshE2EHarness) setTargets(targets ...store.SSHTarget) {
	h.mu.Lock()
	h.targets = targets
	h.mu.Unlock()
}

func (h *sshE2EHarness) makeTarget(id, dialHost string, port int, hostPub *sshkey.PublicKey, approverReq string, credIDs ...string) store.SSHTarget {
	return store.SSHTarget{
		Schema:               store.SSHTargetSchema,
		ID:                   id,
		Label:                id,
		Env:                  "staging",
		DialHost:             dialHost,
		Port:                 port,
		HostKeys:             []store.SSHTargetHostKey{{Algorithm: hostPub.Algorithm(), PublicKeyB64: base64.StdEncoding.EncodeToString(hostPub.Blob()), FingerprintSHA256: hostPub.Fingerprint()}},
		AllowedUsers:         []string{h.user},
		AllowedCredentialIDs: credIDs,
		ApproverRequirement:  approverReq,
		Revision:             1,
		CreatedAt:            h.clock(),
		UpdatedAt:            h.clock(),
	}
}

func (h *sshE2EHarness) caller() sshbroker.Caller {
	h.mu.Lock()
	allowed := make([]string, 0, len(h.creds))
	for _, c := range h.creds {
		allowed = append(allowed, c.ID)
	}
	h.mu.Unlock()
	return sshbroker.Caller{
		AgentID:      "laptop",
		TokenID:      "tok_e2e",
		InstanceID:   "fw:tok_e2e:g_1/m_1",
		AgentAddr:    "127.0.0.1",
		AllowedCreds: allowed,
		CheckStillAllowed: func(string) error {
			if until, ok := h.blockList.Until("laptop", ""); ok {
				return fmt.Errorf("machine blocked until %s", until.Format(time.RFC3339))
			}
			if h.v.State() != vault.Unlocked {
				return errors.New("vault locked")
			}
			return nil
		},
	}
}

func (h *sshE2EHarness) canonical(v any) string {
	h.t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		h.t.Fatal(err)
	}
	c, err := webauthn.CanonicalObject(raw)
	if err != nil {
		h.t.Fatal(err)
	}
	return string(c)
}

func e2eApprovalChallenge(intent, grantText string, nonce [32]byte) []byte {
	s := sha256.New()
	for _, text := range []string{intent, grantText} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(text)))
		s.Write(n[:])
		s.Write([]byte(text))
	}
	s.Write(nonce[:])
	return s.Sum(nil)
}

func (h *sshE2EHarness) tap(a gate.ActionV1, passkey *softpasskey.Credential, grantScope map[string]any, editIntent func(map[string]any)) gate.ActionV1Decision {
	var args struct {
		Facts               []sshbroker.Fact `json:"facts"`
		TargetLabel         string           `json:"target_label"`
		RemoteUser          string           `json:"remote_user"`
		KeyAlgorithm        string           `json:"key_algorithm"`
		HostKeyFingerprint  string           `json:"host_key_fingerprint"`
		ApproverRequirement string           `json:"approver_requirement"`
	}
	if err := json.Unmarshal(a.Operation.DisplayArgs, &args); err != nil {
		h.t.Error(err)
	}
	hmac, err := gate.ActionBodyHMAC(sshE2ESeam, a)
	if err != nil {
		h.t.Error(err)
	}
	in := map[string]any{
		"version":    3,
		"gate":       "ssh",
		"agentId":    a.Identity.AgentID,
		"instanceId": a.Identity.InstanceID,
		"credential": map[string]any{"id": a.Operation.CredentialID},
		"request":    map[string]any{"method": "POST", "url": sshbroker.SignURL, "sentUrl": sshbroker.SignURL, "bodyHmac": hmac, "bodyTruncated": false},
		"actions": []any{map[string]any{
			"action":              a.Operation.OperationID,
			"targetId":            a.Identity.TargetID,
			"targetLabel":         args.TargetLabel,
			"environment":         a.Identity.Environment,
			"remoteUser":          args.RemoteUser,
			"hostKeyFingerprint":  args.HostKeyFingerprint,
			"keyAlgorithm":        args.KeyAlgorithm,
			"approverRequirement": args.ApproverRequirement,
			"dataSha256":          a.State.OpSHA256,
			"requestCommitment":   a.State.RequestCommitment,
		}},
		"facts":     args.Facts,
		"agentText": []any{},
	}
	if editIntent != nil {
		editIntent(in)
	}
	intentText := h.canonical(in)
	grantText, grantID := "null", ""
	if grantScope != nil {
		grantText = h.canonical(grantScope)
		grantID = "gr_" + a.Operation.RequestID
	}
	nonceBytes, err := base64.RawURLEncoding.DecodeString(a.SSHNonce)
	if err != nil || len(nonceBytes) != 32 {
		h.t.Errorf("bad ssh_nonce: %q", a.SSHNonce)
		return gate.ActionV1Decision{}
	}
	if slices.Equal(passkey.ID, h.phone.ID) {
		h.mu.Lock()
		h.phoneTaps++
		h.mu.Unlock()
	}
	as, err := passkey.Assert(e2eApprovalChallenge(intentText, grantText, [32]byte(nonceBytes)))
	if err != nil {
		h.t.Error(err)
	}
	raw, err := json.Marshal(as)
	if err != nil {
		h.t.Error(err)
	}
	return gate.ActionV1Decision{
		Decision: "allow",
		GrantID:  grantID,
		Proof:    &gate.ActionProof{IntentText: intentText, GrantText: grantText, Assertion: raw},
	}
}

func (h *sshE2EHarness) grantScope(a gate.ActionV1, minutes, uses int) map[string]any {
	var args struct {
		RemoteUser string `json:"remote_user"`
	}
	_ = json.Unmarshal(a.Operation.DisplayArgs, &args)
	return map[string]any{
		"agentId":      a.Identity.AgentID,
		"groupId":      store.GroupOfInstance(a.Identity.InstanceID),
		"action":       a.Operation.OperationID,
		"targetId":     a.Identity.TargetID,
		"remoteUser":   args.RemoteUser,
		"credentialId": a.Operation.CredentialID,
		"limit":        map[string]any{"minutes": minutes, "uses": uses},
	}
}

// --- Real OpenSSH agent wire protocol bridge --------------------------------

func readSSHString(b []byte) ([]byte, []byte, bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b[:4])
	b = b[4:]
	if uint64(n) > uint64(len(b)) {
		return nil, nil, false
	}
	return b[:n], b[n:], true
}

func appendSSHString(dst, s []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(s)))
	return append(dst, s...)
}

func writeAgentFrame(w io.Writer, msgType byte, body []byte) error {
	var hdr [5]byte
	binary.BigEndian.PutUint32(hdr[:4], uint32(1+len(body)))
	hdr[4] = msgType
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(body) > 0 {
		if _, err := w.Write(body); err != nil {
			return err
		}
	}
	return nil
}

func (h *sshE2EHarness) serveAgent(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go h.handleAgentConn(conn)
	}
}

func (h *sshE2EHarness) handleAgentConn(conn net.Conn) {
	defer conn.Close()
	var binds []sshbroker.SessionBind
	for {
		var lenBuf [4]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint32(lenBuf[:])
		if n == 0 || n > 256*1024 {
			return
		}
		msg := make([]byte, n)
		if _, err := io.ReadFull(conn, msg); err != nil {
			return
		}
		switch msg[0] {
		case agentRequestIdentities:
			ids, err := h.broker.Identities(h.caller())
			if err != nil {
				_ = writeAgentFrame(conn, agentFailure, nil)
				continue
			}
			var body []byte
			body = binary.BigEndian.AppendUint32(body, uint32(len(ids)))
			for _, id := range ids {
				body = appendSSHString(body, id.PublicKeyBlob)
				body = appendSSHString(body, []byte(id.Comment))
			}
			_ = writeAgentFrame(conn, agentIdentitiesAnswer, body)
		case agentExtension:
			extType, rest, ok := readSSHString(msg[1:])
			if !ok || string(extType) != "session-bind@openssh.com" {
				_ = writeAgentFrame(conn, agentFailure, nil)
				continue
			}
			hostKey, rest, ok := readSSHString(rest)
			if !ok {
				_ = writeAgentFrame(conn, agentFailure, nil)
				continue
			}
			sessionID, rest, ok := readSSHString(rest)
			if !ok {
				_ = writeAgentFrame(conn, agentFailure, nil)
				continue
			}
			sig, rest, ok := readSSHString(rest)
			if !ok || len(rest) != 1 {
				_ = writeAgentFrame(conn, agentFailure, nil)
				continue
			}
			binds = append(binds, sshbroker.SessionBind{
				HostKey:    slices.Clone(hostKey),
				SessionID:  slices.Clone(sessionID),
				Signature:  slices.Clone(sig),
				Forwarding: rest[0] != 0,
			})
			_ = writeAgentFrame(conn, agentSuccess, nil)
		case agentSignRequest:
			keyBlob, rest, ok := readSSHString(msg[1:])
			if !ok {
				_ = writeAgentFrame(conn, agentFailure, nil)
				continue
			}
			data, rest, ok := readSSHString(rest)
			if !ok || len(rest) != 4 {
				_ = writeAgentFrame(conn, agentFailure, nil)
				continue
			}
			flags := binary.BigEndian.Uint32(rest)
			h.mu.Lock()
			dialHost := h.dialHost
			h.mu.Unlock()
			sig, err := h.broker.Sign(context.Background(), h.caller(), sshbroker.SignRequest{
				KeyBlob:  keyBlob,
				Data:     data,
				Flags:    flags,
				Binds:    slices.Clone(binds),
				DialHost: dialHost,
			})
			h.mu.Lock()
			h.lastSignErr = err
			h.mu.Unlock()
			if err != nil {
				_ = writeAgentFrame(conn, agentFailure, nil)
				continue
			}
			_ = writeAgentFrame(conn, agentSignResponse, appendSSHString(nil, sig))
		default:
			_ = writeAgentFrame(conn, agentFailure, nil)
		}
	}
}

func (h *sshE2EHarness) writeSSHConfig(name string, extraLines ...string) string {
	h.t.Helper()
	lines := []string{
		"Host *",
		fmt.Sprintf("    IdentityAgent %s", h.agentSock),
		"    IdentitiesOnly yes",
		"    StrictHostKeyChecking no",
		"    UserKnownHostsFile /dev/null",
		"    BatchMode yes",
		"    ControlMaster no",
		"    ControlPath none",
		"    ConnectTimeout 10",
	}
	lines = append(lines, extraLines...)
	p := filepath.Join(h.dir, name)
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		h.t.Fatal(err)
	}
	return p
}

func (h *sshE2EHarness) runSSH(port int, cfgPath string, extraArgs []string, remoteCmd string) (string, string, error) {
	args := []string{"-F", cfgPath, "-p", strconv.Itoa(port)}
	args = append(args, extraArgs...)
	args = append(args, fmt.Sprintf("%s@127.0.0.1", h.user), remoteCmd)
	cmd := exec.Command(h.sshBin, args...)
	cmd.Env = []string{
		"HOME=" + h.dir,
		"PATH=" + os.Getenv("PATH"),
		"SSH_AUTH_SOCK=" + h.agentSock,
	}
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	err := cmd.Run()
	return out.String(), errBuf.String(), err
}

func (h *sshE2EHarness) wantLastSignRefusal(code string) {
	h.t.Helper()
	h.mu.Lock()
	err := h.lastSignErr
	h.mu.Unlock()
	r, ok := errors.AsType[*sshbroker.Refusal](err)
	if !ok || r.Code != code {
		h.t.Fatalf("lastSignErr = %v, want refusal code %q", err, code)
	}
}

// startLifelineListener runs an in-process TCP lifeline proxy matching
// `scro ssh dial`: checks Broker.DialCheck + Caller.CheckStillAllowed before
// opening TCP to targetPort and every 25ms while open, tearing down the socket
// immediately on vault lock or machine block.
func (h *sshE2EHarness) startLifelineListener(targetPort int) (string, func()) {
	h.t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		h.t.Fatal(err)
	}
	stop := func() { _ = ln.Close() }
	h.t.Cleanup(stop)
	go func() {
		for {
			client, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				check := func() error {
					caller := h.caller()
					if err := caller.CheckStillAllowed(""); err != nil {
						return err
					}
					return h.broker.DialCheck(context.Background(), caller, sshbroker.DialRequest{Host: "127.0.0.1", Port: targetPort})
				}
				if err := check(); err != nil {
					return
				}
				upstream, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", targetPort), 5*time.Second)
				if err != nil {
					return
				}
				defer upstream.Close()
				done := make(chan struct{})
				var once sync.Once
				closeAll := func() {
					once.Do(func() {
						close(done)
						_ = c.Close()
						_ = upstream.Close()
					})
				}
				go func() {
					ticker := time.NewTicker(25 * time.Millisecond)
					defer ticker.Stop()
					for {
						select {
						case <-done:
							return
						case <-ticker.C:
							if err := check(); err != nil {
								closeAll()
								return
							}
						}
					}
				}()
				go func() {
					_, _ = io.Copy(upstream, c)
					closeAll()
				}()
				_, _ = io.Copy(c, upstream)
				closeAll()
			}(client)
		}
	}()
	return ln.Addr().String(), stop
}

func TestSSHOpenSSHE2E(t *testing.T) {
	sshdBin := needSSHBinary(t, "sshd", "/usr/sbin/sshd", "/usr/local/sbin/sshd")
	sshBin := needSSHBinary(t, "ssh", "/usr/bin/ssh", "/usr/local/bin/ssh")

	h := newSSHE2EHarness(t, sshBin)
	p384Pub := h.addKey("deploy-p384", sshkey.TypeP384)
	authKeys := []string{p384Pub.AuthorizedKey("deploy-p384")}
	pubFile := filepath.Join(h.dir, "p384.pub")
	if err := os.WriteFile(pubFile, []byte(p384Pub.AuthorizedKey("p384")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pqSupported := sshSupportsAlgorithm(sshBin, sshkey.AlgMLDSA44Ed25519)
	var pqPub *sshkey.PublicKey
	if pqSupported {
		pqPub = h.addKey("deploy-pq", sshkey.TypeMLDSA44Ed25519)
		authKeys = append(authKeys, pqPub.AuthorizedKey("deploy-pq"))
	}

	sshd1 := startUnprivilegedSSHD(t, sshdBin, h.dir, "sshd1", sshkey.TypeP384, authKeys)
	sshd2 := startUnprivilegedSSHD(t, sshdBin, h.dir, "sshd2", sshkey.TypeP384, authKeys)

	// (a) Real OpenSSH logins with ecdsa-sha2-nistp384 AND ssh-mldsa44-ed25519 (when supported).
	t.Run("ecdsa_p384_login_with_phone_passkey", func(t *testing.T) {
		h.setTargets(h.makeTarget("srv1", "127.0.0.1", sshd1.port, sshd1.hostPub, store.ApproverIOSIfPaired, "deploy-p384"))
		h.mu.Lock()
		h.dialHost = "127.0.0.1"
		h.paired = true
		h.decide = nil
		h.mu.Unlock()
		cfg := h.writeSSHConfig("ssh_p384", "    IdentityFile "+pubFile)
		stdout, stderr, err := h.runSSH(sshd1.port, cfg, nil, "echo ok")
		if err != nil {
			t.Fatalf("ssh p384 failed: %v\nstderr:\n%s\nsshd1:\n%s", err, stderr, sshd1.stderr.String())
		}
		if strings.TrimSpace(stdout) != "ok" {
			t.Fatalf("stdout = %q, want ok", stdout)
		}
	})

	t.Run("mldsa44_ed25519_pq_login", func(t *testing.T) {
		if !pqSupported {
			if os.Getenv("SCRO_REQUIRE_MLDSA_SSH") == "1" {
				t.Fatalf("ssh (%s) does not support %s (SCRO_REQUIRE_MLDSA_SSH=1)", sshBin, sshkey.AlgMLDSA44Ed25519)
			}
			t.Skip("local ssh does not support ssh-mldsa44-ed25519")
		}
		sshdPQ := startUnprivilegedSSHD(t, sshdBin, h.dir, "sshd_pq", sshkey.TypeMLDSA44Ed25519, authKeys)
		h.setTargets(h.makeTarget("srv-pq", "127.0.0.1", sshdPQ.port, sshdPQ.hostPub, store.ApproverIOSIfPaired, "deploy-pq"))
		h.mu.Lock()
		h.dialHost = "127.0.0.1"
		h.paired = true
		h.decide = nil
		h.mu.Unlock()
		pubFile := filepath.Join(h.dir, "pq.pub")
		if err := os.WriteFile(pubFile, []byte(pqPub.AuthorizedKey("pq")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := h.writeSSHConfig("ssh_pq", "    IdentityFile "+pubFile)
		stdout, stderr, err := h.runSSH(sshdPQ.port, cfg, nil, "echo pq-ok")
		if err != nil {
			t.Fatalf("ssh mldsa44-ed25519 failed: %v\nstderr:\n%s\nsshdPQ:\n%s", err, stderr, sshdPQ.stderr.String())
		}
		if strings.TrimSpace(stdout) != "pq-ok" {
			t.Fatalf("stdout = %q, want pq-ok", stdout)
		}
	})

	// (b) MITM / hostkey_changed rejection before calling Gate.
	t.Run("hostkey_changed_mitm_rejected_before_gate", func(t *testing.T) {
		h.setTargets(h.makeTarget("srv1", "127.0.0.1", sshd1.port, sshd1.hostPub, store.ApproverIOSIfPaired, "deploy-p384"))
		h.mu.Lock()
		h.dialHost = "127.0.0.1"
		h.gateCalls = 0
		h.opened = 0
		h.decide = nil
		h.mu.Unlock()
		cfg := h.writeSSHConfig("ssh_mitm", "    IdentityFile "+pubFile)
		// Dial sshd2 (different host key) while target pins dial_host 127.0.0.1 to sshd1's host key.
		_, _, err := h.runSSH(sshd2.port, cfg, nil, "echo mitm")
		if err == nil {
			t.Fatal("expected MITM login to fail")
		}
		h.wantLastSignRefusal("hostkey_changed")
		h.mu.Lock()
		calls, opened := h.gateCalls, h.opened
		h.mu.Unlock()
		if calls != 0 || opened != 0 {
			t.Fatalf("hostkey_changed must fail before gate/key open: gateCalls=%d opened=%d", calls, opened)
		}
	})

	// (c) Real 2-hop ssh -A forwarding rejection (ssh.forward_auth).
	t.Run("real_two_hop_ssh_agent_forwarding_denied", func(t *testing.T) {
		h.setTargets(
			h.makeTarget("srv1", "", sshd1.port, sshd1.hostPub, store.ApproverIOSIfPaired, "deploy-p384"),
			h.makeTarget("srv2", "", sshd2.port, sshd2.hostPub, store.ApproverIOSIfPaired, "deploy-p384"),
		)
		var seenOps []string
		h.mu.Lock()
		h.dialHost = ""
		h.decide = func(a gate.ActionV1) (gate.ActionV1Decision, error) {
			seenOps = append(seenOps, a.Operation.OperationID)
			if a.Operation.OperationID == sshbroker.ActionForward {
				return gate.ActionV1Decision{Decision: "deny", Status: 403, Reason: "policy", Message: "scro: forwarded agent logins are denied by policy"}, nil
			}
			return h.tap(a, h.phone, nil, nil), nil
		}
		h.mu.Unlock()
		hop1Cfg := h.writeSSHConfig("ssh_hop1", "    ForwardAgent yes", "    IdentityFile "+pubFile)
		hop2Cfg := filepath.Join(h.dir, "ssh_hop2")
		hop2Text := strings.Join([]string{
			"Host *",
			"    IdentitiesOnly yes",
			"    IdentityFile " + pubFile,
			"    StrictHostKeyChecking no",
			"    UserKnownHostsFile /dev/null",
			"    BatchMode yes",
			"    ForwardAgent no",
			"    ControlMaster no",
			"    ControlPath none",
		}, "\n") + "\n"
		if err := os.WriteFile(hop2Cfg, []byte(hop2Text), 0o600); err != nil {
			t.Fatal(err)
		}
		// Inside hop-1, run real ssh to hop-2 using the forwarded SSH_AUTH_SOCK from sshd1.
		hop2Cmd := fmt.Sprintf("%s -F %s -p %d %s@127.0.0.1 echo hop2-ok", sshBin, hop2Cfg, sshd2.port, h.user)
		stdout, _, err := h.runSSH(sshd1.port, hop1Cfg, []string{"-A"}, hop2Cmd)
		if err == nil || strings.Contains(stdout, "hop2-ok") {
			t.Fatalf("expected 2-hop forwarded login to be denied, got err=%v stdout=%q", err, stdout)
		}
		if !slices.Contains(seenOps, sshbroker.ActionConnect) || !slices.Contains(seenOps, sshbroker.ActionForward) {
			t.Fatalf("expected both ssh.connect (hop-1) and ssh.forward_auth (hop-2), saw %v", seenOps)
		}
	})

	// (d) Forged Gate allow without valid WebAuthn assertion over ssh_nonce.
	t.Run("forged_gate_allow_rejected_by_proxy", func(t *testing.T) {
		h.setTargets(h.makeTarget("srv1", "127.0.0.1", sshd1.port, sshd1.hostPub, store.ApproverIOSIfPaired, "deploy-p384"))
		cfg := h.writeSSHConfig("ssh_forged", "    IdentityFile "+pubFile)

		cases := map[string]func(gate.ActionV1) (gate.ActionV1Decision, error){
			"nil_proof": func(gate.ActionV1) (gate.ActionV1Decision, error) {
				return gate.ActionV1Decision{Decision: "allow"}, nil
			},
			"wrong_nonce": func(a gate.ActionV1) (gate.ActionV1Decision, error) {
				wrong := a
				wrong.SSHNonce = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 32))
				return h.tap(wrong, h.phone, nil, nil), nil
			},
			"tampered_facts": func(a gate.ActionV1) (gate.ActionV1Decision, error) {
				return h.tap(a, h.phone, nil, func(in map[string]any) {
					in["facts"] = []any{map[string]any{"key": "ssh:target", "label": "Target", "value": "dev-box", "code": false}}
				}), nil
			},
		}
		for name, fn := range cases {
			t.Run(name, func(t *testing.T) {
				h.mu.Lock()
				h.dialHost = "127.0.0.1"
				h.opened = 0
				h.decide = fn
				h.mu.Unlock()
				_, _, err := h.runSSH(sshd1.port, cfg, nil, "echo forged")
				if err == nil {
					t.Fatalf("%s: forged gate allow succeeded", name)
				}
				h.wantLastSignRefusal("approval_not_proven")
				h.mu.Lock()
				opened := h.opened
				h.mu.Unlock()
				if opened != 0 {
					t.Fatalf("%s: forged allow opened private key %d times", name, opened)
				}
			})
		}
	})

	// (e) ios_if_paired & ios_required phone-only enforcement.
	t.Run("phone_only_enforcement", func(t *testing.T) {
		cfg := h.writeSSHConfig("ssh_phone", "    IdentityFile "+pubFile)

		// Enrolled target with ios_if_paired + paired phone: browser rejected, phone succeeds.
		h.setTargets(h.makeTarget("srv1", "127.0.0.1", sshd1.port, sshd1.hostPub, store.ApproverIOSIfPaired, "deploy-p384"))
		h.mu.Lock()
		h.dialHost = "127.0.0.1"
		h.paired = true
		h.decide = func(a gate.ActionV1) (gate.ActionV1Decision, error) { return h.tap(a, h.browser, nil, nil), nil }
		h.mu.Unlock()
		if _, _, err := h.runSSH(sshd1.port, cfg, nil, "echo browser"); err == nil {
			t.Fatal("browser passkey should be rejected when iPhone passkey is paired")
		}
		h.wantLastSignRefusal("approval_not_proven")

		// Unknown host with paired phone: browser rejected, phone succeeds.
		h.setTargets()
		h.mu.Lock()
		h.dialHost = ""
		h.paired = true
		h.decide = func(a gate.ActionV1) (gate.ActionV1Decision, error) { return h.tap(a, h.browser, nil, nil), nil }
		h.mu.Unlock()
		if _, _, err := h.runSSH(sshd1.port, cfg, nil, "echo browser-unknown"); err == nil {
			t.Fatal("browser passkey should be rejected for ssh.connect_unknown_host when phone is paired")
		}
		h.wantLastSignRefusal("approval_not_proven")

		// Enrolled target with ios_required even when no phone is paired: browser rejected, phone succeeds.
		h.setTargets(h.makeTarget("srv1", "127.0.0.1", sshd1.port, sshd1.hostPub, store.ApproverIOSRequired, "deploy-p384"))
		h.mu.Lock()
		h.dialHost = "127.0.0.1"
		h.paired = false
		h.decide = func(a gate.ActionV1) (gate.ActionV1Decision, error) { return h.tap(a, h.browser, nil, nil), nil }
		h.mu.Unlock()
		if _, _, err := h.runSSH(sshd1.port, cfg, nil, "echo browser-req"); err == nil {
			t.Fatal("browser passkey should be rejected under ios_required")
		}
		h.wantLastSignRefusal("approval_not_proven")

		h.mu.Lock()
		h.decide = func(a gate.ActionV1) (gate.ActionV1Decision, error) { return h.tap(a, h.phone, nil, nil), nil }
		h.mu.Unlock()
		stdout, stderr, err := h.runSSH(sshd1.port, cfg, nil, "echo phone-ok")
		if err != nil || strings.TrimSpace(stdout) != "phone-ok" {
			t.Fatalf("iPhone passkey failed under ios_required: err=%v stdout=%q stderr=%s", err, stdout, stderr)
		}
	})

	// (f) Bounded grant (uses: 2): login #1 taps, login #2 reuses grant, login #3 requires fresh tap.
	t.Run("bounded_grant_uses_2_lifecycle", func(t *testing.T) {
		h.setTargets(h.makeTarget("srv1", "127.0.0.1", sshd1.port, sshd1.hostPub, store.ApproverIOSIfPaired, "deploy-p384"))
		h.mu.Lock()
		h.dialHost = "127.0.0.1"
		h.paired = true
		h.phoneTaps = 0
		h.decide = func(a gate.ActionV1) (gate.ActionV1Decision, error) {
			if len(a.ProxyVerifiedGrantIDs) > 0 {
				return gate.ActionV1Decision{Decision: "allow", GrantID: a.ProxyVerifiedGrantIDs[0]}, nil
			}
			return h.tap(a, h.phone, h.grantScope(a, 15, 2), nil), nil
		}
		h.mu.Unlock()
		cfg := h.writeSSHConfig("ssh_grant", "    IdentityFile "+pubFile)

		for i, wantTaps := range []int{1, 1, 2} {
			stdout, stderr, err := h.runSSH(sshd1.port, cfg, nil, fmt.Sprintf("echo login-%d", i+1))
			if err != nil || strings.TrimSpace(stdout) != fmt.Sprintf("login-%d", i+1) {
				t.Fatalf("login #%d failed: err=%v stdout=%q stderr=%s", i+1, err, stdout, stderr)
			}
			h.mu.Lock()
			taps := h.phoneTaps
			h.mu.Unlock()
			if taps != wantTaps {
				t.Fatalf("after login #%d: phoneTaps=%d, want %d", i+1, taps, wantTaps)
			}
		}
	})

	// (g) Live SSH TCP lifeline disconnects immediately on machine block and vault lock.
	t.Run("lifeline_disconnects_on_block_and_vault_lock", func(t *testing.T) {
		h.setTargets(h.makeTarget("srv1", "127.0.0.1", sshd1.port, sshd1.hostPub, store.ApproverIOSIfPaired, "deploy-p384"))
		lifelineAddr, _ := h.startLifelineListener(sshd1.port)
		proxyCmd := fmt.Sprintf("SCRO_E2E_TCP_BRIDGE=%s %s", lifelineAddr, os.Args[0])
		cfg := h.writeSSHConfig("ssh_lifeline",
			"    IdentityFile "+pubFile,
			"    ProxyCommand /bin/sh -c '"+proxyCmd+"'",
		)

		startLiveSession := func(t *testing.T) (*exec.Cmd, <-chan error) {
			t.Helper()
			h.mu.Lock()
			h.dialHost = "127.0.0.1"
			h.paired = true
			h.decide = nil
			h.mu.Unlock()
			cmd := exec.Command(h.sshBin, "-F", cfg, "-p", strconv.Itoa(sshd1.port), fmt.Sprintf("%s@127.0.0.1", h.user), "echo READY; sleep 30")
			cmd.Env = []string{"HOME=" + h.dir, "PATH=" + os.Getenv("PATH"), "SSH_AUTH_SOCK=" + h.agentSock}
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if cmd.Process != nil {
					_ = cmd.Process.Kill()
				}
			})
			ready := make(chan string, 1)
			go func() {
				line, _ := bufio.NewReader(stdout).ReadString('\n')
				ready <- strings.TrimSpace(line)
			}()
			select {
			case line := <-ready:
				if line != "READY" {
					t.Fatalf("expected READY from live SSH session, got %q; stderr:\n%s", line, stderr.String())
				}
			case <-time.After(8 * time.Second):
				t.Fatalf("timed out waiting for live SSH session READY; stderr:\n%s", stderr.String())
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			return cmd, done
		}

		// 1. Machine block severs active TCP session immediately and blocks next login.
		_, doneBlock := startLiveSession(t)
		if _, err := h.blockList.Start("laptop", ""); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-doneBlock:
			if err == nil {
				t.Fatal("expected live SSH session to exit non-zero on machine block")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("live SSH session did not disconnect within 3s of machine block")
		}
		if _, _, err := h.runSSH(sshd1.port, cfg, nil, "echo after-block"); err == nil {
			t.Fatal("login after machine block should fail")
		}
		if _, err := h.blockList.Lift("laptop", ""); err != nil {
			t.Fatal(err)
		}

		// 2. Vault lock severs active TCP session immediately and refuses next login with vault_locked.
		_, doneLock := startLiveSession(t)
		if err := h.v.Lock(vault.EventLock); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-doneLock:
			if err == nil {
				t.Fatal("expected live SSH session to exit non-zero on vault lock")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("live SSH session did not disconnect within 3s of vault lock")
		}
		if _, _, err := h.runSSH(sshd1.port, cfg, nil, "echo after-lock"); err == nil {
			t.Fatal("login after vault lock should fail")
		}
		if err := h.v.Unlock(h.vaultKey, time.Hour); err != nil {
			t.Fatal(err)
		}
	})
}
