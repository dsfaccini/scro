// Command scro-proxy-testkit sets up a running test broker for an end-to-end
// test: it plays the person at the vault page with a software passkey. Test
// tooling only (D96).
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/testing/brokeradmin"
	"github.com/dsfaccini/scro/proxy/internal/testing/softpasskey"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

const usage = `usage: scro-proxy-testkit <command> [flags]

commands:
  bootstrap  set up the vault, unlock it, store one or more GitHub
             credentials and, with --llm-key, provider keys in one
             credential.put_many, mint a machine token for all of them; prints
             {token, agent_id, https_proxy, ca_pem_path, credential_id,
             credential_ids} as JSON
  unlock     open a window with the passkey in the state file
  lock       lock the vault with the passkey in the state file
  set-credentials
             replace a machine token's credentials with token.set_credentials;
             the token keeps its secret and expiry
  offer      make a software passkey that approves only, offer it to a proxy
             process with SCRO_PROXY_PASSKEY_OFFERS=on, write it to a state
             file, print the code, and wait until a person adds it on the
             vault page
  store-before-gate
             write a credential with no gate into a stopped proxy process's
             state.json, sealed and MACed under the vault key, as one stored
             before its preset gained a gate (C315), which credential.put
             refuses since

Run a command with -h for its flags. The state file holds a software
passkey's private key: test material only.
`

// timeout bounds one command, including the wait for the proxy process to answer.
const timeout = time.Minute

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var err error
	switch os.Args[1] {
	case "bootstrap":
		err = bootstrap(ctx, os.Args[2:], os.Stdout)
	case "unlock":
		err = unlock(ctx, os.Args[2:])
	case "lock":
		err = lock(ctx, os.Args[2:])
	case "set-credentials":
		err = setCredentials(ctx, os.Args[2:])
	case "offer":
		// offer waits for the person, longer than timeout; it bounds itself.
		err = offer(context.Background(), os.Args[2:], os.Stdout, os.Stderr)
	case "store-before-gate":
		err = storeBeforeGate(os.Args[2:])
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if errors.Is(err, flag.ErrHelp) {
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "scro-proxy-testkit %s: %v\n", os.Args[1], err)
		os.Exit(1)
	}
}

// state is the testkit state file: where the proxy process is and a passkey on
// its list, the one that set it up or one an offer added. A passkey that
// approves only has no PRF salt and no wrapped vault key, and the file omits
// both. The gate's e2e and canary runner read admin, origin and passkey
// (CANARY_TESTKIT_STATE).
type state struct {
	Admin           string             `json:"admin"`
	Origin          string             `json:"origin"`
	Name            string             `json:"name"`
	Passkey         softpasskey.Saved  `json:"passkey"`
	PRFSalt         webauthn.Base64URL `json:"prf_salt,omitempty"`
	WrappedVaultKey webauthn.Base64URL `json:"wrapped_vault_key,omitempty"`
}

// Bootstrap prints this.
type bootstrapOutput struct {
	Token      string `json:"token"`
	AgentID    string `json:"agent_id"`
	HTTPSProxy string `json:"https_proxy"`
	CAPEMPath  string `json:"ca_pem_path"`
	// CredentialID is the first of CredentialIDs.
	CredentialID  string   `json:"credential_id"`
	CredentialIDs []string `json:"credential_ids"`
}

// repeated is a flag that may be given several times, in order.
type repeated []string

func (r *repeated) String() string     { return strings.Join(*r, ",") }
func (r *repeated) Set(v string) error { *r = append(*r, v); return nil }

// credentialFlags pairs the i-th --github-token with the i-th --credential-id.
// One token with no --credential-id uses defaultCredentialID; several need a
// group.
func credentialFlags(secrets, ids repeated, group string) ([]string, error) {
	if len(secrets) == 0 {
		return nil, errors.New("--github-token is required")
	}
	if len(ids) == 0 && len(secrets) == 1 {
		ids = repeated{defaultCredentialID}
	}
	if len(ids) != len(secrets) {
		return nil, fmt.Errorf("--credential-id given %d times for %d --github-token; give one per token, in the same order", len(ids), len(secrets))
	}
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			return nil, fmt.Errorf("--credential-id %q given twice", id)
		}
		seen[id] = true
	}
	if len(secrets) > 1 && group == "" {
		return nil, errors.New("--group is required with more than one --github-token")
	}
	return ids, nil
}

// checkGateFlag returns the gate the GitHub credentials carry: the GitHub
// preset's, which --gate, when given, must name (C4).
func checkGateFlag(given *string, presetGate string) (string, error) {
	if presetGate == "" {
		return "", errors.New("the proxy process's GitHub preset names no gate")
	}
	if given != nil && *given != presetGate {
		return "", fmt.Errorf("--gate %q: a GitHub credential carries its preset's gate, %s (C4)", *given, presetGate)
	}
	return presetGate, nil
}

// llmKey is one --llm-key: a provider key stored under its preset's name.
type llmKey struct {
	preset, secret string
}

// llmKeyFlags parses each --llm-key PRESET=SECRET. The preset names the
// credential, so each preset appears once and no GitHub credential id is
// reused; the github preset is refused, since credential.put_many refuses its
// hosts (D134).
func llmKeyFlags(keys repeated, githubIDs []string) ([]llmKey, error) {
	seen := map[string]bool{}
	for _, id := range githubIDs {
		seen[id] = true
	}
	var out []llmKey
	for _, k := range keys {
		preset, secret, ok := strings.Cut(k, "=")
		if !ok || preset == "" || secret == "" {
			return nil, errors.New("--llm-key must be PRESET=SECRET, e.g. openai=sk-fake")
		}
		if preset == "github" {
			return nil, errors.New("--llm-key github: credential.put_many refuses GitHub preset hosts (D134); use --github-token")
		}
		if seen[preset] {
			return nil, fmt.Errorf("--llm-key %s: the credential id %q is given twice", preset, preset)
		}
		seen[preset] = true
		out = append(out, llmKey{preset, secret})
	}
	return out, nil
}

const defaultCredentialID = "github-main"

func bootstrap(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("bootstrap", flag.ContinueOnError)
	adminURL := fs.String("admin", "", "vault listener URL, e.g. http://127.0.0.1:8081")
	origin := fs.String("origin", "", "the proxy process's SCRO_PROXY_VAULT_ORIGIN, e.g. https://vault.test")
	logPath := fs.String("log", "", "the proxy process's JSON log file, read for the setup code")
	claimStdin := fs.Bool("claim-stdin", false, "read the hosted claim secret from stdin")
	statePath := fs.String("state", "", "testkit state file to create (mode 0600)")
	var secrets, credIDs repeated
	fs.Var(&secrets, "github-token", "fake GitHub token stored as a credential's secret; repeat for several credentials, paired in order with --credential-id")
	agentID := fs.String("agent-id", "", "machine name for the machine token")
	gateFlag := fs.String("gate", "", "the gate the GitHub credentials carry; must be the GitHub preset's (default: the preset's)")
	cidr := fs.String("cidr", "127.0.0.1/32", "source CIDR for the machine token")
	window := fs.Duration("window", time.Hour, "unlock window")
	ttl := fs.Duration("ttl", 24*time.Hour, "machine token TTL")
	proxyAddr := fs.String("proxy", "127.0.0.1:8080", "the proxy listener host:port, for https_proxy")
	fs.Var(&credIDs, "credential-id", "credential id for the --github-token at the same position (default "+defaultCredentialID+" for a single token)")
	group := fs.String("group", "", "credential group for every credential; required with more than one --github-token")
	var llmKeys repeated
	fs.Var(&llmKeys, "llm-key", "PRESET=SECRET: a fake provider key stored with that preset, no gate and the preset's name as credential id, all in one credential.put_many; repeat for several")
	if err := fs.Parse(args); err != nil {
		return err
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	for _, name := range []string{"admin", "origin", "state", "github-token", "agent-id"} {
		if !set[name] {
			return fmt.Errorf("--%s is required", name)
		}
	}
	if *claimStdin == (*logPath != "") {
		return errors.New("specify exactly one of --log or --claim-stdin")
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	if _, _, err := net.SplitHostPort(*proxyAddr); err != nil {
		return errors.New("--proxy must be host:port")
	}
	ids, err := credentialFlags(secrets, credIDs, *group)
	if err != nil {
		return err
	}
	keys, err := llmKeyFlags(llmKeys, ids)
	if err != nil {
		return err
	}

	c, err := brokeradmin.New(strings.TrimSuffix(*adminURL, "/"), *origin)
	if err != nil {
		return err
	}
	st, err := c.WaitReady(ctx)
	if err != nil {
		return err
	}
	if !st.SetupNeeded {
		return fmt.Errorf("the vault is %s, not waiting for setup", st.Vault)
	}
	// The GitHub preset and its gate are checked before the vault is set up.
	preset, err := c.Preset(ctx, "github")
	if err != nil {
		return err
	}
	var given *string
	if set["gate"] {
		given = gateFlag
	}
	gate, err := checkGateFlag(given, preset.Gate)
	if err != nil {
		return err
	}
	// Each --llm-key's preset must exist before the vault is set up.
	var llmCreds []brokeradmin.Credential
	for _, k := range keys {
		pr, err := c.Preset(ctx, k.preset)
		if err != nil {
			return fmt.Errorf("--llm-key: %w", err)
		}
		llmCreds = append(llmCreds, brokeradmin.Credential{ID: k.preset, Secret: []byte(k.secret), Allow: pr.Allow, Deny: pr.Deny, Inject: pr.Inject, Env: pr.Env})
	}
	var code string
	if *claimStdin {
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 128))
		if err != nil || len(raw) == 128 {
			return errors.New("could not read the hosted claim secret")
		}
		code = strings.TrimSpace(string(raw))
		clear(raw)
	} else {
		code, err = waitSetupCode(ctx, *logPath)
		if err != nil {
			return err
		}
	}
	// Create the state file first so a broker that gets set up is never left
	// without the passkey that can unlock it.
	f, err := os.OpenFile(*statePath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("state file: %w", err)
	}
	f.Close()
	p, err := c.Setup(ctx, code, "scro-proxy-testkit")
	if err != nil {
		os.Remove(*statePath)
		return err
	}
	s := state{Admin: c.Base, Origin: *origin, Name: p.Name, PRFSalt: p.PRFSalt, WrappedVaultKey: p.WrappedVaultKey}
	// Every assertion raises the sign count, which the proxy process checks; save
	// after each one.
	if err := s.save(*statePath, p); err != nil {
		return err
	}
	if err := c.Unlock(ctx, p, *window); err != nil {
		return err
	}
	if err := s.save(*statePath, p); err != nil {
		return err
	}
	for i, id := range ids {
		err = c.PutCredential(ctx, p, brokeradmin.Credential{
			ID: id, Secret: []byte(secrets[i]),
			Allow: preset.Allow, Deny: preset.Deny, Inject: preset.Inject, Env: preset.Env,
			Gate: gate, Group: *group,
		})
		if err != nil {
			return err
		}
		if err := s.save(*statePath, p); err != nil {
			return err
		}
	}
	if len(llmCreds) > 0 {
		if err := c.PutMany(ctx, p, llmCreds); err != nil {
			return err
		}
		if err := s.save(*statePath, p); err != nil {
			return err
		}
		for _, k := range keys {
			ids = append(ids, k.preset)
		}
	}
	token, err := c.Mint(ctx, p, *agentID, ids, *ttl, []string{*cidr})
	if err != nil {
		return err
	}
	if err := s.save(*statePath, p); err != nil {
		return err
	}
	caPEM, err := c.CAPEM(ctx)
	if err != nil {
		return err
	}
	caPath, err := filepath.Abs(filepath.Join(filepath.Dir(*statePath), "proxy-ca.pem"))
	if err != nil {
		return err
	}
	if err := os.WriteFile(caPath, caPEM, 0o644); err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(bootstrapOutput{
		Token:         token,
		AgentID:       *agentID,
		HTTPSProxy:    (&url.URL{Scheme: "https", User: url.UserPassword(*agentID, token), Host: *proxyAddr}).String(),
		CAPEMPath:     caPath,
		CredentialID:  ids[0],
		CredentialIDs: ids,
	})
}

// waitSetupCode reads the proxy process log until it holds a setup code or ctx ends.
// The proxy process logs it before its listeners answer, but the log file may be
// behind the status read.
func waitSetupCode(ctx context.Context, path string) (string, error) {
	for {
		raw, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("proxy process log: %w", err)
		}
		code, err := brokeradmin.SetupCode(bytes.NewReader(raw))
		if err == nil {
			return code, nil
		}
		select {
		case <-ctx.Done():
			return "", err
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func unlock(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("unlock", flag.ContinueOnError)
	statePath := fs.String("state", "", "testkit state file from bootstrap")
	window := fs.Duration("window", time.Hour, "unlock window")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, s, p, err := load(*statePath)
	if err != nil {
		return err
	}
	if len(p.WrappedVaultKey) == 0 {
		return errors.New("the state file's passkey approves only: it holds no wrapped vault key, so it cannot unlock")
	}
	if err := c.Unlock(ctx, p, *window); err != nil {
		return err
	}
	return s.save(*statePath, p)
}

func lock(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("lock", flag.ContinueOnError)
	statePath := fs.String("state", "", "testkit state file from bootstrap")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, s, p, err := load(*statePath)
	if err != nil {
		return err
	}
	if err := c.Lock(ctx, p); err != nil {
		return err
	}
	return s.save(*statePath, p)
}

func setCredentials(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("set-credentials", flag.ContinueOnError)
	statePath := fs.String("state", "", "testkit state file from bootstrap")
	tokenID := fs.String("token-id", "", "the machine token's id: the 11 characters after scro_")
	var ids repeated
	fs.Var(&ids, "credential", "a credential id the token may use; repeat for each, in order")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *tokenID == "" || len(ids) == 0 {
		return errors.New("--token-id and at least one --credential are required")
	}
	c, s, p, err := load(*statePath)
	if err != nil {
		return err
	}
	if err := c.SetCredentials(ctx, p, *tokenID, ids); err != nil {
		return err
	}
	return s.save(*statePath, p)
}

func load(path string) (*brokeradmin.Client, state, brokeradmin.Passkey, error) {
	if path == "" {
		return nil, state{}, brokeradmin.Passkey{}, errors.New("--state is required")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, state{}, brokeradmin.Passkey{}, fmt.Errorf("state file: %w", err)
	}
	var s state
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, state{}, brokeradmin.Passkey{}, fmt.Errorf("state file: %w", err)
	}
	c, err := brokeradmin.New(s.Admin, s.Origin)
	if err != nil {
		return nil, state{}, brokeradmin.Passkey{}, err
	}
	cred, err := c.Auth.Load(s.Passkey)
	if err != nil {
		return nil, state{}, brokeradmin.Passkey{}, err
	}
	return c, s, brokeradmin.Passkey{Cred: cred, Name: s.Name, PRFSalt: s.PRFSalt, WrappedVaultKey: s.WrappedVaultKey}, nil
}

// save writes s with p's current sign count, replacing the file atomically.
func (s state) save(path string, p brokeradmin.Passkey) error {
	saved, err := p.Cred.Save()
	if err != nil {
		return err
	}
	s.Passkey = saved
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".testkit-state-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// offerWait is how long offer waits for the person by default: an offer's
// lifetime on the proxy process.
const offerWait = 10 * time.Minute

// offerPoll is how often offer reads the vault listener while it waits.
const offerPoll = 500 * time.Millisecond

func offer(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("offer", flag.ContinueOnError)
	adminURL := fs.String("admin", "", "vault listener URL, e.g. http://127.0.0.1:8081")
	origin := fs.String("origin", "", "the proxy process's SCRO_PROXY_VAULT_ORIGIN, e.g. https://vault.test")
	name := fs.String("name", "", "the offered passkey's name, as the vault page lists it")
	statePath := fs.String("state", "", "testkit state file for the offered passkey (created with mode 0600, or tightened to it)")
	wait := fs.Duration("timeout", offerWait, "how long to wait for the passkey to be added on the vault page")
	if err := fs.Parse(args); err != nil {
		return err
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	for _, n := range []string{"admin", "origin", "name", "state"} {
		if !set[n] {
			return fmt.Errorf("--%s is required", n)
		}
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	if *wait <= 0 {
		return errors.New("--timeout must be positive")
	}
	c, err := brokeradmin.New(strings.TrimSuffix(*adminURL, "/"), *origin)
	if err != nil {
		return err
	}
	if err := prepareOfferState(*statePath); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, *wait+timeout)
	defer cancel()
	readyCtx, readyCancel := context.WithTimeout(ctx, timeout)
	st, err := c.WaitReady(readyCtx)
	readyCancel()
	if err != nil {
		return err
	}
	if st.Vault != "unlocked" {
		return fmt.Errorf("the vault is %s: unlock it on the vault page, then offer again", st.Vault)
	}
	s := state{Admin: c.Base, Origin: *origin, Name: *name}
	o, cred, err := c.OfferPasskey(ctx, *name, func(cred *softpasskey.Credential) error {
		return s.save(*statePath, brokeradmin.Passkey{Cred: cred, Name: *name})
	})
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, o.Code)
	fmt.Fprintf(stderr, "scro-proxy-testkit offer: offered the passkey %q, which approves only. On the vault page, under Passkeys, check that the offer shows the code %s, then add it with one tap of a passkey that unlocks. Waiting up to %s.\n", *name, o.Code, *wait)
	if err := waitOfferAdded(ctx, c, cred, *wait); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "scro-proxy-testkit offer: the passkey %q is on the passkey list and approves only; its key is in %s\n", *name, *statePath)
	return nil
}

// prepareOfferState creates the state file with mode 0600, or tightens an
// existing one to 0600, before any key exists. It refuses a file that is not
// empty and not a testkit state, and one whose passkey unlocks: replacing it
// would lose that key. The offered key replaces the file atomically later.
func prepareOfferState(path string) error {
	f, err := os.OpenFile(path, os.O_RDONLY|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("state file: %w", err)
	}
	defer f.Close()
	if err := f.Chmod(0o600); err != nil {
		return fmt.Errorf("state file: %w", err)
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		return fmt.Errorf("state file: %w", err)
	}
	if len(raw) == 0 {
		return nil
	}
	var s state
	if err := json.Unmarshal(raw, &s); err != nil || len(s.Passkey.ID) == 0 {
		return errors.New("state file: it holds something other than a testkit state; give an empty or new file")
	}
	if len(s.WrappedVaultKey) > 0 {
		return errors.New("state file: it holds a passkey that unlocks, which an offer would replace; give another file")
	}
	return nil
}

// waitOfferAdded reads the vault listener until the offered passkey is on
// the passkey list, then signs in to verify the passkey's kind.
func waitOfferAdded(ctx context.Context, c *brokeradmin.Client, cred *softpasskey.Credential, wait time.Duration) error {
	deadline := time.Now().Add(wait)
	notListed := "; the state file holds a key that is not on the passkey list"
	for {
		st, err := c.Status(ctx)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(st.Passkeys, func(p brokeradmin.StatusPasskey) bool { return bytes.Equal(p.CredentialID, cred.ID) }) {
			if _, err := c.Act(ctx, map[string]any{"kind": "vault.read"}, cred, nil, nil); err != nil {
				return err
			}
			listed, err := offeredPasskeyListed(ctx, c, cred.ID)
			if err != nil || listed {
				return err
			}
			return errors.New("the offered passkey left the list before sign-in")
		}
		if st.Vault != "unlocked" {
			return errors.New("the vault locked before the passkey was added" + notListed)
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("the passkey was not added within %s%s", wait, notListed)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(offerPoll):
		}
	}
}

// offeredPasskeyListed reports whether GET /v1/status lists credentialID. A
// listed passkey that does not approve only is an error.
func offeredPasskeyListed(ctx context.Context, c *brokeradmin.Client, credentialID []byte) (bool, error) {
	st, err := c.Status(ctx)
	if err != nil {
		return false, err
	}
	for _, p := range st.Passkeys {
		if !bytes.Equal(p.CredentialID, credentialID) {
			continue
		}
		if p.Kind != "approves only" {
			return false, fmt.Errorf("the offered passkey is listed as %q, not approves only", p.Kind)
		}
		return true, nil
	}
	return false, nil
}

// beforeGate is store-before-gate's --credential file: a credential record's
// members, with no gate, and its secret.
type beforeGate struct {
	ID          string            `json:"id"`
	Secret      string            `json:"secret"`
	Allow       []allowlist.Rule  `json:"allow"`
	Deny        []allowlist.Rule  `json:"deny"`
	Inject      []store.Injection `json:"inject"`
	Env         []string          `json:"env"`
	Placeholder string            `json:"placeholder"`
}

// storeBeforeGate appends the --credential file's credential, with no gate,
// to the state.json in --data, sealing its secret and computing its record
// MAC and the state MAC with the vault key the --state file's passkey
// unwraps. The proxy process must be stopped: it reads state.json at start.
func storeBeforeGate(args []string) error {
	fs := flag.NewFlagSet("store-before-gate", flag.ContinueOnError)
	statePath := fs.String("state", "", "testkit state file from bootstrap")
	dataDir := fs.String("data", "", "the stopped proxy process's SCRO_PROXY_DATA_DIR")
	credPath := fs.String("credential", "", "JSON file: id, secret, allow, deny, inject, env, placeholder")
	if err := fs.Parse(args); err != nil {
		return err
	}
	raw, err := os.ReadFile(*credPath)
	if err != nil {
		return fmt.Errorf("--credential: %w", err)
	}
	var in beforeGate
	if err := json.Unmarshal(raw, &in); err != nil {
		return fmt.Errorf("--credential: %w", err)
	}
	_, _, p, err := load(*statePath)
	if err != nil {
		return err
	}
	key, err := p.VaultKey()
	if err != nil {
		return err
	}
	defer clear(key)
	mac, err := vault.NewMACKey(key)
	if err != nil {
		return err
	}
	defer mac.Clear()
	ct, err := vault.SealCredential(key, in.ID, []byte(in.Secret))
	if err != nil {
		return err
	}
	c := store.Credential{ID: in.ID, Ciphertext: ct, Allow: in.Allow, Deny: in.Deny, Inject: in.Inject, Env: in.Env,
		Placeholder: in.Placeholder, UpdatedAt: time.Now().UTC().Truncate(time.Second)}
	msg, err := c.MACMessage()
	if err != nil {
		return err
	}
	if c.MAC, err = mac.RecordMAC(msg); err != nil {
		return err
	}
	st, err := store.Open(*dataDir)
	if err != nil {
		return err
	}
	return st.Update(func(s *store.State) error {
		if taken, retired := s.CredentialIDTaken(in.ID); taken || retired {
			return fmt.Errorf("credential id %s is stored or retired", in.ID)
		}
		s.Credentials = append(s.Credentials, c)
		return s.Seal(mac)
	})
}
