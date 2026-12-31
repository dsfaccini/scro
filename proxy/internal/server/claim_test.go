package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/claim"
	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/testing/brokeradmin"
	"github.com/dsfaccini/scro/proxy/internal/vault"
)

func fixtureClaim(secret, operation string, expiry time.Time) claim.Link {
	sum := sha256.Sum256([]byte(secret))
	return claim.Link{Hash: hex.EncodeToString(sum[:]), OperationID: operation, ExpiresAt: expiry}
}

type claimFixture struct {
	t       *testing.T
	cfg     config.Config
	logs    syncBuffer
	replies syncBuffer
	admin   *brokeradmin.Client
	local   *http.Client
	fetch   string
	clock   vault.Clock
	grace   time.Duration
	cancel  context.CancelFunc
}

func (f *claimFixture) start() func() {
	f.t.Helper()
	if err := os.Chmod(f.cfg.DataDir, 0o700); err != nil {
		f.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(f.t.Context())
	f.cancel = cancel
	ready := make(chan Addrs, 1)
	done := make(chan error, 1)
	go func() {
		o := Options{Clock: f.clock, Log: &f.logs, Ready: func(a Addrs) { ready <- a }}
		grace := f.grace
		if grace == 0 {
			grace = shutdownTimeout
		}
		done <- run(ctx, f.cfg, o, grace)
	}()
	var addrs Addrs
	select {
	case addrs = <-ready:
	case err := <-done:
		cancel()
		f.t.Fatalf("start vault: %v", err)
	}
	var err error
	f.admin, err = brokeradmin.New("http://"+addrs.Admin.String(), f.cfg.AdminOrigin)
	if err != nil {
		f.t.Fatal(err)
	}
	f.fetch = "http://" + addrs.Fetch.String()
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		sockPath := f.cfg.HostedClaimSocketPath
		if sockPath == "" {
			sockPath = filepath.Join(f.cfg.DataDir, hostedClaimSocket)
		}
		return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
	}}
	f.local = &http.Client{Transport: transport, Timeout: 5 * time.Second}
	stop := sync.OnceFunc(func() {
		transport.CloseIdleConnections()
		cancel()
		if err := <-done; err != nil {
			f.t.Errorf("stop vault: %v", err)
		}
	})
	f.t.Cleanup(stop)
	return stop
}

func (f *claimFixture) call(method, path string, body any, status int) map[string]any {
	f.t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		f.t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(f.t.Context(), method, "http://localhost"+path, bytes.NewReader(raw))
	if err != nil {
		f.t.Fatal(err)
	}
	res, err := f.local.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	if err != nil {
		f.t.Fatal(err)
	}
	f.replies.Write(data)
	var reply map[string]any
	if err := json.Unmarshal(data, &reply); err != nil || res.StatusCode != status {
		f.t.Fatalf("%s %s returned HTTP %d: %s", method, path, res.StatusCode, data)
	}
	return reply
}

func (f *claimFixture) rotate(link claim.Link, expected int, status int) map[string]any {
	f.t.Helper()
	return f.call("POST", "/v1/claim/rotate", map[string]any{
		"operation_id": link.OperationID, "claim_hash": link.Hash,
		"expires_at": link.ExpiresAt, "expected_generation": expected,
	}, status)
}

func (f *claimFixture) receipt(kind string, link claim.Link, status string, gen int, state string) {
	f.t.Helper()
	reply := f.call("POST", "/v1/claim/receipt", map[string]string{
		"kind": kind, "operation_id": link.OperationID, "claim_hash": link.Hash,
	}, http.StatusOK)
	if reply["status"] != status || (status == "committed" && (reply["generation"] != float64(gen) || reply["link"] != state)) {
		f.t.Fatalf("unexpected claim receipt: %v", reply)
	}
}

func (f *claimFixture) refused(secret, code string) {
	f.t.Helper()
	_, err := f.admin.Setup(f.t.Context(), secret, "fixture")
	if err == nil || !strings.Contains(err.Error(), `"error":"`+code+`"`) {
		f.t.Fatalf("setup should return %s, got %v", code, err)
	}
	f.replies.Write([]byte(err.Error()))
}

func (f *claimFixture) checkPrivacy(values ...string) {
	f.t.Helper()
	audit, err := os.ReadFile(filepath.Join(f.cfg.DataDir, AuditFile))
	if err != nil {
		f.t.Fatal(err)
	}
	var public json.RawMessage
	if err := f.admin.Do(f.t.Context(), "GET", "/v1/status", nil, &public); err != nil {
		f.t.Fatal(err)
	}
	if strings.Contains(f.logs.String(), `"setup_code"`) {
		f.t.Fatal("hosted setup logged a setup code")
	}
	for _, output := range []string{string(audit), string(public), f.logs.String(), f.replies.String()} {
		for _, value := range values {
			if strings.Contains(output, value) {
				f.t.Fatal("claim material escaped the protected vault state")
			}
		}
	}
}

func TestHostedClaimRotationWins(t *testing.T) {
	const first = "0123456789ABCDEF0123456789"
	const second = "FEDCBA9876543210FEDCBA9876"
	const third = "99999999999444444444444444"
	expiry := time.Now().Add(time.Hour)
	create := fixtureClaim(first, "create", expiry)
	replacement := fixtureClaim(second, "rotate-1", expiry)
	next := fixtureClaim(third, "rotate-2", expiry)
	cfg := testConfig(t)
	cfg.HostedClaim, cfg.HostedClaimSocket = &create, true
	f := &claimFixture{t: t, cfg: cfg}
	stop := f.start()
	f.receipt("create", create, "committed", 1, "active")
	var bootstrap map[string]any
	if err := f.admin.Do(t.Context(), http.MethodGet, "/v1/status", nil, &bootstrap); err != nil || bootstrap["hosted_setup"] != true {
		t.Fatalf("hosted bootstrap status did not identify its input format: %v, %v", bootstrap, err)
	}

	// Same tenant directory cannot be served by two processes.
	if err := Run(t.Context(), cfg, Options{Log: io.Discard}); err == nil || !strings.Contains(err.Error(), "lock vault data directory") {
		t.Fatalf("second Run returned %v", err)
	}
	info, err := os.Stat(filepath.Join(cfg.DataDir, hostedClaimSocket))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("claim socket permissions: %v, %v", info, err)
	}
	for _, url := range []string{f.admin.Base, f.fetch} {
		resp, err := http.Post(url+"/v1/claim/rotate", "application/json", strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode < 400 {
			t.Fatalf("network listener exposed claim rotation: HTTP %d", resp.StatusCode)
		}
	}
	f.refused(second, "claim_refused")
	reused := create
	reused.OperationID = "reuse"
	if reply := f.rotate(reused, 1, http.StatusConflict); reply["error"] != "claim_reused" {
		t.Fatal(reply)
	}
	if reply := f.rotate(replacement, 2, http.StatusConflict); reply["error"] != "stale_state" {
		t.Fatal(reply)
	}

	// Hold a real setup after the challenge. Rotation commits while setup is
	// in flight, then the old passkey proof arrives with its superseded claim.
	pending := make(chan struct{})
	release := make(chan struct{})
	releaseSetup := sync.OnceFunc(func() { close(release) })
	defer releaseSetup()
	f.admin.HTTP = &http.Client{Transport: holdSetup{pending, release}}
	result := make(chan error, 1)
	go func() {
		_, err := f.admin.Setup(t.Context(), first, "fixture")
		result <- err
	}()
	select {
	case <-pending:
	case err := <-result:
		t.Fatalf("setup ended before reaching the rotation fence: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("setup did not reach the rotation fence")
	}
	f.rotate(replacement, 1, http.StatusOK)
	releaseSetup()
	if err := <-result; err == nil || !strings.Contains(err.Error(), `"error":"claim_refused"`) {
		t.Fatalf("superseded setup returned %v", err)
	}
	f.rotate(next, 2, http.StatusOK)
	f.receipt("create", create, "committed", 1, "superseded")
	stop()

	f.start()
	f.receipt("rotate", replacement, "committed", 2, "superseded")
	if reply := f.rotate(replacement, 1, http.StatusOK); reply["generation"] != float64(2) || reply["link"] != "superseded" {
		t.Fatal(reply)
	}
	crossed := next
	crossed.OperationID = replacement.OperationID
	f.receipt("rotate", crossed, "mismatch", 0, "")
	if reply := f.rotate(crossed, 3, http.StatusConflict); reply["error"] != "claim_mismatch" {
		t.Fatal(reply)
	}
	if reply := f.rotate(reused, 3, http.StatusConflict); reply["error"] != "claim_reused" {
		t.Fatal(reply)
	}
	f.refused(first, "claim_refused")
	f.refused(second, "claim_refused")
	if _, err := f.admin.Setup(t.Context(), third, "fixture"); err != nil {
		t.Fatal(err)
	}
	f.receipt("rotate", next, "committed", 3, "used")
	f.checkPrivacy(first, second, third, create.Hash, replacement.Hash, next.Hash)
}

type holdSetup struct{ pending, release chan struct{} }

func (h holdSetup) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Path == "/v1/actions" {
		close(h.pending)
		<-h.release
	}
	return http.DefaultTransport.RoundTrip(req)
}

func TestHostedClaimSetupWins(t *testing.T) {
	const first = "0123456789ABCDEF0123456789"
	const other = "FEDCBA9876543210FEDCBA9876"
	cfg := testConfig(t)
	create := fixtureClaim(first, "create", time.Now().Add(time.Hour))
	cfg.HostedClaim, cfg.HostedClaimSocket = &create, true
	f := &claimFixture{t: t, cfg: cfg}
	stop := f.start()

	secondCfg := testConfig(t)
	secondCfg.AdminOrigin, secondCfg.RPID = "https://other.example.com", "other.example.com"
	second := fixtureClaim(other, "create", time.Now().Add(-time.Second))
	secondCfg.HostedClaim, secondCfg.HostedClaimSocket = &second, true
	g := &claimFixture{t: t, cfg: secondCfg}
	g.start()
	g.refused(first, "claim_refused")
	g.refused(other, "claim_refused")
	g.receipt("create", second, "committed", 1, "expired")
	if ready := g.call("GET", "/v1/claim", nil, http.StatusOK)["ready"]; ready != false {
		t.Fatalf("expired tenant ready = %v", ready)
	}
	f.refused(other, "claim_refused")
	f.refused("AAAAAAAAAAAAAAAAAAAAAAAAAA", "claim_refused")
	passkey, err := f.admin.Setup(t.Context(), first, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	replacement := fixtureClaim(other, "rotate-1", time.Now().Add(time.Hour))
	if reply := f.rotate(replacement, 1, http.StatusConflict); reply["error"] != "setup_done" {
		t.Fatal(reply)
	}
	stop()

	missing := cfg
	missing.HostedClaim, missing.HostedClaimSocket = nil, false
	if err := Run(t.Context(), missing, Options{Log: &f.logs}); err == nil || !strings.Contains(err.Error(), "requires hosted claim settings") {
		t.Fatalf("vault without hosted settings returned %v", err)
	}
	f.start()
	f.receipt("create", create, "committed", 1, "used")
	f.refused(first, "already_set_up")
	if err := f.admin.Unlock(t.Context(), passkey, time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAudit(cfg.DataDir); err != nil {
		t.Fatal(err)
	}
	f.checkPrivacy(first, other, create.Hash, second.Hash)
	g.checkPrivacy(first, other, create.Hash, second.Hash)
}

func TestHostedClaimSetupWriteFailsClosed(t *testing.T) {
	const first = "0123456789ABCDEF0123456789"
	const other = "FEDCBA9876543210FEDCBA9876"
	expiry := time.Now().Add(time.Hour)
	create := fixtureClaim(first, "create", expiry)
	cfg := testConfig(t)
	cfg.HostedClaim, cfg.HostedClaimSocket = &create, true
	f := &claimFixture{t: t, cfg: cfg}
	stop := f.start()

	// Refuse the state rename after the audit write. Only the fixture's
	// state file moves, so we can reopen the original state on restart.
	statePath := filepath.Join(cfg.DataDir, store.FileName)
	saved := statePath + ".before-setup"
	if err := os.Rename(statePath, saved); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(statePath, 0o700); err != nil {
		t.Fatal(err)
	}
	f.refused(first, "internal")
	f.rotate(fixtureClaim(other, "rotate", expiry), 1, http.StatusInternalServerError)
	f.call("GET", "/v1/claim", nil, http.StatusInternalServerError)
	stop()
	if err := os.Remove(statePath); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(saved, statePath); err != nil {
		t.Fatal(err)
	}
	if err := Run(t.Context(), cfg, Options{Log: &f.logs}); err == nil || !strings.Contains(err.Error(), "audit and vault state disagree") {
		t.Fatalf("restart with an uncertain setup returned %v", err)
	}
}

type pausedClaimClock struct {
	vault.Clock
	armed   atomic.Bool
	entered chan struct{}
	release chan struct{}
}

func (c *pausedClaimClock) Now() time.Time {
	if c.armed.CompareAndSwap(true, false) {
		close(c.entered)
		<-c.release
	}
	return c.Clock.Now()
}

func TestHostedClaimShutdownKeepsWriterFence(t *testing.T) {
	for _, kind := range []string{"setup", "rotation"} {
		t.Run(kind, func(t *testing.T) {
			const secret = "0123456789ABCDEF0123456789"
			const replacement = "FEDCBA9876543210FEDCBA9876"
			expiry := time.Now().Add(time.Hour)
			initial := fixtureClaim(secret, "create", expiry)
			next := fixtureClaim(replacement, "rotate", expiry)
			cfg := testConfig(t)
			cfg.HostedClaim, cfg.HostedClaimSocket = &initial, true
			clock := &pausedClaimClock{Clock: vault.SystemClock(), entered: make(chan struct{}), release: make(chan struct{})}
			f := &claimFixture{t: t, cfg: cfg, clock: clock, grace: 25 * time.Millisecond}
			stop := f.start()
			release := sync.OnceFunc(func() { close(clock.release) })
			defer release()
			result := make(chan error, 1)
			if kind == "setup" {
				requestReady, send := make(chan struct{}), make(chan struct{})
				startRequest := sync.OnceFunc(func() { close(send) })
				defer startRequest()
				f.admin.HTTP = &http.Client{Transport: holdSetup{requestReady, send}}
				go func() {
					_, err := f.admin.Setup(t.Context(), secret, "fixture")
					result <- err
				}()
				select {
				case <-requestReady:
				case err := <-result:
					t.Fatalf("setup ended before submitting proof: %v", err)
				case <-time.After(3 * time.Second):
					t.Fatal("setup did not submit proof")
				}
				clock.armed.Store(true)
				startRequest()
			} else {
				raw, err := json.Marshal(struct {
					claim.Link
					ExpectedGeneration int `json:"expected_generation"`
				}{next, 1})
				if err != nil {
					t.Fatal(err)
				}
				clock.armed.Store(true)
				go func() {
					resp, err := f.local.Post("http://localhost/v1/claim/rotate", "application/json", bytes.NewReader(raw))
					if resp != nil {
						resp.Body.Close()
					}
					result <- err
				}()
			}

			select {
			case <-clock.entered:
			case err := <-result:
				t.Fatalf("mutation returned early: %v", err)
			case <-time.After(3 * time.Second):
				t.Fatal("mutation did not reach the writer fence")
			}
			f.cancel()
			// The request is still paused when the expired HTTP shutdown
			// closes its connection. The successor must still be fenced out.
			select {
			case err := <-result:
				if err == nil {
					t.Fatal("mutation replied before the shutdown timeout")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("HTTP shutdown did not close the connection")
			}
			successorCtx, cancelSuccessor := context.WithCancel(t.Context())
			defer cancelSuccessor()
			if err := Run(successorCtx, cfg, Options{Log: io.Discard, Ready: func(Addrs) {
				t.Error("successor served while the earlier write was pending")
				cancelSuccessor()
			}}); err == nil || !strings.Contains(err.Error(), "lock vault data directory") {
				t.Fatalf("successor during the mutation returned %v", err)
			}

			release()
			stop()
			f.start()
			if kind == "setup" {
				f.receipt("create", initial, "committed", 1, "used")
			} else {
				f.receipt("rotate", next, "committed", 2, "active")
			}
		})
	}
}

func TestListenHostedClaimsOverridePath(t *testing.T) {
	dataDir := t.TempDir()
	if err := os.Chmod(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	df, err := os.Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { df.Close() })

	// Relative and root-like paths fail closed.
	for _, bad := range []string{"claim.sock", "/", "/run/scro-claim/"} {
		if _, err := listenHostedClaims(df, bad); err == nil {
			t.Fatalf("expected error for invalid socket path %q", bad)
		}
	}

	base := t.TempDir()
	sockDir := filepath.Join(base, "run-scro-claim")
	if err := os.Mkdir(sockDir, 0o750); err != nil {
		t.Fatal(err)
	}
	// Go's Mkdir applies umask; set exact mode explicitly.
	if err := os.Chmod(sockDir, 0o750); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(sockDir, "claim.sock")

	// Wrong parent directory modes fail closed.
	for _, perm := range []os.FileMode{0o700, 0o755, 0o770, 0o777} {
		if err := os.Chmod(sockDir, perm); err != nil {
			t.Fatal(err)
		}
		if _, err := listenHostedClaims(df, sockPath); err == nil {
			t.Fatalf("expected error for parent dir mode %04o", perm)
		}
	}
	if err := os.Chmod(sockDir, 0o750); err != nil {
		t.Fatal(err)
	}

	// Symlinked parent directory fails closed.
	symDir := filepath.Join(base, "sym-dir")
	if err := os.Symlink(sockDir, symDir); err != nil {
		t.Fatal(err)
	}
	if _, err := listenHostedClaims(df, filepath.Join(symDir, "claim.sock")); err == nil {
		t.Fatal("expected error for symlinked parent directory")
	}

	// Regular file or symlink at socket path fails closed.
	if err := os.WriteFile(sockPath, []byte("nope"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := listenHostedClaims(df, sockPath); err == nil {
		t.Fatal("expected error when regular file occupies socket path")
	}
	if err := os.Remove(sockPath); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(base, "target")
	if err := os.WriteFile(target, []byte("nope"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, sockPath); err != nil {
		t.Fatal(err)
	}
	if _, err := listenHostedClaims(df, sockPath); err == nil {
		t.Fatal("expected error when symlink occupies socket path")
	}
	if err := os.Remove(sockPath); err != nil {
		t.Fatal(err)
	}

	// Happy path creates socket with mode 0660 and replaces a stale socket.
	// Also confirm setgid (2750) parent dirs are accepted so group ownership inherits.
	if err := os.Chmod(sockDir, 0o750|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	ln, err := listenHostedClaims(df, sockPath)
	if err != nil {
		t.Fatalf("listenHostedClaims override failed: %v", err)
	}
	info, err := os.Lstat(sockPath)
	if err != nil || info.Mode().Type() != os.ModeSocket || info.Mode().Perm() != 0o660 {
		ln.Close()
		t.Fatalf("override socket info=%v err=%v, want socket mode 0660", info, err)
	}
	ln.Close()

	// Create a stale socket file left on disk and confirm rebind works.
	stale, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	stale.(*net.UnixListener).SetUnlinkOnClose(false)
	stale.Close()
	ln2, err := listenHostedClaims(df, sockPath)
	if err != nil {
		t.Fatalf("rebind over stale socket failed: %v", err)
	}
	ln2.Close()

	// End-to-end hosted server serves /v1/claim on override path while keeping DataDir untouched.
	create := fixtureClaim("0123456789ABCDEF0123456789", "create", time.Now().Add(time.Hour))
	cfg := testConfig(t)
	cfg.HostedClaim, cfg.HostedClaimSocket, cfg.HostedClaimSocketPath = &create, true, sockPath
	f := &claimFixture{t: t, cfg: cfg}
	f.start()
	if _, err := os.Lstat(filepath.Join(cfg.DataDir, hostedClaimSocket)); !os.IsNotExist(err) {
		t.Fatalf("expected no claim.sock inside DataDir when override path is set, err=%v", err)
	}
	info, err = os.Lstat(sockPath)
	if err != nil || info.Mode().Perm() != 0o660 {
		t.Fatalf("served override socket info=%v err=%v, want mode 0660", info, err)
	}
	if reply := f.call("GET", "/v1/claim", nil, http.StatusOK); reply["ready"] != true {
		t.Fatalf("unexpected /v1/claim reply: %v", reply)
	}
}
