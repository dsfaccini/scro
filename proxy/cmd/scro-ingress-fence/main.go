// Command scro-ingress-fence is the host-owned two-sided pre-traffic admission
// fence for R21 Known-Device Confirmation (§2.3).
//
// It binds the Vault and UI admission listeners behind host-owned :443 TLS
// termination, mounts the external witness Fence read-only, holds the host-only
// admission_key outside restorable volumes and app config, and verifies every
// upstream instance's live R21 capability and X-Scro-Admission-Ack on the exact
// same connection that forwards the request.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/devices"
)

// allowedStaticAssets are the exact read-only embedded Vault review shell assets
// served by proxy/internal/admin/page.go::asset (§2.3).
var allowedStaticAssets = map[string]bool{
	"/":                       true,
	"/favicon.svg":            true,
	"/assets/style.css":       true,
	"/assets/favicon.svg":     true,
	"/assets/app.js":          true,
	"/assets/vault.js":        true,
	"/assets/device-key.js":   true,
	"/assets/ui-flows.js":     true,
	"/assets/render-model.js": true,
	"/assets/dotenv.js":       true,
	"/assets/qr.js":           true,
}

var defensiveActionKinds = map[string]bool{
	"device.review.read": true,
	"vault.lock":         true,
	"security.cancel":    true,
	"passkey.remove":     true,
	"device.enroll.stop": true,
	"device.forget":      true,
	"session.end_all":    true,
}

type healthResponse struct {
	OK                    bool    `json:"ok"`
	R21DeviceAuthV1       bool    `json:"r21_device_auth_v1"`
	BootID                string  `json:"boot_id"`
	VaultID               *string `json:"vault_id"`
	Mode                  string  `json:"mode"`
	EnforcementGeneration string  `json:"enforcement_generation"`
	FenceWitnessHash      *string `json:"fence_witness_hash,omitempty"`
}

// Config configures the two-sided admission fence.
type Config struct {
	VaultUpstream string // http://127.0.0.1:18081 or unix:///run/scro/vault.sock
	GateUpstream  string // http://127.0.0.1:13000 or unix:///run/scro/gate.sock (optional for standalone Vault)
	FencePath     string // read-only path to external fence.json
	AdmissionKey  []byte // host-only 32-byte key shared strictly with R21 upstreams
	Logger        *slog.Logger
}

type upstreamTarget struct {
	targetURL *url.URL
	baseURL   string
	dial      func(ctx context.Context) (net.Conn, error)
}

// singleConnSession pins a synchronous health probe and its immediately
// following forwarded request to ONE pre-dialed connection. Any attempt to dial
// a second connection (for example, if the upstream closed the socket and was
// replaced on the same address/socket) fails closed so zero request bytes ever
// reach an unverified replacement process.
type singleConnSession struct {
	target *upstreamTarget
	conn   *writeCountingConn
	tr     *http.Transport
	client *http.Client
}

// writeCountingConn counts writes, so forward can tell a request the upstream
// may have received from one it cannot have.
type writeCountingConn struct {
	net.Conn
	writes atomic.Uint64
}

func (c *writeCountingConn) Write(b []byte) (int, error) {
	c.writes.Add(1)
	return c.Conn.Write(b)
}

func (u *upstreamTarget) openSession(ctx context.Context) (*singleConnSession, error) {
	dialed, err := u.dial(ctx)
	if err != nil {
		return nil, err
	}
	conn := &writeCountingConn{Conn: dialed}
	var used atomic.Bool
	tr := &http.Transport{
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			if used.CompareAndSwap(false, true) {
				return conn, nil
			}
			return nil, errors.New("attested upstream connection closed; refusing replacement dial")
		},
		DialTLSContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			if used.CompareAndSwap(false, true) {
				return conn, nil
			}
			return nil, errors.New("attested upstream TLS connection closed; refusing replacement dial")
		},
		DisableKeepAlives:   false, // required so probe + forward share this exact single conn
		MaxIdleConns:        1,
		MaxIdleConnsPerHost: 1,
		MaxConnsPerHost:     1,
	}
	return &singleConnSession{
		target: u,
		conn:   conn,
		tr:     tr,
		client: &http.Client{Transport: tr, Timeout: 3 * time.Second},
	}, nil
}

func (s *singleConnSession) Close() {
	if s == nil {
		return
	}
	s.tr.CloseIdleConnections()
	_ = s.conn.Close()
}

func (s *singleConnSession) probe(ctx context.Context, healthPath, role string, admissionKey []byte) (*healthResponse, error) {
	nonce := devices.RandomB16()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.target.baseURL+healthPath, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Scro-Admission-Nonce", nonce)
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if readErr != nil {
		return nil, readErr
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s health status %d", role, resp.StatusCode)
	}
	var hr healthResponse
	if err := json.Unmarshal(body, &hr); err != nil {
		return nil, err
	}
	if !hr.OK || !hr.R21DeviceAuthV1 {
		return nil, fmt.Errorf("%s lacks r21_device_auth_v1", role)
	}
	if _, err := devices.ValidateB16(hr.BootID); err != nil {
		return nil, fmt.Errorf("%s invalid boot_id", role)
	}
	witness := ""
	if hr.FenceWitnessHash != nil {
		witness = *hr.FenceWitnessHash
	}
	ack := resp.Header.Get("X-Scro-Admission-Ack")
	if err := devices.VerifyAdmissionAck(admissionKey, role, hr.BootID, nonce, hr.EnforcementGeneration, hr.Mode, witness, ack); err != nil {
		return nil, fmt.Errorf("%s invalid X-Scro-Admission-Ack", role)
	}
	return &hr, nil
}

func (fp *FenceProxy) forward(s *singleConnSession, w http.ResponseWriter, r *http.Request) {
	// Final fail-closed check after all synchronous probes complete (covers SIGUSR2 during a held probe).
	if fp.closed.Load() {
		w.Header().Set("Connection", "close")
		fp.writeBlocked(w, r, "fence_admission_blocked", "admission fence is closed for transition")
		return
	}
	addr, fromCaddy := r.Context().Value(caddyAddressKey{}).(netip.Addr)
	if !fromCaddy {
		if peer, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
			addr = peer.Addr()
		}
	}
	probeWrites := s.conn.writes.Load()
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(s.target.targetURL)
			pr.Out.Host = pr.In.Host
			if addr.IsValid() {
				pr.Out.Header.Set("X-Forwarded-For", addr.Unmap().WithZone("").String())
			}
			if fromCaddy {
				for _, name := range []string{"X-Forwarded-Host", "X-Forwarded-Proto"} {
					if value := pr.In.Header.Get(name); value != "" {
						pr.Out.Header.Set(name, value)
					}
				}
			}
		},
		Transport: s.tr,
		ErrorHandler: func(rw http.ResponseWriter, req *http.Request, _ error) {
			if s.conn.writes.Load() == probeWrites || safeToRepeat(r) {
				fp.writeBlocked(rw, req, "fence_admission_blocked", "attested upstream connection closed before it answered")
				return
			}
			const reason = "the connection to scro closed before it answered. A change you made may be stored: check before you try again"
			fp.logRefusal(req, reason)
			writeError(rw, http.StatusBadGateway, "fence_upstream_closed", reason)
		},
	}
	rp.ServeHTTP(w, r)
}

type caddyAddressKey struct{}

// caddyRequests runs only on the permissioned Unix listeners.
func caddyRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		values := r.Header.Values("X-Forwarded-For")
		if len(values) == 1 {
			if addr, err := netip.ParseAddr(values[0]); err == nil {
				next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), caddyAddressKey{}, addr)))
				return
			}
		}
		http.Error(w, "missing or invalid Caddy client address", http.StatusBadRequest)
	})
}

func admissionListener(addr string, handler http.Handler) (*http.Server, net.Listener, error) {
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	path, unix := strings.CutPrefix(addr, "unix://")
	if !unix {
		peer, err := netip.ParseAddrPort(addr)
		if err != nil || !peer.Addr().IsLoopback() {
			return nil, nil, fmt.Errorf("TCP ingress requires a numeric loopback address")
		}
		listener, err := net.Listen("tcp", addr)
		return srv, listener, err
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, nil, fmt.Errorf("Unix ingress requires an absolute socket path")
	}
	dir, err := os.Lstat(filepath.Dir(path))
	if err != nil {
		return nil, nil, err
	}
	owner, ok := dir.Sys().(*syscall.Stat_t)
	if !dir.IsDir() || dir.Mode().Perm() != 0o750 || !ok || int(owner.Uid) != os.Geteuid() || int(owner.Gid) != os.Getegid() {
		return nil, nil, fmt.Errorf("Unix ingress requires a 0750 directory owned by its service user and group")
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, nil, err
	}
	if err := os.Chmod(path, 0o660); err != nil {
		_ = listener.Close()
		return nil, nil, err
	}
	srv.Handler = caddyRequests(handler)
	return srv, listener, nil
}

// FenceProxy serves both the Vault origin and Gate UI origin behind strict pre-traffic admission.
type FenceProxy struct {
	cfg         Config
	vaultTarget *upstreamTarget
	gateTarget  *upstreamTarget
	closed      atomic.Bool

	gateCatchUp      time.Duration
	gateCatchUpSlots chan struct{}

	refusalMu sync.Mutex
	refusals  map[string]*refusalWindow
}

const (
	// gateCatchUpWait outlasts one cycle of Gate's 5 s fence poll.
	gateCatchUpWait  = 8 * time.Second
	gateCatchUpEvery = 250 * time.Millisecond
	// gateCatchUpMax bounds the reads held at once while Gate catches up.
	gateCatchUpMax = 64
	// maxObservations bounds the probes one request spends on a Vault that keeps changing.
	maxObservations = 4

	refusalLogEvery = 10 * time.Second
	refusalLogBurst = 5
)

func NewFenceProxy(cfg Config) (*FenceProxy, error) {
	if cfg.VaultUpstream == "" || cfg.FencePath == "" || len(cfg.AdmissionKey) != 32 {
		return nil, errors.New("scro-ingress-fence: VaultUpstream, FencePath and 32-byte AdmissionKey are required")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	vt, err := buildUpstream(cfg.VaultUpstream)
	if err != nil {
		return nil, fmt.Errorf("vault upstream: %w", err)
	}
	fp := &FenceProxy{
		cfg:              cfg,
		vaultTarget:      vt,
		gateCatchUp:      gateCatchUpWait,
		gateCatchUpSlots: make(chan struct{}, gateCatchUpMax),
		refusals:         map[string]*refusalWindow{},
	}
	if cfg.GateUpstream != "" {
		gt, err := buildUpstream(cfg.GateUpstream)
		if err != nil {
			return nil, fmt.Errorf("gate upstream: %w", err)
		}
		fp.gateTarget = gt
	}
	return fp, nil
}

// SetClosed closes admission immediately for planned host restart/upgrade/rollback drain (§2.3).
func (fp *FenceProxy) SetClosed(v bool) { fp.closed.Store(v) }

func buildUpstream(raw string) (*upstreamTarget, error) {
	if strings.HasPrefix(raw, "unix://") {
		sockPath := strings.TrimPrefix(raw, "unix://")
		u, _ := url.Parse("http://upstream.local")
		return &upstreamTarget{
			targetURL: u,
			baseURL:   "http://upstream.local",
			dial: func(ctx context.Context) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		}, nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid upstream URL %q", raw)
	}
	addr := u.Host
	if _, _, splitErr := net.SplitHostPort(addr); splitErr != nil {
		if u.Scheme == "https" {
			addr = net.JoinHostPort(addr, "443")
		} else {
			addr = net.JoinHostPort(addr, "80")
		}
	}
	isTLS := u.Scheme == "https"
	return &upstreamTarget{
		targetURL: u,
		baseURL:   strings.TrimRight(u.String(), "/"),
		dial: func(ctx context.Context) (net.Conn, error) {
			d := &net.Dialer{Timeout: 3 * time.Second}
			if isTLS {
				td := &tls.Dialer{NetDialer: d}
				return td.DialContext(ctx, "tcp", addr)
			}
			return d.DialContext(ctx, "tcp", addr)
		},
	}, nil
}

func (fp *FenceProxy) readExternalFence() (*devices.FenceRecord, bool, error) {
	raw, err := os.ReadFile(fp.cfg.FencePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var rec devices.FenceRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, false, err
	}
	if rec.V != 1 {
		return nil, false, fmt.Errorf("unsupported fence record version %d", rec.V)
	}
	return &rec, true, nil
}

// observeVault reads the external fence and probes the Vault on sess until both name one witness.
// The Vault publishes a mutation to the fence before it answers with the new witness, so a mutation
// that lands between the read and the probe shows as a mismatch that a second read resolves.
// A mismatch with an unchanged fence is real, and the caller refuses it.
func (fp *FenceProxy) observeVault(ctx context.Context, sess *singleConnSession) (fence *devices.FenceRecord, exists bool, fenceErr error, vh *healthResponse, err error) {
	fence, exists, fenceErr = fp.readExternalFence()
	for i := 0; i < maxObservations; i++ {
		if vh, err = sess.probe(ctx, "/v1/health", "proxy", fp.cfg.AdmissionKey); err != nil {
			return fence, exists, fenceErr, nil, err
		}
		if vh.Mode == devices.ModeFenced || witnessOf(vh) == fenceWitness(fence) {
			break
		}
		before := fenceWitness(fence)
		fence, exists, fenceErr = fp.readExternalFence()
		if after := fenceWitness(fence); after == before || after == witnessOf(vh) {
			break
		}
	}
	return fence, exists, fenceErr, vh, nil
}

func witnessOf(h *healthResponse) string {
	if h == nil || h.FenceWitnessHash == nil {
		return ""
	}
	return *h.FenceWitnessHash
}

func fenceWitness(rec *devices.FenceRecord) string {
	if rec == nil {
		return ""
	}
	return rec.WitnessHash
}

func stagedVaultMatches(fence *devices.FenceRecord, vh *healthResponse) bool {
	return fence != nil && fence.EnforcementMode == devices.ModeStaged &&
		fence.VaultID != nil && devices.ValidateHex64(*fence.VaultID) == nil &&
		vh.Mode == devices.ModeStaged && vh.EnforcementGeneration == "0" &&
		vh.VaultID != nil && *vh.VaultID == *fence.VaultID &&
		devices.ValidateHex64(witnessOf(vh)) == nil && witnessOf(vh) == fence.WitnessHash
}

// stagedGateLags reports whether an attested staged Gate of the same Vault failed admission only
// because its witness, or the Vault's answer read before it, is not the fence's current one. Gate
// learns a new witness from its own poll of the Vault.
func (fp *FenceProxy) stagedGateLags(vh, gh *healthResponse) bool {
	fence, _, err := fp.readExternalFence()
	return err == nil && fence != nil &&
		gh.Mode == devices.ModeStaged && gh.EnforcementGeneration == "0" &&
		gh.VaultID != nil && vh.VaultID != nil && *gh.VaultID == *vh.VaultID &&
		devices.ValidateHex64(witnessOf(gh)) == nil &&
		(witnessOf(gh) != fence.WitnessHash || witnessOf(vh) != fence.WitnessHash)
}

// awaitStagedGate holds a read until Gate names the fence's exact witness. Every round repeats the
// full admission check on the connection that will carry the request. Nothing is forwarded before
// one round passes whole.
func (fp *FenceProxy) awaitStagedGate(ctx context.Context, vSess *singleConnSession) bool {
	select {
	case fp.gateCatchUpSlots <- struct{}{}:
		defer func() { <-fp.gateCatchUpSlots }()
	default:
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, fp.gateCatchUp)
	defer cancel()
	tick := time.NewTicker(gateCatchUpEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-tick.C:
		}
		if fp.closed.Load() {
			return false
		}
		fence, _, fenceErr, vh, err := fp.observeVault(ctx, vSess)
		if err != nil || fenceErr != nil || !stagedVaultMatches(fence, vh) {
			return false
		}
		gh, err := fp.probePeer(ctx, fp.gateTarget, "/api/health", "gate")
		if err != nil {
			return false
		}
		if fp.verifyStagedGatePostHealth(vh, gh) {
			return true
		}
		if !fp.stagedGateLags(vh, gh) {
			return false
		}
	}
}

func isRead(r *http.Request) bool {
	return r.Method == http.MethodGet || r.Method == http.MethodHead
}

// safeToRepeat reports a request that stores no change of the person's: a read, or the start of a
// ceremony that nothing signed yet.
func safeToRepeat(r *http.Request) bool {
	return isRead(r) || r.URL.Path == "/v1/challenges" ||
		strings.HasPrefix(r.URL.Path, "/v1/relay/") && strings.HasSuffix(r.URL.Path, ".begin")
}

// verifyGateGenesisPostHealth enforces the post-health final external Fence linearization
// check whenever an enforced Gate advertises an authenticated first-setup fence_witness_hash W.
func (fp *FenceProxy) verifyGateGenesisPostHealth(vh, gh *healthResponse) bool {
	if gh == nil || gh.FenceWitnessHash == nil || *gh.FenceWitnessHash == "" {
		return true
	}
	gateWitness := *gh.FenceWitnessHash
	if devices.ValidateHex64(gateWitness) != nil {
		return false
	}
	finalFence, finalExists, finalErr := fp.readExternalFence()
	if finalErr != nil || !finalExists || finalFence == nil {
		return false
	}
	if finalFence.EnforcementMode != devices.ModeEnforced || finalFence.VaultID == nil || devices.ValidateHex64(*finalFence.VaultID) != nil {
		return false
	}
	if gh.VaultID == nil || *gh.VaultID != *finalFence.VaultID {
		return false
	}
	if vh == nil || vh.VaultID == nil || *vh.VaultID != *finalFence.VaultID || vh.FenceWitnessHash == nil {
		return false
	}
	if _, err := devices.ValidateDPlus(finalFence.GlobalSignoutEpoch); err != nil {
		return false
	}
	// Lag-1 genesis tolerance (Security ruling, ingress-genesis): while the
	// commit ledger is still at genesis head, Gate's pinned witness may lag the
	// external fence by exactly one Proxy device commit (the gate pin only ever
	// advances on authenticated reconcile, and the first-browser bind-begin
	// commit lands before Gate can refresh). Accept the immediate predecessor
	// witness; deeper lag still fails closed until Gate's poller refresh lands.
	// A zero/empty predecessor never widens acceptance.
	prevAccept := finalFence.PrevWitnessHash != "" &&
		finalFence.PrevWitnessHash != devices.ZeroWitnessHash &&
		devices.ValidateHex64(finalFence.PrevWitnessHash) == nil &&
		gateWitness == finalFence.PrevWitnessHash
	return (gateWitness == finalFence.WitnessHash || prevAccept) &&
		*vh.FenceWitnessHash == finalFence.WitnessHash &&
		finalFence.EnforcementGeneration == "1" &&
		finalFence.CommitLedgerHead.NextCommitSeq == "1" &&
		finalFence.CommitLedgerHead.GCFloorCommitSeq == "0" &&
		finalFence.CommitLedgerHead.ContiguousAckedCommitSeq == "0"
}

// verifyStagedGatePostHealth enforces the post-health final external Fence linearization
// check for paired ModeStaged admission against a fresh fence.json read strictly after
// Gate's authenticated GET /api/health returns.
func (fp *FenceProxy) verifyStagedGatePostHealth(vh, gh *healthResponse) bool {
	finalFence, finalExists, finalErr := fp.readExternalFence()
	if finalErr != nil || !finalExists || finalFence == nil {
		return false
	}
	if finalFence.EnforcementMode != devices.ModeStaged || finalFence.EnforcementGeneration != "0" {
		return false
	}
	if finalFence.VaultID == nil || devices.ValidateHex64(*finalFence.VaultID) != nil {
		return false
	}
	if _, err := devices.ValidateDPlus(finalFence.GlobalSignoutEpoch); err != nil {
		return false
	}
	if finalFence.CommitLedgerHead.NextCommitSeq != "1" ||
		finalFence.CommitLedgerHead.GCFloorCommitSeq != "0" ||
		finalFence.CommitLedgerHead.ContiguousAckedCommitSeq != "0" {
		return false
	}
	if gh == nil || gh.Mode != devices.ModeStaged || gh.EnforcementGeneration != "0" ||
		gh.VaultID == nil || *gh.VaultID != *finalFence.VaultID ||
		gh.FenceWitnessHash == nil || devices.ValidateHex64(*gh.FenceWitnessHash) != nil ||
		*gh.FenceWitnessHash != finalFence.WitnessHash {
		return false
	}
	if vh == nil || vh.Mode != devices.ModeStaged || vh.EnforcementGeneration != "0" ||
		vh.VaultID == nil || *vh.VaultID != *finalFence.VaultID ||
		vh.FenceWitnessHash == nil || devices.ValidateHex64(*vh.FenceWitnessHash) != nil ||
		*vh.FenceWitnessHash != finalFence.WitnessHash {
		return false
	}
	return true
}

func (fp *FenceProxy) probePeer(ctx context.Context, target *upstreamTarget, healthPath, role string) (*healthResponse, error) {
	sess, err := target.openSession(ctx)
	if err != nil {
		return nil, err
	}
	defer sess.Close()
	return sess.probe(ctx, healthPath, role, fp.cfg.AdmissionKey)
}

type refusalWindow struct {
	start      time.Time
	logged     int
	suppressed int
}

// logRefusal logs at most refusalLogBurst lines per reason in each refusalLogEvery. The first line
// of a later window says how many lines were left out. reason is one of this file's constants.
// A client that left cancels its request, which is no refusal.
func (fp *FenceProxy) logRefusal(r *http.Request, reason string) {
	if r.Context().Err() != nil {
		return
	}
	fp.refusalMu.Lock()
	defer fp.refusalMu.Unlock()
	win := fp.refusals[reason]
	if win == nil {
		win = &refusalWindow{}
		fp.refusals[reason] = win
	}
	if now := time.Now(); now.Sub(win.start) >= refusalLogEvery {
		win.start, win.logged = now, 0
	}
	if win.logged >= refusalLogBurst {
		win.suppressed++
		return
	}
	win.logged++
	fp.cfg.Logger.Warn("request refused", "reason", reason, "route", logRoute(r.URL.Path), "suppressed", win.suppressed)
	win.suppressed = 0
}

var routeWord = regexp.MustCompile(`^(?:v[0-9]|[a-z][a-z._-]{0,31})$`)

// logRoute keeps the lower-case words of a path. Every other segment, such as an id, becomes ":id".
func logRoute(path string) string {
	const maxSegments = 8
	segments := strings.SplitN(strings.TrimPrefix(path, "/"), "/", maxSegments+1)
	for i, segment := range segments {
		if segment != "" && !routeWord.MatchString(segment) {
			segments[i] = ":id"
		}
	}
	return "/" + strings.Join(segments, "/")
}

// writeBlocked logs and answers a refused admission request. A browser page navigation gets the same
// auto-reloading page the Caddy restart response serves, so the admission lag after a Vault
// mutation is a wait, not a bare JSON error page; API callers keep the JSON refusal.
func (fp *FenceProxy) writeBlocked(w http.ResponseWriter, r *http.Request, code, msg string) {
	fp.logRefusal(r, msg)
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodGet &&
		(r.Header.Get("Sec-Fetch-Mode") == "navigate" || strings.Contains(r.Header.Get("Accept"), "text/html")) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Refresh", "5")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, "<!doctype html><html><head><title>scro is restarting</title></head><body>scro is restarting. This page reloads itself.</body></html>")
		return
	}
	writeError(w, http.StatusServiceUnavailable, code, msg)
}

func writeError(w http.ResponseWriter, httpStatus int, code, msg string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(httpStatus)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "message": msg})
}

func peekActionKind(r *http.Request) (string, error) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 512<<10))
	if err != nil {
		return "", err
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	if _, err := devices.CanonicalRawJSON(raw); err != nil {
		return "", err
	}
	var env struct {
		Action struct {
			Kind string `json:"kind"`
		} `json:"action"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return "", err
	}
	return env.Action.Kind, nil
}

func allowVaultMinimalRoute(r *http.Request, allowKinds map[string]bool, allowClaim bool) bool {
	p := r.URL.Path
	if r.Method == http.MethodGet {
		if allowedStaticAssets[p] || p == "/v1/health" || p == "/v1/status" || p == "/robots.txt" {
			return true
		}
		if allowClaim && strings.HasPrefix(p, "/v1/claim") {
			return true
		}
		return false
	}
	if r.Method == http.MethodPost {
		if allowClaim && strings.HasPrefix(p, "/v1/claim") {
			return true
		}
		if p == "/v1/challenges" || p == "/v1/actions" {
			kind, err := peekActionKind(r)
			return err == nil && allowKinds[kind]
		}
		// Explicitly EXCLUDES POST /v1/devices/attempts/{id}/review and all other routes!
		return false
	}
	return false
}

// VaultHandler serves the Vault origin behind the two-sided admission fence (§2.3).
func (fp *FenceProxy) VaultHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fp.closed.Load() {
			w.Header().Set("Connection", "close")
			fp.writeBlocked(w, r, "fence_admission_blocked", "admission fence is closed for transition")
			return
		}
		vSess, err := fp.vaultTarget.openSession(r.Context())
		if err != nil {
			fp.writeBlocked(w, r, "fence_admission_blocked", "vault upstream unreachable for R21 admission")
			return
		}
		defer vSess.Close()
		fence, fenceExists, fenceErr, vh, err := fp.observeVault(r.Context(), vSess)
		if err != nil {
			fp.writeBlocked(w, r, "fence_admission_blocked", "vault upstream failed R21 admission verification")
			return
		}
		if fenceErr != nil {
			// Corrupt external fence -> allow only verified R21 Proxy reporting fenced defensive routes!
			fence = nil
			fenceExists = false
		}

		// Case 1: R21 Proxy reports fenced (runtime witness mismatch or missing/corrupt Fence)
		if vh.Mode == devices.ModeFenced {
			if !allowVaultMinimalRoute(r, defensiveActionKinds, false) {
				fp.writeBlocked(w, r, "fence_admission_blocked", "vault is fenced; only defensive routes and static review shell are admitted")
				return
			}
			fp.forward(vSess, w, r)
			return
		}

		// Case 2: R21 Proxy reports reset_pending
		if vh.Mode == devices.ModeResetPending {
			vhWitness := ""
			if vh.FenceWitnessHash != nil {
				vhWitness = *vh.FenceWitnessHash
			}
			if !fenceExists || fence.EnforcementMode != devices.ModeResetPending ||
				fence.VaultID == nil || vh.VaultID == nil || *vh.VaultID != *fence.VaultID ||
				vh.EnforcementGeneration != fence.EnforcementGeneration || vhWitness != fence.WitnessHash {
				fp.writeBlocked(w, r, "fence_admission_blocked", "vault reset_pending does not match external fence")
				return
			}
			allowed := make(map[string]bool, len(defensiveActionKinds)+1)
			for k, v := range defensiveActionKinds {
				allowed[k] = v
			}
			allowed["vault.reset_enroll"] = true
			if !allowVaultMinimalRoute(r, allowed, false) {
				fp.writeBlocked(w, r, "fence_admission_blocked", "vault is in reset_pending; only defensive routes, review shell, and vault.reset_enroll are admitted")
				return
			}
			fp.forward(vSess, w, r)
			return
		}

		// Case 3: Uninitialized (no external Fence yet, or Fence vault_id is empty/null)
		if !fenceExists || fence.VaultID == nil || *fence.VaultID == "" {
			if vh.Mode != devices.ModeUninitialized || vh.EnforcementGeneration != "0" {
				fp.writeBlocked(w, r, "fence_admission_blocked", "uninitialized fence requires uninitialized R21 proxy")
				return
			}
			if fp.gateTarget != nil {
				gh, gerr := fp.probePeer(r.Context(), fp.gateTarget, "/api/health", "gate")
				if gerr != nil || gh.Mode != devices.ModeUninitialized {
					fp.writeBlocked(w, r, "fence_admission_blocked", "paired uninitialized setup requires R21 gate upstream")
					return
				}
			}
			if !allowVaultMinimalRoute(r, map[string]bool{"vault.setup": true}, true) {
				fp.writeBlocked(w, r, "fence_admission_blocked", "vault is uninitialized; only setup routes are admitted")
				return
			}
			fp.forward(vSess, w, r)
			return
		}

		// Case 4: Staged (gen == "0")
		if fence.EnforcementMode == devices.ModeStaged {
			if !stagedVaultMatches(fence, vh) {
				fp.writeBlocked(w, r, "fence_admission_blocked", "proxy mode/generation/vault_id/witness disagrees with staged fence")
				return
			}
			gateOK, gateLags := false, false
			if fp.gateTarget != nil {
				gh, gerr := fp.probePeer(r.Context(), fp.gateTarget, "/api/health", "gate")
				gateOK = gerr == nil && fp.verifyStagedGatePostHealth(vh, gh)
				gateLags = gerr == nil && !gateOK && fp.stagedGateLags(vh, gh)
			}
			if !gateOK && !allowVaultMinimalRoute(r, defensiveActionKinds, false) && gateLags && isRead(r) {
				gateOK = fp.awaitStagedGate(r.Context(), vSess)
			}
			if !gateOK && !allowVaultMinimalRoute(r, defensiveActionKinds, false) {
				fp.writeBlocked(w, r, "fence_admission_blocked", "gate upstream absent or failed R21 staged admission")
				return
			}
			fp.forward(vSess, w, r)
			return
		}

		// Case 5: Enforced (gen >= "1")
		if fence.EnforcementMode == devices.ModeEnforced {
			fenceVaultID := ""
			if fence.VaultID != nil {
				fenceVaultID = *fence.VaultID
			}
			vhWitness := ""
			if vh.FenceWitnessHash != nil {
				vhWitness = *vh.FenceWitnessHash
			}
			vhVaultID := ""
			if vh.VaultID != nil {
				vhVaultID = *vh.VaultID
			}
			if vh.Mode != devices.ModeEnforced || vhVaultID != fenceVaultID || vh.EnforcementGeneration != fence.EnforcementGeneration || vhWitness != fence.WitnessHash {
				fp.writeBlocked(w, r, "fence_admission_blocked", "proxy does not match enforced external fence witness")
				return
			}
			// If Gate is degraded or rolled back, Vault owner defensive routes STILL stay open (§2.3 table)!
			if fp.gateTarget != nil {
				gh, gerr := fp.probePeer(r.Context(), fp.gateTarget, "/api/health", "gate")
				gateOK := gerr == nil && gh.Mode == devices.ModeEnforced && gh.EnforcementGeneration == fence.EnforcementGeneration && gh.VaultID != nil && *gh.VaultID == fenceVaultID
				if gateOK && !fp.verifyGateGenesisPostHealth(vh, gh) {
					gateOK = false
				}
				if !gateOK && strings.HasPrefix(r.URL.Path, "/v1/relay/") {
					fp.writeBlocked(w, r, "fence_admission_blocked", "gate upstream failed R21 enforced admission; relay closed")
					return
				}
			}
			fp.forward(vSess, w, r)
			return
		}

		fp.writeBlocked(w, r, "fence_admission_blocked", "unrecognized external fence mode")
	})
}

// GateHandler serves the Gate UI origin behind the two-sided admission fence (§2.3).
func (fp *FenceProxy) GateHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fp.closed.Load() || fp.gateTarget == nil {
			w.Header().Set("Connection", "close")
			fp.writeBlocked(w, r, "fence_admission_blocked", "gate admission fence is closed")
			return
		}
		// ALWAYS verify BOTH Proxy AND Gate before admitting direct Gate traffic,
		// pinning Gate's forward strictly to the exact connection that answered /api/health!
		vSess, err := fp.vaultTarget.openSession(r.Context())
		if err != nil {
			fp.writeBlocked(w, r, "fence_admission_blocked", "vault upstream unreachable for R21 admission")
			return
		}
		fence, fenceExists, fenceErr, vh, err := fp.observeVault(r.Context(), vSess)
		vSess.Close()
		if fenceErr != nil {
			fp.writeBlocked(w, r, "fence_admission_blocked", "external fence unreadable")
			return
		}
		if err != nil {
			fp.writeBlocked(w, r, "fence_admission_blocked", "vault upstream failed R21 admission verification")
			return
		}
		gSess, err := fp.gateTarget.openSession(r.Context())
		if err != nil {
			fp.writeBlocked(w, r, "fence_admission_blocked", "gate upstream unreachable for R21 admission")
			return
		}
		defer gSess.Close()
		gh, err := gSess.probe(r.Context(), "/api/health", "gate", fp.cfg.AdmissionKey)
		if err != nil {
			fp.writeBlocked(w, r, "fence_admission_blocked", "gate upstream failed R21 admission verification")
			return
		}

		// Gate is ALWAYS blocked in fenced or reset_pending!
		if vh.Mode == devices.ModeFenced || vh.Mode == devices.ModeResetPending || gh.Mode == devices.ModeFenced || gh.Mode == devices.ModeResetPending {
			fp.writeBlocked(w, r, "fence_admission_blocked", "gate origin closed while vault is fenced or reset_pending")
			return
		}

		// Uninitialized: only /api/health allowed; protected routes return 503 vault_not_set_up
		if !fenceExists || fence.VaultID == nil || *fence.VaultID == "" {
			if r.Method == http.MethodGet && r.URL.Path == "/api/health" {
				fp.forward(gSess, w, r)
				return
			}
			fp.writeBlocked(w, r, "vault_not_set_up", "vault is not set up")
			return
		}

		if fence.EnforcementMode == devices.ModeStaged {
			if !fp.verifyStagedGatePostHealth(vh, gh) {
				fp.writeBlocked(w, r, "fence_admission_blocked", "upstreams failed R21 staged post-health fence check")
				return
			}
			fp.forward(gSess, w, r)
			return
		}

		if fence.EnforcementMode == devices.ModeEnforced {
			fenceVaultID := ""
			if fence.VaultID != nil {
				fenceVaultID = *fence.VaultID
			}
			vhWitness := ""
			if vh.FenceWitnessHash != nil {
				vhWitness = *vh.FenceWitnessHash
			}
			if vh.Mode != devices.ModeEnforced || vh.VaultID == nil || *vh.VaultID != fenceVaultID ||
				vh.EnforcementGeneration != fence.EnforcementGeneration || vhWitness != fence.WitnessHash {
				fp.writeBlocked(w, r, "fence_admission_blocked", "proxy failed enforced external fence check")
				return
			}
			if gh.Mode != devices.ModeEnforced || gh.VaultID == nil || *gh.VaultID != fenceVaultID ||
				gh.EnforcementGeneration != fence.EnforcementGeneration {
				fp.writeBlocked(w, r, "fence_admission_blocked", "gate failed enforced external fence check")
				return
			}
			if !fp.verifyGateGenesisPostHealth(vh, gh) {
				fp.writeBlocked(w, r, "fence_admission_blocked", "gate first-setup witness failed post-health external fence check")
				return
			}
			fp.forward(gSess, w, r)
			return
		}

		fp.writeBlocked(w, r, "fence_admission_blocked", "gate origin blocked by external fence")
	})
}

func loadKeyFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("admission key %s must be a 0600 regular file", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(raw) == 32 {
		return raw, nil
	}
	if dec, err := devices.ValidateB32(string(trimmed)); err == nil {
		return dec, nil
	}
	return nil, errors.New("admission key must be 32 raw bytes or B32 base64url")
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func main() {
	vaultListen := flag.String("vault-listen", "127.0.0.1:8443", "Vault admission Unix socket URL or loopback listen address")
	gateListen := flag.String("gate-listen", "127.0.0.1:8444", "Gate admission Unix socket URL or loopback listen address (optional)")
	vaultUpstream := flag.String("vault-upstream", envOrDefault("SCRO_FENCE_VAULT_UPSTREAM", "http://127.0.0.1:18081"), "Vault upstream URL or unix:// socket")
	gateUpstream := flag.String("gate-upstream", os.Getenv("SCRO_FENCE_GATE_UPSTREAM"), "Gate upstream URL or unix:// socket")
	fencePath := flag.String("fence", os.Getenv("SCRO_PROXY_FENCE_PATH"), "read-only external fence.json path")
	admissionKeyFile := flag.String("admission-key-file", os.Getenv("SCRO_PROXY_ADMISSION_KEY_FILE"), "host-only 32B admission key file")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	key, err := loadKeyFile(*admissionKeyFile)
	if err != nil {
		logger.Error("load admission key failed", "err", err)
		os.Exit(1)
	}
	fp, err := NewFenceProxy(Config{
		VaultUpstream: *vaultUpstream,
		GateUpstream:  *gateUpstream,
		FencePath:     *fencePath,
		AdmissionKey:  key,
		Logger:        logger,
	})
	if err != nil {
		logger.Error("init fence proxy failed", "err", err)
		os.Exit(1)
	}

	vSrv, vaultListener, err := admissionListener(*vaultListen, fp.VaultHandler())
	if err != nil {
		logger.Error("open vault ingress listener", "err", err)
		os.Exit(1)
	}
	var gSrv *http.Server
	var gateListener net.Listener
	if *gateUpstream != "" && *gateListen != "" {
		gSrv, gateListener, err = admissionListener(*gateListen, fp.GateHandler())
		if err != nil {
			_ = vaultListener.Close()
			logger.Error("open gate ingress listener", "err", err)
			os.Exit(1)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	usr2 := make(chan os.Signal, 1)
	signal.Notify(usr2, syscall.SIGUSR2)
	go func() {
		for range usr2 {
			fp.SetClosed(true)
			vSrv.SetKeepAlivesEnabled(false)
			if gSrv != nil {
				gSrv.SetKeepAlivesEnabled(false)
			}
			logger.Warn("admission fence closed and keep-alives disabled for planned transition (SIGUSR2)")
		}
	}()

	errCh := make(chan error, 2)
	go func() { errCh <- vSrv.Serve(vaultListener) }()
	if gSrv != nil {
		go func() { errCh <- gSrv.Serve(gateListener) }()
	}
	select {
	case <-ctx.Done():
		fp.SetClosed(true)
		vSrv.SetKeepAlivesEnabled(false)
		if gSrv != nil {
			gSrv.SetKeepAlivesEnabled(false)
		}
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = vSrv.Shutdown(sctx)
		if gSrv != nil {
			_ = gSrv.Shutdown(sctx)
		}
	case err := <-errCh:
		_ = vSrv.Close()
		if gSrv != nil {
			_ = gSrv.Close()
		}
		logger.Error("ingress fence exited", "err", err)
		os.Exit(1)
	}
}
