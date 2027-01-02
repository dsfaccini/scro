// Package server assembles the proxy process: it opens the data directory, adapts the
// concrete packages to the interfaces their consumers declare, and runs the
// proxy, admin and fetch listeners until its context ends.
package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/attestation"
	"github.com/dsfaccini/scro/proxy/internal/audit"
	"github.com/dsfaccini/scro/proxy/internal/blocks"
	"github.com/dsfaccini/scro/proxy/internal/ca"
	"github.com/dsfaccini/scro/proxy/internal/canaries"
	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/counters"
	"github.com/dsfaccini/scro/proxy/internal/devices"
	"github.com/dsfaccini/scro/proxy/internal/fetch"
	"github.com/dsfaccini/scro/proxy/internal/gate"
	"github.com/dsfaccini/scro/proxy/internal/intake"
	"github.com/dsfaccini/scro/proxy/internal/jwttrust"
	"github.com/dsfaccini/scro/proxy/internal/keybox"
	"github.com/dsfaccini/scro/proxy/internal/keycheck"
	"github.com/dsfaccini/scro/proxy/internal/oauthcache"
	"github.com/dsfaccini/scro/proxy/internal/pgbroker"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/proxy"
	"github.com/dsfaccini/scro/proxy/internal/redact"
	"github.com/dsfaccini/scro/proxy/internal/requests"
	"github.com/dsfaccini/scro/proxy/internal/sshbroker"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/uds"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

const (
	// AuditFile is the audit log in the data directory.
	AuditFile = "audit.jsonl"
	// PIDFile holds the process id of the running serve, for scro-proxy lock.
	PIDFile = "scro-proxy.pid"

	// shutdownTimeout bounds graceful stop on SIGTERM: requests already sent
	// upstream finish within this window, after which remaining connections
	// and blind tunnels close (docs/design/upgrade-robustness.md §3.3).
	shutdownTimeout = 20 * time.Second
)

// Options carries process metadata and test hooks. Production sets only Version and Build.
// There is deliberately no hook in the binary that redirects an upstream host (D85).
type Options struct {
	// Version is the release version baked into the binary (-X main.version=…).
	Version string
	// Build is the build id baked into the binary (-X main.build=…).
	Build string
	// UpstreamRoots verifies upstream TLS; nil means the system roots.
	UpstreamRoots *x509.CertPool
	// Resolver resolves CONNECT hosts; nil means net.DefaultResolver.
	Resolver proxy.Resolver
	// Dial dials upstream addresses for the proxy and the fetch listener; nil
	// means a net.Dialer.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
	// Clock drives window expiry and every timestamp; nil means the system clock.
	Clock vault.Clock
	// Log receives the JSON log; nil means os.Stderr.
	Log io.Writer
	// Ready, if set, is called once every listener is bound.
	Ready func(Addrs)
	// ReviewDemo is the review demo's switches, from ReviewDemoSwitches: an
	// empty struct in every build but the scrodemo one.
	ReviewDemo ReviewDemo
	// TestMappedHost is populated only in proxytest builds for explicitly mapped
	// SCRO_PROXY_TEST_UPSTREAM hosts. Always nil in release builds.
	TestMappedHost func(host string) bool
	// ActivatedListeners provides pre-bound listeners for Proxy, Vault, and Fetch.
	// When set, Run validates and serves these listeners directly without calling
	// net.Listen or reading systemd activation environment variables.
	ActivatedListeners *ActivatedListeners
}

// Addrs are the bound listener addresses.
type Addrs struct {
	Proxy, Admin, Fetch net.Addr
}

// Run serves until ctx ends, then shuts down and returns nil. It returns an
// error, and serves nothing, when the data directory cannot be opened or any
// listener cannot start; it returns an error when a listener stops on its own.
func Run(ctx context.Context, cfg config.Config, o Options) error {
	return run(ctx, cfg, o, shutdownTimeout)
}

func splitRawParent(filePath string) (rawParent, baseName string, ok bool) {
	dir, file := filepath.Split(filePath)
	if dir == "" || file == "" || file == "." || file == ".." {
		return "", "", false
	}
	end := len(dir)
	for end > 1 && os.IsPathSeparator(dir[end-1]) {
		end--
	}
	return dir[:end], file, true
}

// loadAdminTLSKeyPair loads a certificate and private key pair. When both paths
// share the exact same uncleaned parent directory path, it resolves that parent
// directory once via filepath.EvalSymlinks (preserving symlink + ".." traversal
// semantics) so a concurrent <surface>-current symlink flip between opening the
// cert and key never mixes generations.
func loadAdminTLSKeyPair(certPath, keyPath string) (tls.Certificate, error) {
	return loadAdminTLSKeyPairWithHooks(certPath, keyPath, nil, nil)
}

func loadAdminTLSKeyPairWithHooks(certPath, keyPath string, afterResolveDir, afterReadCert func()) (tls.Certificate, error) {
	certDir, certBase, certOK := splitRawParent(certPath)
	keyDir, keyBase, keyOK := splitRawParent(keyPath)
	if certOK && keyOK && certDir == keyDir {
		resolvedDir, err := filepath.EvalSymlinks(certDir)
		if err != nil {
			return tls.Certificate{}, err
		}
		if afterResolveDir != nil {
			afterResolveDir()
		}
		certPath = filepath.Join(resolvedDir, certBase)
		keyPath = filepath.Join(resolvedDir, keyBase)
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return tls.Certificate{}, err
	}
	if afterReadCert != nil {
		afterReadCert()
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(certPEM, keyPEM)
}

func run(ctx context.Context, cfg config.Config, o Options, shutdownGrace time.Duration) error {
	if err := cfg.CheckAdminTransport(); err != nil {
		return err
	}
	if err := cfg.CheckUpstreamRemoteDNS(); err != nil {
		return err
	}
	if err := config.ValidateTrustedRouters(cfg.RequireProxyProtocolV2, cfg.TrustedRouters); err != nil {
		return err
	}
	if err := o.ReviewDemo.checkHost(cfg.RPID); err != nil {
		return err
	}
	if cfg.HostedClaim != nil && o.ReviewDemo.enabled() {
		return errors.New("review demo cannot initialize a hosted vault")
	}
	if cfg.HostedClaimSocket && cfg.HostedClaim == nil {
		return errors.New("the hosted claim socket requires hosted claim setup")
	}
	if cfg.HostedClaimSocketPath != "" && !cfg.HostedClaimSocket {
		return errors.New("the hosted claim socket path requires the hosted claim socket")
	}
	if o.Clock == nil {
		o.Clock = vault.SystemClock()
	}
	var logOut io.Writer = os.Stderr
	if o.Log != nil {
		logOut = o.Log
	}
	logger := slog.New(slog.NewJSONHandler(logOut, nil))

	upstreamRoots, upstreamCAInfo, err := loadUpstreamRootsWithInfo(cfg.UpstreamCAFile, o.UpstreamRoots)
	if err != nil {
		return fmt.Errorf("SCRO_PROXY_UPSTREAM_CA_FILE: %w", err)
	}
	blockedEndpoints := proxy.NewEndpointBlocker(cfg.BlockedEndpoints, nil)
	upstreamDial, jwksUpstreamDial, remoteDNS, err := upstreamDials(ctx, cfg, o, upstreamRoots, blockedEndpoints, nil)
	if err != nil {
		return err
	}

	var dataDir *os.File
	if cfg.DataDirWaitTimeout > 0 {
		mounted, gateProcess, err := waitForMountedDataDir(ctx, cfg, logger)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		dataDir = mounted
		cfg.GateProcess = gateProcess
		defer dataDir.Close()
		if err := lockDataDirFile(dataDir); err != nil {
			return err
		}
	} else if cfg.GateProcess != nil {
		loaded, err := cfg.GateProcess.LoadSeamSecret("", "")
		if err != nil {
			return err
		}
		cfg.GateProcess = &loaded
	}
	if cfg.GatesFile != "" {
		loaded, err := config.LoadGatesFile(cfg.GatesFile)
		if err != nil {
			return fmt.Errorf("SCRO_PROXY_GATES_FILE: %w", err)
		}
		cfg.Gates = loaded
	}
	if dataDir == nil {
		if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
			return fmt.Errorf("data directory: %w", err)
		}
		opened, err := lockDataDir(cfg.DataDir)
		if err != nil {
			return err
		}
		dataDir = opened
		defer dataDir.Close()
	}
	if cfg.HostedClaim != nil {
		if err := dataDir.Sync(); err != nil {
			return fmt.Errorf("sync hosted vault data directory: %w", err)
		}
	}
	st, err := store.Open(cfg.DataDir)
	if err != nil {
		return err
	}
	if st.Snapshot().ReviewDemo && !o.ReviewDemo.enabled() {
		return errors.New("review demo vault data require a review demo build with the demo switches on")
	}
	brokerCA, err := ca.LoadOrCreate(cfg.DataDir, o.Clock.Now)
	if err != nil {
		return fmt.Errorf("proxy CA: %w", err)
	}
	brokerCA.SetProxyHosts(cfg.ProxyHosts)
	readCookieKey, err := admin.LoadOrCreateReadCookieKey(cfg.DataDir)
	if err != nil {
		return fmt.Errorf("read cookie key: %w", err)
	}
	auditLog, err := audit.Open(filepath.Join(cfg.DataDir, AuditFile))
	if err != nil {
		return fmt.Errorf("audit log: %w", err)
	}
	defer auditLog.Close()
	if cfg.HostedClaim != nil && st.Snapshot().VaultCheck == nil && auditLog.Records() != 0 {
		return errors.New("hosted setup audit and vault state disagree")
	}
	// Without the hash the setup lines leave SSL_CERT_DIR out, and curl
	// cannot check the proxy listener.
	caHash, err := brokerCA.SubjectHash()
	if err != nil {
		logger.Warn("proxy CA: no subject hash, so the setup lines set no SSL_CERT_DIR", "error", err.Error())
	}
	startedAt := o.Clock.Now().UTC().Truncate(time.Second)
	var v *vault.Vault
	if snap := st.Snapshot(); snap.VaultCheck != nil {
		if ver, ok := consumePlannedRestart(cfg.DataDir, startedAt, logger); ok {
			v = vault.NewForUpgrade(snap.VaultCheck, o.Clock, admin.RecordExpiry(auditLog, logger), ver)
		} else {
			v = vault.New(snap.VaultCheck, o.Clock, admin.RecordExpiry(auditLog, logger))
		}
	} else {
		// Remove any stray marker before setup.
		consumePlannedRestart(cfg.DataDir, startedAt, logger)
		v = vault.New(nil, o.Clock, admin.RecordExpiry(auditLog, logger))
	}

	var adminTLS *tls.Config
	if cfg.AdminTLSCert != "" {
		cert, err := loadAdminTLSKeyPair(cfg.AdminTLSCert, cfg.AdminTLSKey)
		if err != nil {
			return fmt.Errorf("admin TLS certificate: %w", err)
		}
		adminTLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	}

	// Status lists the gates only while a gate process can answer for them.
	var gates []string
	var seamSecret config.Secret
	var relay admin.Relay
	if cfg.GateProcess != nil {
		gates = slices.Sorted(maps.Keys(cfg.Gates))
		seamSecret = cfg.GateProcess.SeamSecret
		relay = gate.NewRelay(*cfg.GateProcess, cfg.AdminOrigin, 0, nil)
	}
	// The request record of each authorize call, for the vault page (docs/seam.md §5).
	records := requests.NewWithClocks(o.Clock.Now, func() (time.Duration, bool) {
		return vault.ContinuousNow(o.Clock)
	}, cfg.GateTimeout)
	// The intake lives in memory only and only while the vault is unlocked
	// (docs/intake.md). scro import reaches it only through the agent host.
	intakes, err := intake.NewBox(intake.Options{
		Now:      o.Clock.Now,
		Unlocked: func() bool { return v.State() == vault.Unlocked },
		OnClose:  func(reason string) { logger.Info("intake closed", "reason", reason) },
	})
	if err != nil {
		return err
	}
	counts := counters.New(presets.Names())
	// The credential offers and requests live in memory only and only while
	// the vault is unlocked (docs/design/key-onboarding.md §4.3, §4.4).
	// scro add-key and scro request-key reach them only through the agent host.
	box, err := keybox.New(keybox.Options{
		Now:        o.Clock.Now,
		Unlocked:   func() bool { return v.State() == vault.Unlocked },
		BatchEnded: func(s keybox.OfferState) { counts.BatchOffer(s.String()) },
	})
	if err != nil {
		return err
	}
	var adminIntakes admin.Intakes
	var adminKeys admin.KeyBox
	var proxyKeys proxy.Keys
	var proxyKeyAdapter *keys
	var notices fetch.Notices
	if cfg.GateProcess != nil && cfg.GateProcess.AgentHost != "" {
		adminIntakes = intakes
		proxyKeyAdapter = &keys{Box: box, vault: v, setCredentialsOff: !cfg.TokenSetCredentials}
		adminKeys, proxyKeys, notices = box, proxyKeyAdapter, box
	}
	var fenceBackend devices.FenceBackend
	var deviceMetaKey []byte
	var admissionKey []byte
	blocksOpts := blocks.OpenOptions{}
	if cfg.FencePath != "" {
		ff, err := devices.OpenFileFence(cfg.DataDir, cfg.FencePath)
		if err != nil {
			return fmt.Errorf("SCRO_PROXY_FENCE_PATH: %w", err)
		}
		fenceBackend = ff
		deviceMetaKey, err = devices.LoadOrCreateDeviceMetaKey(cfg.DataDir)
		if err != nil {
			return fmt.Errorf("device meta key: %w", err)
		}
		// Persist blocks-rev.json at initialization on R21 volumes so any
		// subsequent restart/restore where devices.json or external Fence
		// already exists fails closed if blocks-rev.json is missing.
		blocksOpts.PersistOnInit = true
		if _, err := os.Stat(filepath.Join(cfg.DataDir, devices.DevicesStoreFile)); err == nil {
			blocksOpts.RequireSidecar = true
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("devices store stat: %w", err)
		}
		liveFence, fErr := fenceBackend.Read()
		switch {
		case fErr == nil:
			if !liveFence.IsPositivelyUninitialized() {
				blocksOpts.RequireSidecar = true
			}
			// Only staged R21 volumes permit rolling back to an older binary
			// such as v0.10.0 that mutates blocks.json without blocks-rev.json;
			// enforced/fenced/reset_pending volumes fail closed on mismatch.
			if liveFence.EnforcementMode == devices.ModeStaged {
				blocksOpts.AllowLegacyBlocksMutation = true
			}
		case errors.Is(fErr, devices.ErrFenceMissing):
		default:
			blocksOpts.RequireSidecar = true
		}
	}
	blockList, err := blocks.OpenWithOptions(cfg.DataDir, o.Clock.Now, blocksOpts)
	if err != nil {
		return err
	}
	// Keep interface fields untyped nil when disabled so != nil checks stay false.
	var adminCanaries admin.CanaryStore
	var proxyCanaries proxy.CanaryRecorder
	var proxyCanaryDecoys proxy.CanaryDecoyStore
	var fetchCanaryEvents fetch.CanaryEvents
	var counterCanaries canaryCounts
	if cfg.BreachCanaries {
		var canaryWake canaries.WakeFunc
		if r, ok := relay.(*gate.Relay); ok && r != nil {
			canaryWake = r.WakeCanaryEvents
		}
		canaryMgr, err := canaries.Open(canaries.Options{
			DataDir:     cfg.DataDir,
			Now:         o.Clock.Now,
			Logger:      logger,
			Wake:        canaryWake,
			Blocker:     blockList,
			VaultLocker: v,
			AuditLogger: auditLog,
		})
		if err != nil {
			return fmt.Errorf("canaries: %w", err)
		}
		defer canaryMgr.Close()
		for _, tok := range st.Snapshot().Tokens {
			if err := canaryMgr.SyncTokenMirror(tok.ID, tok.CanonicalAgentID(), tok.CanaryPolicy); err != nil {
				logger.Warn("canaries: initial token mirror failed", "token", tok.ID, "err", err)
			}
		}
		adminCanaries = canaryMgr
		proxyCanaries = canaryMgr
		proxyCanaryDecoys = canaryMgr
		fetchCanaryEvents = canaryMgr
		counterCanaries = canaryMgr
	}
	ephemeral := jwttrust.NewEphemeralStore(o.Clock.Now)
	jwtVerifier := jwttrust.NewVerifier(jwttrust.Options{Client: jwksClientWith(o, cfg, blockedEndpoints, upstreamRoots, jwksUpstreamDial), Now: o.Clock.Now})
	if cfg.AdmissionKeyFile != "" {
		ak, err := loadAdmissionKey(cfg.AdmissionKeyFile)
		if err != nil {
			return fmt.Errorf("SCRO_PROXY_ADMISSION_KEY_FILE: %w", err)
		}
		admissionKey = ak
	}

	var attestInterDER, attestRootDER []byte
	if cfg.AttestationIntermediate != "" {
		attestInterDER, err = attestation.LoadCertFileDER(cfg.AttestationIntermediate)
		if err != nil {
			return fmt.Errorf("SCRO_PROXY_ATTESTATION_INTERMEDIATE: %w", err)
		}
		attestRootDER, err = attestation.LoadCertFileDER(cfg.AttestationRoot)
		if err != nil {
			return fmt.Errorf("SCRO_PROXY_ATTESTATION_ROOT: %w", err)
		}
	}
	proxyCADigest := func() string {
		if brokerCA == nil {
			return ""
		}
		_, _, sha256Hex, err := brokerCA.Info()
		if err != nil {
			return ""
		}
		return sha256Hex
	}
	var vaultCertSPKI, uiCertSPKI func() (string, error)
	if cfg.AttestationVaultCert != "" {
		vaultPath := cfg.AttestationVaultCert
		vaultCertSPKI = func() (string, error) {
			return attestation.LeafSPKISHA256FromFile(vaultPath)
		}
	}
	if cfg.AttestationUICert != "" {
		uiPath := cfg.AttestationUICert
		uiCertSPKI = func() (string, error) {
			return attestation.LeafSPKISHA256FromFile(uiPath)
		}
	}
	hostedBindings := attestation.HostedBindings{
		Required:       cfg.HostedClaim != nil,
		SettingsSHA256: cfg.AttestationSettingsSHA256,
		VaultTLSSPKI:   vaultCertSPKI,
		UITLSSPKI:      uiCertSPKI,
	}
	var attestService admin.AttestationService
	hasAzureAttest := cfg.AttestationAzureSKRURL != "" ||
		cfg.AttestationAzureMAAEndpoint != "" ||
		cfg.AttestationAzureCCEPolicyFile != ""
	if hasAzureAttest {
		if cfg.AttestationAzureSKRURL == "" || cfg.AttestationAzureMAAEndpoint == "" || cfg.AttestationAzureCCEPolicyFile == "" {
			return errors.New("SCRO_PROXY_ATTESTATION_AZURE_SKR_URL, SCRO_PROXY_ATTESTATION_AZURE_MAA_ENDPOINT, and SCRO_PROXY_ATTESTATION_AZURE_CCE_POLICY_FILE must be set together")
		}
		if cfg.AttestationSettingsSHA256 == "" || cfg.AttestationVaultCert == "" || cfg.AttestationUICert == "" {
			return errors.New("azure SKR attestation requires SCRO_PROXY_ATTESTATION_SETTINGS_SHA256, SCRO_PROXY_ATTESTATION_VAULT_CERT, and SCRO_PROXY_ATTESTATION_UI_CERT")
		}
		ccePolicy, err := attestation.LoadCCEPolicyBase64File(cfg.AttestationAzureCCEPolicyFile)
		if err != nil {
			return fmt.Errorf("SCRO_PROXY_ATTESTATION_AZURE_CCE_POLICY_FILE: %w", err)
		}
		azureSvc, err := attestation.NewAzureSKRService(attestation.AzureSKRConfig{
			Endpoint:        cfg.AttestationAzureSKRURL,
			MAAEndpoint:     cfg.AttestationAzureMAAEndpoint,
			CCEPolicy:       ccePolicy,
			ProxyCADigest:   proxyCADigest,
			Bindings:        hostedBindings,
			IntermediateDER: attestInterDER,
			RootDER:         attestRootDER,
		})
		if err != nil {
			return fmt.Errorf("azure attestation: %w", err)
		}
		attestService = azureSvc
	} else {
		awsSvc := attestation.NewService(nil, attestInterDER, attestRootDER, proxyCADigest)
		awsSvc.SetHostedBindings(hostedBindings)
		attestService = awsSvc
	}
	var px *proxy.Proxy
	var sshBroker *sshbroker.Broker
	primaryProxyHost := ""
	if len(cfg.ProxyHosts) > 0 {
		primaryProxyHost = cfg.ProxyHosts[0]
	}
	keycheckDial := upstreamDial
	if keycheckDial == nil {
		keycheckDial = newBlockedUpstreamProxyDialer(nil, upstreamRoots, nil, blockedEndpoints, o.Resolver, nil, nil)
	}
	adminHandler, err := admin.New(admin.Options{
		Counters:             counts,
		HostedClaim:          cfg.HostedClaim,
		Store:                st,
		Vault:                v,
		Audit:                auditLog,
		RelyingParty:         webauthn.RelyingParty{ID: cfg.RPID, Origin: cfg.AdminOrigin},
		Gates:                gates,
		UIOrigin:             cfg.UIOrigin,
		Relay:                relay,
		RelayNames:           admin.RelayNames,
		Requests:             records,
		TrustedProxy:         cfg.VaultTrustedProxy,
		PrivateApprovalPeers: cfg.VaultPrivateApprovalPeers,
		CA:                   brokerCA,
		Attestation:          attestService,
		MaxWindow:            cfg.MaxWindow,
		MaxTokenTTL:          cfg.MaxTokenTTL,
		// SCRO_PROXY_TOKEN_SET_CREDENTIALS=off (D135).
		TokenSetCredentialsOff: !cfg.TokenSetCredentials,
		PasskeyOffers:          cfg.PasskeyOffers,
		DisablePGTargetOffers:  !cfg.PGBroker,
		DisableSSHOffers:       !cfg.SSHBroker,
		OnSSHTargetChanged: func(targetID string) {
			if sshBroker != nil {
				sshBroker.ClearTarget(targetID)
			}
		},
		OnSSHCredentialChanged: func(credentialID string) {
			if sshBroker != nil {
				sshBroker.ClearCredential(credentialID)
			}
		},
		ProxyHost:         primaryProxyHost,
		ProxyPort:         cfg.ProxyPort(),
		NoProxy:           proxy.NoProxy(),
		EgressIPs:         cfg.VaultEgressIPs,
		UpstreamCA:        upstreamCAInfo,
		UpstreamProxyURL:  cfg.UpstreamProxyURL,
		JWKSAllowCIDRs:    cfg.JWKSAllowCIDRs,
		Intakes:           adminIntakes,
		Keys:              adminKeys,
		KeyChecker:        keycheck.New(keycheck.Options{UpstreamRoots: upstreamRoots, Dial: keycheckDial, Now: o.Clock.Now}),
		JWTTrustChecker:   jwtVerifier,
		OnJWTTrustChanged: func(trustID string) { ephemeral.RevokeTrust(trustID) },
		OnMCPOAuthStored: func(offerID []byte, credID, credStamp string) (string, error) {
			if px == nil {
				return "", errors.New("proxy not ready")
			}
			return px.OnMCPOAuthOfferStored(offerID, credID, credStamp)
		},
		OnMCPOAuthEvict: func(credID string) {
			if px == nil {
				return
			}
			px.DeleteMCPOAuth(credID)
		},
		OnCredentialEvict: func(credID string) {
			if px == nil {
				return
			}
			px.EvictRedactor(credID)
		},
		Blocks:   blockList,
		Canaries: adminCanaries,
		Runs:     ephemeral.Runs,
		Sessions: func(agentID string) []admin.SessionView {
			if px == nil {
				return nil
			}
			active := px.ActiveSessions(agentID)
			out := make([]admin.SessionView, len(active))
			for i, s := range active {
				out[i] = admin.SessionView{
					InstanceID:  s.InstanceID,
					GroupID:     s.GroupID,
					DisplayHint: s.DisplayHint,
					LastSeen:    s.LastSeen,
				}
			}
			return out
		},
		ReadCookieKey: readCookieKey,
		HintClient:    hintClientWith(upstreamRoots, upstreamDial, o.Resolver, o.Dial != nil, blockedEndpoints),
		Version:       o.Version,
		Build:         o.Build,
		StartedAt:     startedAt,
		Now:           o.Clock.Now,
		Logger:        logger,
		DataDir:       cfg.DataDir,
		Fence:         fenceBackend,
		DeviceMetaKey: deviceMetaKey,
		SeamSecret:    seamSecret.Reveal(),
		AdmissionKey:  admissionKey,
		VaultOrigin:   cfg.AdminOrigin,
		VaultRPID:     cfg.RPID,
	})
	if err != nil {
		return err
	}
	if err := o.ReviewDemo.enable(adminHandler, v, cfg.RPID, filepath.Join(cfg.DataDir, AuditFile), st, logger); err != nil {
		return err
	}
	if proxyKeyAdapter != nil {
		proxyKeyAdapter.admin = adminHandler
	}

	adapter := &adapter{
		store:       st,
		vault:       v,
		audit:       auditLog,
		binder:      adminHandler,
		ephemeral:   ephemeral,
		blocks:      blockList,
		jwtVerifier: jwtVerifier,
		vaultOrigin: cfg.AdminOrigin,
		now:         o.Clock.Now,
		build:       o.Build,
		startedAt:   startedAt,
	}
	var proxyPGBroker proxy.PGBroker
	var pgBrokerInstance *pgbroker.Broker
	if cfg.PGBroker && cfg.GateProcess != nil {
		logger.Info("pg broker is on (SCRO_PROXY_PG_BROKER=on)")
		blockedPrefixes := slices.Clone(cfg.SelfAddrs)
		if o.TestMappedHost == nil {
			if ifAddrs, err := net.InterfaceAddrs(); err == nil {
				for _, a := range ifAddrs {
					if p, err := netip.ParsePrefix(a.String()); err == nil {
						addr := p.Addr().Unmap()
						if !addr.IsLoopback() {
							bits := 32
							if addr.Is6() {
								bits = 128
							}
							blockedPrefixes = append(blockedPrefixes, netip.PrefixFrom(addr, bits))
						}
					}
				}
			}
		}
		actionClient := gate.NewActionClient(*cfg.GateProcess, cfg.GateTimeout, nil, records)
		pgBrokerInstance = pgbroker.New(pgbroker.Options{
			Store:             st,
			Vault:             adapter,
			Authorizer:        actionClient,
			SeamSecret:        cfg.GateProcess.SeamSecret.Reveal(),
			Now:               o.Clock.Now,
			AllowLoopbackTest: o.TestMappedHost != nil,
			BlockedPrefixes:   blockedPrefixes,
			Resolver:          o.Resolver,
			IsBlocked:         blockedEndpoints.IsBlocked,
			Dial:              upstreamDial,
		})
		proxyPGBroker = pgBrokerInstance
	}
	// Interface fields stay untyped nil while the broker is off.
	var proxySSHBroker proxy.SSHBroker
	var proxySSHOffers proxy.SSHOffers
	if cfg.SSHBroker {
		proxySSHOffers = adminHandler
	}
	if cfg.SSHBroker && cfg.GateProcess != nil {
		resolver := o.Resolver
		if resolver == nil {
			resolver = net.DefaultResolver
		}
		sshBroker = sshbroker.New(sshbroker.Options{
			Store:         sshStore{st, adapter},
			Vault:         sshVault{adapter},
			Authorizer:    gate.NewActionClient(*cfg.GateProcess, sshbroker.HoldTimeout, nil, records),
			Approvers:     adminHandler,
			SeamSecret:    cfg.GateProcess.SeamSecret.Reveal(),
			Now:           o.Clock.Now,
			WindowEndsAt:  func() time.Time { return v.Status().WindowEndsAt },
			Resolver:      resolver,
			IsLocal:       localAddr(cfg.SelfAddrs),
			AllowLoopback: o.TestMappedHost != nil,
			LocalHostKeys: func() [][]byte { return sshbroker.ReadLocalHostKeys("/etc/ssh/ssh_host_*_key.pub") },
			ApproverFloor: cfg.SSHApproverFloor,
			Logger:        logger,
		})
		proxySSHBroker = sshBroker
		v.OnClose(sshBroker.Clear)
		blockList.OnStart(sshBroker.ClearBlock)
	}
	v.OnClose(adminHandler.ClearSSHOffers)
	redactorBudget := redact.NewBudget(redact.DefaultBudgetBytes)
	px, err = proxy.New(proxy.Config{
		Counters:               counts,
		RedactorBudget:         redactorBudget,
		CA:                     brokerCA,
		Tokens:                 adapter,
		Credentials:            adapter,
		Vault:                  adapter,
		Blocks:                 blockList,
		Canaries:               proxyCanaries,
		CanaryDecoys:           proxyCanaryDecoys,
		TLS:                    cfg.ProxyTLS,
		RequireProxyProtocolV2: cfg.RequireProxyProtocolV2,
		TrustedRouters:         cfg.TrustedRouters,
		GateProcess:            cfg.GateProcess,
		GateTimeout:            cfg.GateTimeout,
		BodyPreviewLimit:       cfg.BodyPreviewLimit,
		Gates:                  cfg.Gates,
		Requests:               records,
		Intakes:                intakes,
		Keys:                   proxyKeys,
		JWTExchanger:           adapter,
		EnrollHandler:          adminHandler,
		Agents:                 adapter.Agents,
		VaultOrigin:            cfg.AdminOrigin,
		CAHash:                 caHash,
		CAHashFunc: func() string {
			h, _ := brokerCA.SubjectHash()
			return h
		},
		OAuthSessionsPath: filepath.Join(cfg.DataDir, oauthcache.SessionsFile),
		OAuthKeySource:    func() ([]byte, error) { return v.DeriveSessionKey(oauthcache.HKDFInfo) },
		OAuthSealToKey:    v.SealToSealKey,
		OAuthSendOffer:    func(o keybox.Offer) (keybox.Offer, error) { return box.Send(o, vault.OfferCode) },
		OAuthAllowHost:    o.TestMappedHost,
		PGBroker:          proxyPGBroker,
		SSHBroker:         proxySSHBroker,
		SSHOffers:         proxySSHOffers,
		BlockBlindSSH:     cfg.BlockBlindSSH,
		PGTargetOffer: func(target store.PGTarget) (proxy.PGTargetOfferReply, error) {
			offer, err := adminHandler.OfferPGTarget(target)
			if err != nil {
				if errors.Is(err, vault.ErrLocked) {
					return proxy.PGTargetOfferReply{}, proxy.ErrVaultLocked
				}
				if errors.Is(err, admin.ErrPGBrokerDisabled) {
					return proxy.PGTargetOfferReply{}, proxy.ErrPGBrokerDisabled
				}
				return proxy.PGTargetOfferReply{}, err
			}
			return proxy.PGTargetOfferReply{
				OfferID:        offer.OfferID,
				Code:           offer.Code,
				ContractSHA256: offer.ContractSHA256,
				ExpiresAt:      offer.ExpiresAt,
			}, nil
		},
		SelfAddrs:        cfg.SelfAddrs,
		BlockedEndpoints: blockedEndpoints,
		Now:              o.Clock.Now,
		Logger:           logger,
		UpstreamRoots:    upstreamRoots,
		Resolver:         o.Resolver,
		Dial:             upstreamDial,
		RemoteDNS:        remoteDNS,
	})
	if err != nil {
		return err
	}
	v.OnClose(px.DropGoogleTokens)
	v.OnClose(px.DropAzureTokens)
	v.OnClose(px.DropMCPSchemas)
	v.OnClose(px.DropMCPOAuth)
	v.OnClose(px.WindowClosed)
	v.OnClose(ephemeral.ClearAll)
	v.OnClose(adminHandler.ClearPGTargetOffers)
	if pgBrokerInstance != nil {
		v.OnClose(pgBrokerInstance.Clear)
	}
	counterReads := &counterSource{
		store: st, vault: v, audit: auditLog, counts: counts, canaries: counterCanaries,
		settings: counters.Settings{
			MountWait:      cfg.DataDirWaitTimeout > 0,
			SeamSecretFile: cfg.GateProcess != nil && cfg.GateProcess.HasSeamSecretFile(),
		},
	}
	counterReads.setPreviewLimits(gate.PreviewLimitsFromConfig(cfg.BodyPreviewLimit, cfg.Gates))
	fetchBlocked := blockedEndpoints
	if upstreamDial != nil && o.Dial == nil {
		// upstreamDial is newBlockedUpstreamProxyDialer, which already checks
		// blockedEndpoints and owns hostname resolution (including RemoteDNS).
		fetchBlocked = nil
	}
	fetchHandler, err := fetch.New(fetch.Config{
		Counters:         counterReads,
		RedactorBudget:   redactorBudget,
		Credentials:      adapter,
		PGTargets:        st,
		SSHTargets:       st,
		Tokens:           adapter,
		Notices:          notices,
		PasskeyOffers:    adminHandler,
		MachineOffers:    machineOffersAdapter{adminHandler},
		Vault:            adapter,
		Passkeys:         adminHandler,
		VaultStates:      adapter,
		Requests:         records,
		Audit:            auditLog,
		SeamSecret:       seamSecret,
		Gates:            cfg.Gates,
		Now:              o.Clock.Now,
		Logger:           logger,
		UpstreamRoots:    upstreamRoots,
		Dial:             upstreamDial,
		Resolver:         o.Resolver,
		BlockedEndpoints: fetchBlocked,
		OnUpstream:       px.RecordUpstream,
		DevicesSeam:      adminHandler,
		GoogleTokens:     px,
		CanaryEvents:     fetchCanaryEvents,
		AzureTokens:      px,
	})
	if err != nil {
		return err
	}

	proxyLs, adminLs, fetchL, err := resolveListeners(cfg, o.ActivatedListeners)
	if err != nil {
		return err
	}
	defer func() {
		for _, l := range proxyLs {
			_ = l.Close()
		}
		for _, l := range adminLs {
			_ = l.Close()
		}
		_ = fetchL.Close()
	}()
	if err := validateAdminListenersTransport(adminLs, adminTLS != nil, cfg.AdminPlaintextPrivateNetwork); err != nil {
		return err
	}
	registerListenerAddrs(blockedEndpoints, proxyLs, adminLs, fetchL, cfg.FetchUnixSocket != "")
	if adminTLS != nil {
		for i, l := range adminLs {
			adminLs[i] = tls.NewListener(l, adminTLS)
		}
	}

	// D102: SIGUSR1 is handled before the pid file names this process; its
	// default action would terminate serve. SIGHUP reloads SCRO_PROXY_GATES_FILE (Q7).
	usr1 := make(chan os.Signal, 1)
	signal.Notify(usr1, syscall.SIGUSR1)
	defer signal.Stop(usr1)
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)

	pidPath := filepath.Join(cfg.DataDir, PIDFile)
	if err := os.WriteFile(pidPath, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600); err != nil {
		return fmt.Errorf("pid file: %w", err)
	}
	defer os.Remove(pidPath)

	errLog := slog.NewLogLogger(logger.Handler(), slog.LevelDebug)
	adminH, fetchH := listenerHandlers(adminHandler, fetchHandler, adminTLS != nil, cfg.FetchUnixSocket != "", logger)
	adminSrv := &http.Server{
		Handler:           adminH,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          errLog,
	}
	fetchSrv := &http.Server{
		Handler:           fetchH,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      fetch.DefaultTimeout + 30*time.Second,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          errLog,
	}

	served := make(chan error, len(proxyLs)+len(adminLs)+2)
	var claimSrv *http.Server
	if cfg.HostedClaimSocket {
		l, err := listenHostedClaims(dataDir, cfg.HostedClaimSocketPath)
		if err != nil {
			return err
		}
		defer l.Close()
		claimSrv = &http.Server{
			Handler:           adminHandler.HostedClaimHandler(),
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      30 * time.Second,
			ErrorLog:          errLog,
		}
		go func() { served <- fmt.Errorf("hosted claim listener: %w", claimSrv.Serve(l)) }()
	}
	for _, l := range proxyLs {
		go func(ln net.Listener) { served <- fmt.Errorf("proxy listener: %w", px.Serve(ln)) }(l)
	}
	for _, l := range adminLs {
		go func(ln net.Listener) { served <- fmt.Errorf("vault listener: %w", adminSrv.Serve(ln)) }(l)
	}
	go func() { served <- fmt.Errorf("fetch listener: %w", fetchSrv.Serve(fetchL)) }()

	proxyAddrs := make([]string, len(proxyLs))
	for i, l := range proxyLs {
		proxyAddrs[i] = l.Addr().String()
	}
	adminAddrs := make([]string, len(adminLs))
	for i, l := range adminLs {
		adminAddrs[i] = l.Addr().String()
	}
	logger.Info("listening",
		"proxy_addr", proxyAddrs[0], "proxy_addrs", proxyAddrs, "proxy_tls", cfg.ProxyTLS, "require_proxy_protocol_v2", cfg.RequireProxyProtocolV2, "proxy_hosts", cfg.ProxyHosts,
		"vault_addr", adminAddrs[0], "vault_addrs", adminAddrs, "vault_tls", adminTLS != nil,
		"fetch_addr", fetchL.Addr().String(), "vault", v.State().String())
	if adminTLS == nil {
		logger.Warn("vault listener serves plain HTTP: put it behind a TLS reverse proxy on this host, or set SCRO_PROXY_VAULT_TLS_CERT and SCRO_PROXY_VAULT_TLS_KEY; the unlock request carries the vault key")
	}
	if len(cfg.SelfAddrs) == 0 {
		logger.Warn("SCRO_PROXY_SELF_ADDRS is empty: blind tunnels refuse only interface addresses; behind NAT set it to this VM's public addresses so an agent cannot reach this VM through the proxy")
	}
	if !cfg.ProxyTLS {
		logger.Warn("proxy listener serves plain TCP: machine tokens cross the network in clear text; use it only on a private network or tunnel")
	}
	if cfg.PasskeyOffers {
		logger.Warn("passkey offers are on (SCRO_PROXY_PASSKEY_OFFERS=on): whoever reaches the vault listener can offer a passkey, which one tap on the vault page adds as approves only; turn offers on for a canary box only, never in production")
	}
	if cfg.BreachCanaries {
		logger.Info("breach canaries are on (SCRO_PROXY_BREACH_CANARIES=on)")
	}
	if o.Ready != nil {
		o.Ready(Addrs{Proxy: proxyLs[0].Addr(), Admin: adminLs[0].Addr(), Fetch: fetchL.Addr()})
	}

	var sweepC <-chan time.Time
	if fenceBackend != nil {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		sweepC = ticker.C
	}
	var runErr error
loop:
	for {
		select {
		case <-sweepC:
			adminHandler.SweepExpiredAttempts()
		case <-ctx.Done():
			logger.Info("shutting down")
			break loop
		case <-usr1:
			adminHandler.LocalLock()
		case <-hup:
			if cfg.GatesFile == "" {
				logger.Info("SIGHUP ignored: SCRO_PROXY_GATES_FILE is not set")
				continue
			}
			next, err := config.LoadGatesFile(cfg.GatesFile)
			if err != nil {
				logger.Error("fetch lists reload failed; keeping previous lists", "file", cfg.GatesFile, "err", err)
				continue
			}
			if err := gate.PreviewLimitsFromConfig(cfg.BodyPreviewLimit, next).Validate(); err != nil {
				logger.Error("gate preview limits reload failed; keeping previous settings", "file", cfg.GatesFile, "err", err)
				continue
			}
			if err := fetchHandler.ReloadGates(next); err != nil {
				logger.Error("fetch lists reload failed; keeping previous lists", "file", cfg.GatesFile, "err", err)
				continue
			}
			if err := px.ReloadGates(next); err != nil {
				logger.Error("gate preview limits reload failed", "file", cfg.GatesFile, "err", err)
				continue
			}
			counterReads.setPreviewLimits(gate.PreviewLimitsFromConfig(cfg.BodyPreviewLimit, next))
			logger.Info("fetch lists reloaded", "file", cfg.GatesFile)
		case err := <-served:
			runErr = err
			logger.Error("listener stopped", "err", err)
			break loop
		}
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
	defer cancel()
	doneAdmin := make(chan struct{})
	doneFetch := make(chan struct{})
	go func() {
		defer close(doneAdmin)
		if err := adminSrv.Shutdown(shutdownCtx); err != nil {
			_ = adminSrv.Close()
		}
	}()
	go func() {
		defer close(doneFetch)
		_ = fetchSrv.Shutdown(shutdownCtx)
	}()
	_ = px.Shutdown(shutdownCtx)
	if claimSrv != nil {
		if err := claimSrv.Shutdown(shutdownCtx); err != nil {
			_ = claimSrv.Close()
		}
	}
	<-doneAdmin
	<-doneFetch
	if cfg.HostedClaim != nil {
		adminHandler.StopHostedSetup()
	}
	return runErr
}

// listenAll binds the proxy and admin TCP listeners and either the TCP or
// Unix-socket fetch listener. On any error, all previously bound listeners are
// closed.
func listenAll(proxyAddr, adminAddr, fetchAddr, fetchUnixSocket string) (proxyL, adminL, fetchL net.Listener, err error) {
	var opened []net.Listener
	closeOpened := func() {
		for _, l := range opened {
			_ = l.Close()
		}
	}
	proxyL, err = net.Listen("tcp", proxyAddr)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("listen on %s: %w", proxyAddr, err)
	}
	opened = append(opened, proxyL)
	adminL, err = net.Listen("tcp", adminAddr)
	if err != nil {
		closeOpened()
		return nil, nil, nil, fmt.Errorf("listen on %s: %w", adminAddr, err)
	}
	opened = append(opened, adminL)
	if fetchUnixSocket != "" {
		fetchL, err = uds.Listen(fetchUnixSocket)
		if err != nil {
			closeOpened()
			return nil, nil, nil, fmt.Errorf("listen on unix socket %s: %w", fetchUnixSocket, err)
		}
	} else {
		fetchL, err = net.Listen("tcp", fetchAddr)
		if err != nil {
			closeOpened()
			return nil, nil, nil, fmt.Errorf("listen on %s: %w", fetchAddr, err)
		}
	}
	return proxyL, adminL, fetchL, nil
}

// adapter serves the store and the vault to the proxy and the fetch listener.
type adapter struct {
	store       *store.Store
	vault       *vault.Vault
	audit       *audit.Log
	binder      *admin.Handler
	ephemeral   *jwttrust.EphemeralStore
	blocks      *blocks.List
	jwtVerifier *jwttrust.Verifier
	vaultOrigin string
	now         func() time.Time
	build       string
	startedAt   time.Time
}

// Bind implements proxy.Tokens: the admin handler writes the first use's
// binding with its record and state MACs and its audit record (C159).
func (a *adapter) Bind(id string, addr netip.Addr) (store.Token, error) {
	return a.binder.BindFirstUse(id, addr)
}

// Token implements proxy.Tokens: a record whose MAC fails is an error while
// unlocked; while locked the record is returned unverified (D48).
func (a *adapter) Token(id string) (store.Token, bool, error) {
	t, ok := a.store.Token(id)
	if !ok {
		if a.ephemeral != nil && a.vault.State() == vault.Unlocked {
			if et, found := a.ephemeral.Lookup(id); found {
				return et.Token, true, nil
			}
		}
		return store.Token{}, false, errors.New("unknown machine token")
	}
	err := store.CheckTokenMAC(a.vault, t)
	if errors.Is(err, vault.ErrLocked) {
		return t, false, nil
	}
	if err != nil {
		return store.Token{}, false, err
	}
	return t, true, nil
}

// Exchange implements proxy.JWTExchanger.
func (a *adapter) Exchange(ctx context.Context, rawJWT, requestedTrustID string, requestedTTLS int64, agentAddr, fallbackHint string) (proxy.ExchangeAnswer, *jwttrust.VerifyError) {
	if a.vault.State() != vault.Unlocked {
		return proxy.ExchangeAnswer{}, &jwttrust.VerifyError{Status: http.StatusServiceUnavailable, Code: "vault_locked", Message: "vault locked"}
	}
	if a.jwtVerifier == nil || a.ephemeral == nil {
		return proxy.ExchangeAnswer{}, &jwttrust.VerifyError{Status: http.StatusServiceUnavailable, Code: "unavailable", Message: "JWT exchange is not configured"}
	}
	st := a.store.Snapshot()
	var trusts []store.JWTTrust
	var trustIDs []string
	for _, jt := range st.JWTTrusts {
		if err := store.CheckJWTTrustMAC(a.vault, jt); err != nil {
			continue
		}
		trusts = append(trusts, jt)
		trustIDs = append(trustIDs, jt.ID)
	}
	lockEpoch, trustRevs := a.ephemeral.SnapshotRevisions(trustIDs)
	res, verr := a.jwtVerifier.Verify(ctx, rawJWT, trusts, a.vaultOrigin, requestedTrustID)
	if verr != nil {
		return proxy.ExchangeAnswer{}, verr
	}
	if res.Control {
		return proxy.ExchangeAnswer{
			Control: true,
			TrustID: res.Trust.ID,
			AgentID: res.Trust.CanonicalAgentID(),
		}, nil
	}
	committed := false
	defer func() {
		if !committed && res.Trust.RequireJTI && res.JTI != "" {
			a.jwtVerifier.ReleaseJTI(res.Trust.ID, res.JTI)
		}
	}()
	// Re-check vault state and trust integrity after potentially slow JWKS I/O.
	if a.vault.State() != vault.Unlocked {
		return proxy.ExchangeAnswer{}, &jwttrust.VerifyError{Status: http.StatusServiceUnavailable, Code: "vault_locked", Message: "vault locked"}
	}
	curSnap := a.store.Snapshot()
	curIdx := slices.IndexFunc(curSnap.JWTTrusts, func(t store.JWTTrust) bool { return t.ID == res.Trust.ID })
	if curIdx < 0 || !bytes.Equal(curSnap.JWTTrusts[curIdx].MAC, res.Trust.MAC) {
		return proxy.ExchangeAnswer{}, &jwttrust.VerifyError{Status: http.StatusUnauthorized, Code: "invalid_token", Message: "cloud job changed or was removed"}
	}
	if !a.jwtVerifier.AllowTrustExchange(res.Trust.ID) {
		return proxy.ExchangeAnswer{}, &jwttrust.VerifyError{Status: http.StatusTooManyRequests, Code: "rate_limited", Message: "too many JWT exchanges for this trust; try again shortly"}
	}
	now := time.Now
	if a.now != nil {
		now = a.now
	}
	nowUTC := now().UTC()
	if !nowUTC.Before(res.ExpiresAt) {
		return proxy.ExchangeAnswer{}, &jwttrust.VerifyError{Status: http.StatusUnauthorized, Code: "invalid_token", Message: "JWT has expired"}
	}
	ttlS := res.Trust.TTLS
	if requestedTTLS >= store.MinJWTTrustTTLS && requestedTTLS < ttlS {
		ttlS = requestedTTLS
	}
	hint := res.DisplayHint
	if hint == "" && fallbackHint != "" {
		hint = store.SanitizeDisplayHint(fallbackHint)
	}
	rawTok, et, err := a.ephemeral.MintIfCurrent(res.Trust, res.Sub, res.InstanceID, hint, time.Duration(ttlS)*time.Second, lockEpoch, trustRevs[res.Trust.ID])
	if err != nil {
		if errors.Is(err, jwttrust.ErrStaleExchangeState) {
			if a.vault.State() != vault.Unlocked {
				return proxy.ExchangeAnswer{}, &jwttrust.VerifyError{Status: http.StatusServiceUnavailable, Code: "vault_locked", Message: "vault locked"}
			}
			return proxy.ExchangeAnswer{}, &jwttrust.VerifyError{Status: http.StatusUnauthorized, Code: "invalid_token", Message: "cloud job changed or was removed"}
		}
		if errors.Is(err, jwttrust.ErrEphemeralStoreFull) {
			return proxy.ExchangeAnswer{}, &jwttrust.VerifyError{Status: http.StatusServiceUnavailable, Code: "capacity_exceeded", Message: "ephemeral token capacity reached; try again shortly"}
		}
		return proxy.ExchangeAnswer{}, &jwttrust.VerifyError{Status: http.StatusInternalServerError, Code: "internal", Message: "could not mint ephemeral token"}
	}
	entry, err := audit.JWTTrustExchange(nowUTC, res.Trust.ID, res.Issuer, res.Sub, res.InstanceID, res.Trust.CanonicalAgentID(), et.Token.ID, agentAddr, ttlS)
	if err != nil || a.audit.Append(entry) != nil {
		a.ephemeral.RevokeToken(et.Token.ID)
		return proxy.ExchangeAnswer{}, &jwttrust.VerifyError{Status: http.StatusServiceUnavailable, Code: "audit_unavailable", Message: "audit log unavailable"}
	}
	committed = true
	return proxy.ExchangeAnswer{
		TrustID:   res.Trust.ID,
		AgentID:   res.Trust.CanonicalAgentID(),
		RawToken:  rawTok,
		Ephemeral: et,
	}, nil
}

// LookupEphemeral implements proxy.JWTExchanger.
func (a *adapter) LookupEphemeral(tokenID string) (jwttrust.EphemeralToken, bool) {
	if a.ephemeral == nil || a.vault.State() != vault.Unlocked {
		return jwttrust.EphemeralToken{}, false
	}
	return a.ephemeral.Lookup(tokenID)
}

// RevokeEphemeral implements proxy.JWTExchanger.
func (a *adapter) RevokeEphemeral(tokenID string) bool {
	if a.ephemeral == nil {
		return false
	}
	return a.ephemeral.RevokeToken(tokenID)
}

// Tokens implements fetch.Tokens.
func (a *adapter) Tokens() []store.Token {
	return a.store.Snapshot().Tokens
}

// JWTTrusts implements fetch.Tokens.
func (a *adapter) JWTTrusts() []store.JWTTrust {
	return a.store.JWTTrusts()
}

// Agents lists the stored tokens' agent ids, sorted and unique, for
// GET /v1/agents.
func (a *adapter) Agents() []string {
	tokens := a.store.Snapshot().Tokens
	ids := make([]string, 0, len(tokens))
	for _, t := range tokens {
		ids = append(ids, t.CanonicalAgentID())
	}
	return slices.Compact(slices.Sorted(slices.Values(ids)))
}

// Credentials implements proxy.Credentials and fetch.Credentials.
func (a *adapter) Credentials() []store.Credential {
	return a.store.Credentials()
}

// IsCredentialRetired implements fetch.RetiredCredentials.
func (a *adapter) IsCredentialRetired(id string) bool {
	return a.store.IsCredentialRetired(id)
}

// Unlocked implements proxy.Vault.
func (a *adapter) Unlocked() bool {
	return a.vault.State() == vault.Unlocked
}

// LockedBy implements proxy.Vault.
func (a *adapter) LockedBy() string {
	return a.vault.Status().LockedBy()
}

// VaultState implements fetch.VaultStates.
func (a *adapter) VaultState() fetch.VaultState {
	snap := a.binder.VaultStateSnapshot(a.audit.Records)
	return fetch.VaultState{
		Vault: snap.Vault.State.String(), Since: snap.Vault.Since, WindowEndsAt: snap.Vault.WindowEndsAt,
		LockedBy: snap.Vault.LockedBy(), UpgradeVersion: snap.Vault.UpgradeVersion,
		Build: a.build, StartedAt: a.startedAt,
		StateSeq: snap.StateSeq, AuditRecords: snap.AuditRecords,
		VaultID: snap.VaultID, SecurityChanges: snap.SecurityChanges,
		Blocks:            snap.Blocks,
		RecentBlocks:      snap.RecentBlocks,
		BlocksRev:         snap.BlocksRev,
		BlocksUnavailable: snap.BlocksErr != nil,
		EnforcementMode:   snap.EnforcementMode, EnforcementGeneration: snap.EnforcementGeneration,
		GlobalSignoutEpoch: snap.GlobalSignoutEpoch, FenceSeq: snap.FenceSeq,
	}
}

func loadAdmissionKey(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("admission key is not a regular file")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("admission key has mode %o; want 0600", info.Mode().Perm())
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

// sshStore reads the stored keys and targets for the SSH broker.
type sshStore struct {
	st *store.Store
	a  *adapter
}

func (s sshStore) SSHTargets() []store.SSHTarget   { return s.st.SSHTargets() }
func (s sshStore) Credentials() []store.Credential { return s.a.Credentials() }

// sshVault opens SSH keys for the SSH broker, and nothing else.
type sshVault struct{ a *adapter }

func (v sshVault) Unlocked() bool { return v.a.Unlocked() }

func (v sshVault) OpenSecret(c store.Credential) ([]byte, error) {
	if c.SSH == nil {
		return nil, errors.New("not an SSH key")
	}
	return v.a.OpenSecret(c)
}

// localAddr reports whether an address is this machine's own: one of its
// interfaces' or a self address. It answers yes when it cannot list them.
func localAddr(selfAddrs []netip.Prefix) func(netip.Addr) bool {
	return func(a netip.Addr) bool {
		if slices.ContainsFunc(selfAddrs, func(p netip.Prefix) bool { return p.Contains(a) }) {
			return true
		}
		addrs, err := net.InterfaceAddrs()
		return err != nil || slices.ContainsFunc(addrs, func(i net.Addr) bool {
			p, err := netip.ParsePrefix(i.String())
			return err == nil && p.Addr().Unmap() == a
		})
	}
}

// OpenSecret implements proxy.Vault and fetch.Vault.
func (a *adapter) OpenSecret(c store.Credential) ([]byte, error) {
	secret, err := store.OpenCredential(a.vault, c)
	if errors.Is(err, vault.ErrLocked) {
		return nil, proxy.ErrVaultLocked
	}
	return secret, err
}

// keys serves the agent host's key routes: the box's offers and requests and
// the vault's seal key.
type keys struct {
	*keybox.Box
	vault             *vault.Vault
	admin             *admin.Handler
	setCredentialsOff bool
}

func (k *keys) SealKey() ([]byte, error)   { return k.vault.SealKey() }
func (k *keys) SealKeyPQ() ([]byte, error) { return k.vault.SealKeyPQ() }

// CheckCustomOffer checks a Custom offer by the credential form's rules (C297).
func (k *keys) CheckCustomOffer(o keybox.Offer) error { return admin.CheckCustomOffer(o) }

// CheckSetRules checks a proposed credential.set_rules change by admin's rules.
func (k *keys) CheckSetRules(c store.Credential, allow, ask, deny []allowlist.Rule, inject []store.Injection) error {
	return admin.CheckSetRules(c, allow, ask, deny, inject)
}

// CheckOfferOverlap checks whether adding preset (with env) to forAgents would
// clash with a stored credential on any of those tokens.
func (k *keys) CheckOfferOverlap(preset string, env, forAgents []string) (code, credentialID, message string) {
	ov := k.admin.CheckOfferOverlap(preset, env, forAgents)
	if ov == nil {
		return "", "", ""
	}
	return ov.Code, ov.CredentialID, ov.Message
}

// CheckBatchOverlap checks whether a batch's entries would give a stored token
// one placeholder name twice.
func (k *keys) CheckBatchOverlap(entries []keybox.BatchEntry) (code, message string) {
	return k.admin.CheckBatchOverlap(entries)
}

func (k *keys) SetCredentialsOff() bool { return k.setCredentialsOff }

// jwksClient builds an SSRF-guarded HTTP client for OIDC discovery and JWKS
// fetches (H1): resolves once, refuses non-public (unless explicitly covered by
// cfg.JWKSAllowCIDRs), interface, self, and gate-process addresses, disables
// redirects, and uses TLS 1.2+.
func jwksClient(o Options, cfg config.Config) *http.Client {
	blocked := proxy.NewEndpointBlocker(cfg.BlockedEndpoints, nil)
	return jwksClientWith(o, cfg, blocked, o.UpstreamRoots, o.Dial)
}

func jwksClientWith(o Options, cfg config.Config, blocked *proxy.EndpointBlocker, upstreamRoots *x509.CertPool, dial func(context.Context, string, string) (net.Conn, error)) *http.Client {
	var gateHost string
	var gatePort uint16
	if cfg.GateProcess != nil && cfg.GateProcess.UnixSocket == "" && cfg.GateProcess.URL != nil && cfg.GateProcess.URL.Hostname() != "" {
		u := cfg.GateProcess.URL
		gateHost = u.Hostname()
		p := u.Port()
		if p == "" {
			if u.Scheme == "https" {
				p = "443"
			} else {
				p = "80"
			}
		}
		if n, err := strconv.ParseUint(p, 10, 16); err == nil {
			gatePort = uint16(n)
		}
	}
	return jwttrust.NewGuardedHTTPClient(jwttrust.GuardedClientOptions{
		AllowCIDRs:    cfg.JWKSAllowCIDRs,
		SelfAddrs:     cfg.SelfAddrs,
		GateHost:      gateHost,
		GatePort:      gatePort,
		UpstreamRoots: upstreamRoots,
		Timeout:       10 * time.Second,
		IsPublic:      proxy.PublicAddr,
		IsBlocked:     blocked.IsBlocked,
		Dial:          dial,
		OverrideDial:  o.Dial,
	})
}

// hintClient is the admin handler's client for the key hint's provider reads
// (C472): the fetch listener's upstream dial and roots, refusing blocked local
// scro service endpoints, no redirects.
func hintClient(o Options, blocked *proxy.EndpointBlocker) *http.Client {
	return hintClientWith(o.UpstreamRoots, o.Dial, o.Resolver, o.Dial != nil, blocked)
}

func hintClientWith(upstreamRoots *x509.CertPool, dial func(context.Context, string, string) (net.Conn, error), resolver proxy.Resolver, customDial bool, blocked *proxy.EndpointBlocker) *http.Client {
	if dial == nil {
		d := &net.Dialer{Timeout: 10 * time.Second}
		dial = d.DialContext
		if resolver == nil && !customDial {
			resolver = net.DefaultResolver
		}
		if blocked != nil {
			dial = blocked.DialContext(dial, resolver)
		}
	} else if customDial && blocked != nil {
		dial = blocked.DialContext(dial, resolver)
	}
	return &http.Client{
		Transport: &http.Transport{
			DialContext:         dial,
			TLSClientConfig:     &tls.Config{RootCAs: upstreamRoots, MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout: 10 * time.Second,
			ForceAttemptHTTP2:   true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

type machineOffersAdapter struct {
	h *admin.Handler
}

func (a machineOffersAdapter) ShownMachineOffers() []fetch.MachineOfferNotice {
	offers := a.h.ShownMachineOffers()
	out := make([]fetch.MachineOfferNotice, len(offers))
	for i, o := range offers {
		out[i] = fetch.MachineOfferNotice{
			ID:        o.ID,
			Code:      o.Code,
			KeyTier:   o.KeyTier,
			ExpiresAt: o.ExpiresAt,
		}
	}
	return out
}
