package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/dsfaccini/scro/image/internal/config"
)

const (
	maxRequestBytes = 4096
	maxReplyBytes   = 64 * 1024
)

type relay struct {
	socketPath string
	client     *http.Client
}

func newRelay(socketPath string) *relay {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", socketPath)
		},
		DisableKeepAlives: true,
	}
	return &relay{
		socketPath: socketPath,
		client: &http.Client{
			Transport: tr,
			Timeout:   5 * time.Second,
		},
	}
}

func (rl *relay) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/claim":
			if r.Method != http.MethodGet {
				writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed")
				return
			}
			rl.forward(w, r, http.MethodGet, "/v1/claim", nil, validateStatusReply)
		case "/v1/claim/receipt":
			if r.Method != http.MethodPost {
				writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed")
				return
			}
			body, err := readStrictJSON(w, r, validateReceiptReq)
			if err != nil {
				writeDecodeErr(w, err)
				return
			}
			rl.forward(w, r, http.MethodPost, "/v1/claim/receipt", body, validateReceiptReply)
		case "/v1/claim/rotate":
			if r.Method != http.MethodPost {
				writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed")
				return
			}
			body, err := readStrictJSON(w, r, validateRotateReq)
			if err != nil {
				writeDecodeErr(w, err)
				return
			}
			rl.forward(w, r, http.MethodPost, "/v1/claim/rotate", body, validateRotateReply)
		default:
			writeErr(w, http.StatusNotFound, "not_found")
		}
	})
}

var errBodyTooLarge = errors.New("request body too large")

func readStrictJSON(w http.ResponseWriter, r *http.Request, validate func([]byte) error) ([]byte, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return nil, errBodyTooLarge
		}
		return nil, err
	}
	if err := validate(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

func writeDecodeErr(w http.ResponseWriter, err error) {
	if errors.Is(err, errBodyTooLarge) {
		writeErr(w, http.StatusRequestEntityTooLarge, "body_too_large")
		return
	}
	writeErr(w, http.StatusBadRequest, "invalid_request")
}

func writeErr(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Error string `json:"error"`
	}{Error: code})
}

func decodeExact(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}

func validateReceiptReq(raw []byte) error {
	var req struct {
		Kind        string `json:"kind"`
		OperationID string `json:"operation_id"`
		ClaimHash   string `json:"claim_hash"`
	}
	if err := decodeExact(raw, &req); err != nil {
		return err
	}
	if (req.Kind != "create" && req.Kind != "rotate") ||
		!config.IsValidOperationID(req.OperationID) ||
		!config.IsValidClaimHash(req.ClaimHash) {
		return errors.New("invalid receipt fields")
	}
	return nil
}

func validateRotateReq(raw []byte) error {
	var req struct {
		OperationID        string `json:"operation_id"`
		ClaimHash          string `json:"claim_hash"`
		ExpiresAt          string `json:"expires_at"`
		ExpectedGeneration int    `json:"expected_generation"`
	}
	if err := decodeExact(raw, &req); err != nil {
		return err
	}
	if !config.IsValidOperationID(req.OperationID) ||
		!config.IsValidClaimHash(req.ClaimHash) ||
		!config.IsValidRFC3339(req.ExpiresAt) ||
		req.ExpectedGeneration < 1 {
		return errors.New("invalid rotate fields")
	}
	return nil
}

func validateStatusReply(status int, raw []byte) error {
	if status != http.StatusOK {
		return nil
	}
	var rep struct {
		Generation *int    `json:"generation"`
		Ready      *bool   `json:"ready"`
		Setup      *string `json:"setup"`
	}
	if err := json.Unmarshal(raw, &rep); err != nil || rep.Generation == nil || rep.Ready == nil || rep.Setup == nil {
		return errors.New("malformed status reply")
	}
	if *rep.Generation < 1 || (*rep.Setup != "empty" && *rep.Setup != "done") || (*rep.Setup == "done" && !*rep.Ready) {
		return errors.New("invalid status reply")
	}
	return nil
}

func validateReceiptReply(status int, raw []byte) error {
	if status != http.StatusOK {
		return nil
	}
	var rep struct {
		Status     string `json:"status"`
		Generation int    `json:"generation"`
		Link       string `json:"link"`
	}
	if err := json.Unmarshal(raw, &rep); err != nil {
		return errors.New("malformed receipt reply")
	}
	switch rep.Status {
	case "none", "mismatch":
		return nil
	case "committed":
		if rep.Generation < 1 {
			return errors.New("invalid receipt generation")
		}
		switch rep.Link {
		case "active", "superseded", "used", "expired":
			return nil
		}
	}
	return errors.New("invalid receipt reply")
}

func validateRotateReply(status int, raw []byte) error {
	if status == http.StatusOK {
		return validateReceiptReply(status, raw)
	}
	return nil
}

func (rl *relay) forward(w http.ResponseWriter, r *http.Request, method, path string, body []byte, check func(int, []byte) error) {
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(r.Context(), method, "http://localhost"+path, bodyReader)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "upstream_error")
		return
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := rl.client.Do(req)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "provider_unavailable")
		return
	}
	defer resp.Body.Close()

	limited := io.LimitReader(resp.Body, maxReplyBytes+1)
	reply, err := io.ReadAll(limited)
	if err != nil || len(reply) > maxReplyBytes {
		writeErr(w, http.StatusBadGateway, "upstream_reply_invalid")
		return
	}
	if err := check(resp.StatusCode, reply); err != nil {
		writeErr(w, http.StatusBadGateway, "upstream_reply_invalid")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(reply)
}

func parsePrivateListenAddr(raw string) (string, error) {
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		return "", fmt.Errorf("invalid listen address %q: %w", raw, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("invalid listen port %q", portStr)
	}
	addr, err := config.IsPrivateOrLoopbackIP(host)
	if err != nil {
		return "", fmt.Errorf("refusing non-private listen address: %w", err)
	}
	return net.JoinHostPort(addr.String(), strconv.Itoa(port)), nil
}

const maxCertFileBytes = 256 * 1024

func loadClientCAPool(clientCAFile string) (*x509.CertPool, error) {
	caPEM, err := os.ReadFile(clientCAFile)
	if err != nil {
		return nil, fmt.Errorf("read client CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("client CA file contains no valid PEM certificate")
	}
	return pool, nil
}

func buildTLSConfig(certFile, keyFile, clientCAFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load server key pair: %w", err)
	}
	pool, err := loadClientCAPool(clientCAFile)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
		Certificates: []tls.Certificate{cert},
	}, nil
}

type caddyCertLoader struct {
	certDir   string
	vaultHost string

	mu           sync.Mutex
	cached       *tls.Certificate
	cachedPath   string
	cachedCrtPEM []byte
	cachedKeyPEM []byte
}

func newCaddyCertLoader(certDir, vaultHost string) (*caddyCertLoader, error) {
	if !filepath.IsAbs(certDir) {
		return nil, fmt.Errorf("caddy-cert-dir must be absolute, got %q", certDir)
	}
	if !config.IsValidHostname(vaultHost) {
		return nil, fmt.Errorf("invalid vault-host %q", vaultHost)
	}
	return &caddyCertLoader{
		certDir:   filepath.Clean(certDir),
		vaultHost: vaultHost,
	}, nil
}

func readRegularFile(path string) ([]byte, os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%s is not a regular file", path)
	}
	if info.Size() <= 0 || info.Size() > maxCertFileBytes {
		return nil, nil, fmt.Errorf("%s size %d out of bounds", path, info.Size())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	return data, info, nil
}

func (l *caddyCertLoader) findLatestPair(now time.Time) (crtPath string, crtPEM, keyPEM []byte, pair tls.Certificate, found bool, err error) {
	entries, err := os.ReadDir(l.certDir)
	if err != nil {
		return "", nil, nil, tls.Certificate{}, false, err
	}
	var bestNotAfter time.Time
	var bestModTime time.Time
	for _, entry := range entries {
		// DirEntry.IsDir is false for symlinks, preventing directory escapes.
		if !entry.IsDir() {
			continue
		}
		sub := entry.Name()
		if sub == "" || sub == "." || sub == ".." || strings.ContainsAny(sub, `/\`) {
			continue
		}
		hostDir := filepath.Join(l.certDir, sub, l.vaultHost)
		hInfo, err := os.Lstat(hostDir)
		if err != nil || !hInfo.Mode().IsDir() {
			continue
		}
		cp := filepath.Join(hostDir, l.vaultHost+".crt")
		kp := filepath.Join(hostDir, l.vaultHost+".key")
		cBytes, cInfo, err := readRegularFile(cp)
		if err != nil {
			continue
		}
		kBytes, _, err := readRegularFile(kp)
		if err != nil {
			continue
		}
		cand, err := tls.X509KeyPair(cBytes, kBytes)
		if err != nil || len(cand.Certificate) == 0 {
			continue
		}
		leaf, err := x509.ParseCertificate(cand.Certificate[0])
		if err != nil {
			continue
		}
		if err := leaf.VerifyHostname(l.vaultHost); err != nil {
			continue
		}
		if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
			continue
		}
		cand.Leaf = leaf
		better := !found ||
			leaf.NotAfter.After(bestNotAfter) ||
			(leaf.NotAfter.Equal(bestNotAfter) && cInfo.ModTime().After(bestModTime)) ||
			(leaf.NotAfter.Equal(bestNotAfter) && cInfo.ModTime().Equal(bestModTime) && cp > crtPath)
		if better {
			found = true
			crtPath = cp
			crtPEM = cBytes
			keyPEM = kBytes
			pair = cand
			bestNotAfter = leaf.NotAfter
			bestModTime = cInfo.ModTime()
		}
	}
	return crtPath, crtPEM, keyPEM, pair, found, nil
}

func (l *caddyCertLoader) getCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	crtPath, crtPEM, keyPEM, pair, found, err := l.findLatestPair(time.Now())
	if err != nil {
		return nil, fmt.Errorf("read caddy cert dir: %w", err)
	}
	if !found {
		return nil, fmt.Errorf("no valid certificate for %s in %s", l.vaultHost, l.certDir)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.cached != nil &&
		l.cachedPath == crtPath &&
		bytes.Equal(l.cachedCrtPEM, crtPEM) &&
		bytes.Equal(l.cachedKeyPEM, keyPEM) {
		return l.cached, nil
	}
	p := pair
	l.cached = &p
	l.cachedPath = crtPath
	l.cachedCrtPEM = crtPEM
	l.cachedKeyPEM = keyPEM
	return l.cached, nil
}

func buildDynamicTLSConfig(caddyCertDir, vaultHost, clientCAFile string) (*tls.Config, error) {
	loader, err := newCaddyCertLoader(caddyCertDir, vaultHost)
	if err != nil {
		return nil, err
	}
	pool, err := loadClientCAPool(clientCAFile)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:     tls.VersionTLS13,
		ClientAuth:     tls.RequireAndVerifyClientCert,
		ClientCAs:      pool,
		GetCertificate: loader.getCertificate,
	}, nil
}

func selectTLSConfig(certFile, keyFile, caddyCertDir, vaultHost, clientCA string) (*tls.Config, string, error) {
	hasCA := strings.TrimSpace(clientCA) != ""
	hasCert := strings.TrimSpace(certFile) != ""
	hasKey := strings.TrimSpace(keyFile) != ""
	hasDir := strings.TrimSpace(caddyCertDir) != ""
	hasHost := strings.TrimSpace(vaultHost) != ""

	if !hasCA {
		return nil, "", errors.New("--client-ca is required")
	}
	staticAny := hasCert || hasKey
	dynamicAny := hasDir || hasHost
	if staticAny && dynamicAny {
		return nil, "", errors.New("--cert/--key and --caddy-cert-dir/--vault-host are mutually exclusive")
	}
	if staticAny {
		if !hasCert || !hasKey {
			return nil, "", errors.New("both --cert and --key are required in static mode")
		}
		cfg, err := buildTLSConfig(certFile, keyFile, clientCA)
		return cfg, "static", err
	}
	if dynamicAny {
		if !hasDir || !hasHost {
			return nil, "", errors.New("both --caddy-cert-dir and --vault-host are required in dynamic mode")
		}
		cfg, err := buildDynamicTLSConfig(caddyCertDir, vaultHost, clientCA)
		return cfg, "dynamic", err
	}
	return nil, "", errors.New("specify either --cert/--key or --caddy-cert-dir/--vault-host")
}

func main() {
	listen := flag.String("listen", "", "private VPC IP:port to bind (never public or wildcard)")
	socket := flag.String("socket", "/data/proxy/claim.sock", "path to scro-proxy claim.sock")
	clientCA := flag.String("client-ca", "", "PEM CA certificate verifying control-plane client certs")
	certFile := flag.String("cert", "", "relay server TLS certificate PEM (static mode)")
	keyFile := flag.String("key", "", "relay server TLS private key PEM (static mode)")
	caddyCertDir := flag.String("caddy-cert-dir", "", "Caddy certificates root directory (dynamic mode)")
	vaultHost := flag.String("vault-host", "", "vault hostname whose Caddy cert is served (dynamic mode)")
	flag.Parse()

	addr, err := parsePrivateListenAddr(*listen)
	if err != nil {
		fmt.Fprintf(os.Stderr, "claim-relay: %v\n", err)
		os.Exit(2)
	}
	tlsCfg, mode, err := selectTLSConfig(*certFile, *keyFile, *caddyCertDir, *vaultHost, *clientCA)
	if err != nil {
		fmt.Fprintf(os.Stderr, "claim-relay: %v\n", err)
		os.Exit(2)
	}
	ln, err := tls.Listen("tcp", addr, tlsCfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "claim-relay: listen %s: %v\n", addr, err)
		os.Exit(1)
	}
	srv := &http.Server{
		Handler:           newRelay(*socket).handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
		TLSConfig:         tlsCfg,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()

	fmt.Fprintf(os.Stderr, "claim-relay: listening on %s (TLS 1.3 mTLS %s -> %s)\n", addr, mode, *socket)
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(os.Stderr, "claim-relay: serve: %v\n", err)
		os.Exit(1)
	}
}
