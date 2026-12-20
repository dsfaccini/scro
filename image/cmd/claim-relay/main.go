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
	"strconv"
	"strings"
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

func buildTLSConfig(certFile, keyFile, clientCAFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load server key pair: %w", err)
	}
	caPEM, err := os.ReadFile(clientCAFile)
	if err != nil {
		return nil, fmt.Errorf("read client CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("client CA file contains no valid PEM certificate")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
		Certificates: []tls.Certificate{cert},
	}, nil
}

func main() {
	listen := flag.String("listen", "", "private VPC IP:port to bind (never public or wildcard)")
	socket := flag.String("socket", "/data/proxy/claim.sock", "path to scro-proxy claim.sock")
	clientCA := flag.String("client-ca", "", "PEM CA certificate verifying control-plane client certs")
	certFile := flag.String("cert", "", "relay server TLS certificate PEM")
	keyFile := flag.String("key", "", "relay server TLS private key PEM")
	flag.Parse()

	addr, err := parsePrivateListenAddr(*listen)
	if err != nil {
		fmt.Fprintf(os.Stderr, "claim-relay: %v\n", err)
		os.Exit(2)
	}
	if strings.TrimSpace(*clientCA) == "" || strings.TrimSpace(*certFile) == "" || strings.TrimSpace(*keyFile) == "" {
		fmt.Fprintln(os.Stderr, "claim-relay: --client-ca, --cert, and --key are required")
		os.Exit(2)
	}
	tlsCfg, err := buildTLSConfig(*certFile, *keyFile, *clientCA)
	if err != nil {
		fmt.Fprintf(os.Stderr, "claim-relay: %v\n", err)
		os.Exit(1)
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

	fmt.Fprintf(os.Stderr, "claim-relay: listening on %s (TLS 1.3 mTLS -> %s)\n", addr, *socket)
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(os.Stderr, "claim-relay: serve: %v\n", err)
		os.Exit(1)
	}
}
