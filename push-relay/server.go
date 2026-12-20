package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const (
	registerBodyLimit = 16 << 10
	sendBodyLimit     = 8 << 10

	// maxTokenLifetime caps a relay token's expiry (C538).
	maxTokenLifetime = 30 * 24 * time.Hour

	// A sealed notice is enc (65 bytes) and an AES-GCM ciphertext (at least
	// its 16-byte tag), at most 2,800 bytes (push-relay.md §3).
	minNoticeBytes = 65 + 16
	maxNoticeBytes = 2800

	maxTTL = 86400

	apnsTimeout = 15 * time.Second

	proofUnlock = " Push notifications need the scro subscription, bought in the app."
)

// The rate limits (push-relay.md §2 and §4).
const (
	registerBurst    = 60
	registerInterval = time.Second
	sendBurst        = 30
	sendInterval     = 2 * time.Second
)

// relay serves the routes of push-relay.md.
type relay struct {
	tokens        tokenSealer
	storeKit      storeKitPolicy
	roots         *x509.CertPool
	apns          *apnsClient
	registerLimit *limiter
	sendLimit     *limiter
	addressHeader string
	stats         *stats
	now           func() time.Time
}

// newRelay builds the relay of cfg, which checks proofs against the embedded
// Apple Root CA - G3 and sends to Apple's APNs hosts.
func newRelay(cfg config) (*relay, error) {
	roots, err := appleRoots()
	if err != nil {
		return nil, err
	}
	return buildRelay(cfg, roots, &http.Client{Transport: newAPNsTransport(nil)}, apnsHosts, time.Now)
}

// buildRelay is newRelay with the root pool, the APNs client and hosts, and
// the clock given. Only tests give their own.
func buildRelay(cfg config, roots *x509.CertPool, client *http.Client, hosts map[string]string, now func() time.Time) (*relay, error) {
	tokens, err := newTokenSealer(cfg.tokenKey)
	if err != nil {
		return nil, err
	}
	hashKey := make([]byte, 32)
	rand.Read(hashKey)
	return &relay{
		tokens:   tokens,
		storeKit: cfg.storeKit,
		roots:    roots,
		apns: &apnsClient{
			client: client,
			hosts:  hosts,
			topic:  cfg.storeKit.bundleID,
			key:    cfg.apnsKey,
			keyID:  cfg.apnsKeyID,
			teamID: cfg.apnsTeamID,
		},
		registerLimit: newLimiter(registerBurst, registerInterval, hashKey),
		sendLimit:     newLimiter(sendBurst, sendInterval, hashKey),
		addressHeader: cfg.addressHeader,
		stats:         newStats(),
		now:           now,
	}, nil
}

func (r *relay) routes() http.Handler {
	mux := http.NewServeMux()
	// Not /healthz: Cloud Run keeps some paths ending in z from the container.
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		respond(w, http.StatusOK, answer{Status: "ok"})
	})
	mux.HandleFunc("POST /v1/register", recovered(r.register, r.stats.countRegister))
	mux.HandleFunc("POST /v1/send", recovered(r.send, r.stats.countSend))
	mux.HandleFunc("POST /v1/send-background", recovered(r.sendBackground, r.stats.countSendBackground))
	return mux
}

// recovered counts a panic in h as its route's outcome "panic", then panics
// again, so net/http drops the connection as it does for any panic. net/http's
// line on it names the client's address and goes to serve's discarded
// ErrorLog.
func recovered(h http.HandlerFunc, count func(outcome string)) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				count("panic")
				panic(v)
			}
		}()
		h(w, req)
	}
}

// answer is every JSON body the relay answers; each route sets its fields.
type answer struct {
	RelayToken string `json:"relay_token,omitempty"`
	ExpiresAt  int64  `json:"expires_at,omitempty"`
	Status     string `json:"status,omitempty"`
	Error      string `json:"error,omitempty"`
	Message    string `json:"message,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

func respond(w http.ResponseWriter, code int, a answer) {
	body, err := json.Marshal(a)
	if err != nil {
		http.Error(w, "", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	w.Write(body)
}

func badRequest(w http.ResponseWriter, message string) {
	respond(w, http.StatusBadRequest, answer{Error: "bad_request", Message: message})
}

func rateLimited(w http.ResponseWriter, retryAfter int) {
	w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
	respond(w, http.StatusTooManyRequests, answer{Error: "rate_limited"})
}

// readJSON reads a JSON request body of at most limit bytes. On failure it
// returns the message of a 400 answer.
func readJSON(w http.ResponseWriter, req *http.Request, limit int64) ([]byte, string) {
	mediaType, _, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return nil, "The Content-Type must be application/json."
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, req.Body, limit))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return nil, "The body exceeds " + strconv.FormatInt(limit>>10, 10) + " KiB."
	}
	if err != nil {
		return nil, "The body could not be read."
	}
	return data, ""
}

type registerRequest struct {
	DeviceToken     string `json:"device_token"`
	APNsEnvironment string `json:"apns_environment"`
	Proof           *struct {
		Kind string `json:"kind"`
		JWS  string `json:"jws"`
	} `json:"proof"`
}

// register answers POST /v1/register (push-relay.md §2).
func (r *relay) register(w http.ResponseWriter, req *http.Request) {
	now := r.now()
	if ok, retryAfter := r.registerLimit.allow(r.address(req), now); !ok {
		r.stats.countRegister("rate_limited")
		rateLimited(w, retryAfter)
		return
	}
	bad := func(message string) {
		r.stats.countRegister("bad_request")
		badRequest(w, message)
	}
	data, message := readJSON(w, req, registerBodyLimit)
	if message != "" {
		bad(message)
		return
	}
	var body registerRequest
	switch {
	case json.Unmarshal(data, &body) != nil:
		bad("The body is not a JSON object of the register request's shape.")
		return
	case !validDeviceToken(body.DeviceToken):
		bad("device_token must be lowercase hex of whole bytes, 64 to 200 characters.")
		return
	case apnsHosts[body.APNsEnvironment] == "":
		bad("apns_environment must be production or development.")
		return
	case body.Proof == nil:
		bad("proof is missing.")
		return
	}

	var expires time.Time
	var err error
	switch body.Proof.Kind {
	case "storekit":
		if body.Proof.JWS == "" {
			bad("proof.jws is missing.")
			return
		}
		expires, err = verifyStoreKit(body.Proof.JWS, r.roots, r.storeKit, now)
	case "hosted":
		err = &proofError{check: "kind", detail: "the relay does not accept a hosted-unlock proof yet"}
	default:
		bad("proof.kind must be storekit or hosted.")
		return
	}
	if err != nil {
		var failed *proofError
		if !errors.As(err, &failed) {
			http.Error(w, "", http.StatusInternalServerError)
			return
		}
		r.stats.countProof(failed.check)
		respond(w, http.StatusForbidden, answer{Error: "proof", Message: failed.Error() + proofUnlock})
		return
	}

	expiry := min(expires.Unix(), now.Add(maxTokenLifetime).Unix())
	token, err := r.tokens.seal(tokenClaims{
		DeviceToken: body.DeviceToken,
		Environment: body.APNsEnvironment,
		Kind:        "storekit",
		Expiry:      expiry,
	})
	if err != nil {
		http.Error(w, "", http.StatusInternalServerError)
		return
	}
	r.stats.countRegister("ok")
	respond(w, http.StatusOK, answer{RelayToken: token, ExpiresAt: expiry})
}

type sendRequest struct {
	RelayToken string `json:"relay_token"`
	Notice     string `json:"notice"`
	Level      string `json:"level"`
	TTL        *int64 `json:"ttl"`
}

// send answers POST /v1/send (push-relay.md §4).
func (r *relay) send(w http.ResponseWriter, req *http.Request) {
	now := r.now()
	bad := func(message string) {
		r.stats.countSend("bad_request")
		badRequest(w, message)
	}
	data, message := readJSON(w, req, sendBodyLimit)
	if message != "" {
		bad(message)
		return
	}
	var body sendRequest
	if json.Unmarshal(data, &body) != nil {
		bad("The body is not a JSON object of the send request's shape.")
		return
	}
	// The relay forwards body.Notice as it came: a line break would pass the
	// length check below and still grow the APNs payload.
	notice, err := decodeCanonical(body.Notice)
	switch {
	case body.RelayToken == "":
		bad("relay_token is missing.")
		return
	case err != nil || len(notice) < minNoticeBytes:
		bad("notice must be a sealed notice, base64url without padding.")
		return
	case len(notice) > maxNoticeBytes:
		bad("notice is longer than 2,800 bytes before base64url.")
		return
	case body.Level != "time-sensitive" && body.Level != "active":
		bad("level must be time-sensitive or active.")
		return
	case body.TTL == nil || *body.TTL < 0 || *body.TTL > maxTTL:
		bad("ttl must be seconds from 0 to 86400.")
		return
	}

	claims, err := r.tokens.open(body.RelayToken, now)
	if err != nil {
		r.stats.countSend("expired")
		respond(w, http.StatusForbidden, answer{Error: "expired", Message: "The relay token does not open or its expiry has passed. The app registers again at its next launch."})
		return
	}
	// The limit keys on the device a token that opens holds, so made-up tokens
	// take no memory and a device's new registrations share its limit.
	if ok, retryAfter := r.sendLimit.allow(claims.DeviceToken, now); !ok {
		r.stats.countSend("rate_limited")
		rateLimited(w, retryAfter)
		return
	}

	ctx, cancel := context.WithTimeout(req.Context(), apnsTimeout)
	defer cancel()
	// Accepted request levels stay validated above for caller compatibility,
	// while the relay fixes the emitted APNs alert to Active interruption level.
	outcome, reason := r.apns.send(ctx, now, claims, body.Notice, *body.TTL)
	r.writeSendOutcome(w, r.stats.countSend, outcome, reason)
}

type backgroundSendRequest struct {
	RelayToken string
	Notice     string
	TTL        *int64
}

// decodeBackgroundSendRequest strictly decodes a POST /v1/send-background body:
// a single JSON object containing only exact-case relay_token, notice and ttl
// keys, no duplicate keys, no trailing data, string values for relay_token and
// notice, and an integer value for ttl.
func decodeBackgroundSendRequest(data []byte) (backgroundSendRequest, string) {
	var body backgroundSendRequest
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return body, "The body is not a JSON object of the background send request's shape."
	}
	seen := make(map[string]bool, 3)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return body, "The body is not a JSON object of the background send request's shape."
		}
		key, ok := keyTok.(string)
		if !ok {
			return body, "The body is not a JSON object of the background send request's shape."
		}
		if seen[key] {
			return body, "Duplicate field " + key + "."
		}
		seen[key] = true
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return body, "The body is not a JSON object of the background send request's shape."
		}
		raw = bytes.TrimSpace(raw)
		switch key {
		case "relay_token":
			if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &body.RelayToken) != nil {
				return body, "relay_token must be a string."
			}
		case "notice":
			if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &body.Notice) != nil {
				return body, "notice must be a string."
			}
		case "ttl":
			if len(raw) == 0 || (raw[0] != '-' && (raw[0] < '0' || raw[0] > '9')) || bytes.ContainsAny(raw, ".eE") {
				return body, "ttl must be an integer number of seconds from 0 to 86400."
			}
			v, err := strconv.ParseInt(string(raw), 10, 64)
			if err != nil {
				return body, "ttl must be an integer number of seconds from 0 to 86400."
			}
			body.TTL = &v
		default:
			return body, "Only relay_token, notice and ttl are allowed."
		}
	}
	tok, err = dec.Token()
	if err != nil || tok != json.Delim('}') {
		return body, "The body is not a JSON object of the background send request's shape."
	}
	if _, err := dec.Token(); err != io.EOF {
		return body, "The body is not a JSON object of the background send request's shape."
	}
	return body, ""
}

// sendBackground answers POST /v1/send-background (push-relay.md §4): it emits
// only aps.content-available: 1 and the opaque frame at apns-priority: 5,
// sharing token verification, payload bounds and sendLimit with /v1/send.
func (r *relay) sendBackground(w http.ResponseWriter, req *http.Request) {
	now := r.now()
	bad := func(message string) {
		r.stats.countSendBackground("bad_request")
		badRequest(w, message)
	}
	data, message := readJSON(w, req, sendBodyLimit)
	if message != "" {
		bad(message)
		return
	}
	body, message := decodeBackgroundSendRequest(data)
	if message != "" {
		bad(message)
		return
	}
	notice, err := decodeCanonical(body.Notice)
	switch {
	case body.RelayToken == "":
		bad("relay_token is missing.")
		return
	case err != nil || len(notice) < minNoticeBytes:
		bad("notice must be a sealed notice, base64url without padding.")
		return
	case len(notice) > maxNoticeBytes:
		bad("notice is longer than 2,800 bytes before base64url.")
		return
	case body.TTL == nil || *body.TTL < 0 || *body.TTL > maxTTL:
		bad("ttl must be seconds from 0 to 86400.")
		return
	}

	claims, err := r.tokens.open(body.RelayToken, now)
	if err != nil {
		r.stats.countSendBackground("expired")
		respond(w, http.StatusForbidden, answer{Error: "expired", Message: "The relay token does not open or its expiry has passed. The app registers again at its next launch."})
		return
	}
	// Shared aggregate per-device limit across alert and background endpoints.
	if ok, retryAfter := r.sendLimit.allow(claims.DeviceToken, now); !ok {
		r.stats.countSendBackground("rate_limited")
		rateLimited(w, retryAfter)
		return
	}

	ctx, cancel := context.WithTimeout(req.Context(), apnsTimeout)
	defer cancel()
	outcome, reason := r.apns.sendBackground(ctx, now, claims, body.Notice, *body.TTL)
	r.writeSendOutcome(w, r.stats.countSendBackground, outcome, reason)
}

func (r *relay) writeSendOutcome(w http.ResponseWriter, count func(string), outcome apnsOutcome, reason string) {
	if reason != "" {
		r.stats.countAPNsReason(reason)
	}
	switch outcome {
	case apnsSent:
		count("sent")
		respond(w, http.StatusOK, answer{Status: "sent"})
	case apnsUnregistered:
		count("unregistered")
		respond(w, http.StatusGone, answer{Error: "unregistered"})
	default:
		count("apns_error")
		respond(w, http.StatusBadGateway, answer{Error: "apns", Reason: reason})
	}
}

// address is the client address the registration limit keys on: the last
// entry of the header SCRO_RELAY_ADDRESS_HEADER names, which the host's reverse
// proxy sets, or else the connection's peer. An entry with a port counts by
// its address, and an IPv6 address by its /64, the block one client usually
// holds.
func (r *relay) address(req *http.Request) string {
	var v string
	if r.addressHeader != "" {
		if values := req.Header.Values(r.addressHeader); len(values) > 0 {
			last := values[len(values)-1]
			v = strings.TrimSpace(last[strings.LastIndex(last, ",")+1:])
		}
	}
	if v == "" {
		v = req.RemoteAddr
		if host, _, err := net.SplitHostPort(v); err == nil {
			v = host
		}
	}
	addr, err := netip.ParseAddr(v)
	if err != nil {
		withPort, err := netip.ParseAddrPort(v)
		if err != nil {
			return v
		}
		addr = withPort.Addr()
	}
	addr = addr.Unmap()
	if addr.Is6() {
		if prefix, err := addr.Prefix(64); err == nil {
			return prefix.String()
		}
	}
	return addr.String()
}

// serve runs the relay on ln until ctx ends, writing its counts once a
// minute and once more as it stops.
func (r *relay) serve(ctx context.Context, ln net.Listener, log *slog.Logger) error {
	srv := &http.Server{
		Handler:           r.routes(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      apnsTimeout + 15*time.Second,
		IdleTimeout:       2 * time.Minute,
		// net/http's own messages name the client's address: drop them.
		ErrorLog: slog.NewLogLogger(slog.DiscardHandler, slog.LevelError),
	}
	errs := make(chan error, 1)
	go func() { errs <- srv.Serve(ln) }()

	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	last := r.now()
	flush := func() {
		now := r.now()
		r.stats.flush(log, now.Sub(last).Round(time.Second))
		r.registerLimit.sweep(now)
		r.sendLimit.sweep(now)
		last = now
	}
	for {
		select {
		case <-tick.C:
			flush()
		case err := <-errs:
			flush()
			return err
		case <-ctx.Done():
			shutdown, cancel := context.WithTimeout(context.Background(), apnsTimeout+5*time.Second)
			err := srv.Shutdown(shutdown)
			cancel()
			flush()
			log.Info("stopped")
			return err
		}
	}
}
