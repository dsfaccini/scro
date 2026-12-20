package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"sync"
	"time"
)

// apnsHosts maps a relay token's environment to its APNs host
// (push-relay.md §4).
var apnsHosts = map[string]string{
	"production":  "https://api.push.apple.com",
	"development": "https://api.sandbox.push.apple.com",
}

// jwtLifetime is how long the relay reuses its APNs provider token. APNs
// refuses one older than an hour and too frequent new ones.
const jwtLifetime = 50 * time.Minute

// apnsReasonPattern is the shape of an APNs reason, such as BadDeviceToken.
// Any other text in its place is reported as unknown.
var apnsReasonPattern = regexp.MustCompile(`^[A-Za-z]{1,64}$`)

type apnsOutcome int

const (
	apnsSent apnsOutcome = iota
	apnsUnregistered
	apnsFailed
)

// apnsClient sends notices to APNs over HTTP/2 with a provider token signed
// by the publisher's key.
type apnsClient struct {
	client *http.Client
	hosts  map[string]string
	topic  string
	key    *ecdsa.PrivateKey
	keyID  string
	teamID string

	mu      sync.Mutex
	jwt     string
	jwtMade time.Time
}

// newAPNsTransport speaks HTTP/2 only, as APNs requires.
func newAPNsTransport(tlsConfig *tls.Config) *http.Transport {
	t := &http.Transport{
		TLSClientConfig:     tlsConfig,
		TLSHandshakeTimeout: 10 * time.Second,
		IdleConnTimeout:     5 * time.Minute,
		Protocols:           new(http.Protocols),
	}
	t.Protocols.SetHTTP2(true)
	return t
}

// Generic original iOS alert content and APNs delivery settings owned by the
// relay. Caller input cannot override alert text, sound, interruption level,
// topic or APNs transport priority: the original alert always emits at Active
// interruption level with APNs transport priority 10 until the notification
// service extension verifies and replaces it on-device.
const (
	apnsAlertTitle         = "scro"
	apnsAlertBody          = "Open scro"
	apnsInterruptionLevel  = "active"
	apnsSound              = "default"
	apnsPushType           = "alert"
	apnsTransportPriority  = "10"
	apnsBackgroundPushType = "background"
	apnsBackgroundPriority = "5"
)

// apnsPayload is the alert body sent to APNs. Its field order is push-relay.md §4's.
type apnsPayload struct {
	APS struct {
		Alert struct {
			Title string `json:"title"`
			Body  string `json:"body"`
		} `json:"alert"`
		MutableContent    int    `json:"mutable-content"`
		InterruptionLevel string `json:"interruption-level"`
		Sound             string `json:"sound"`
	} `json:"aps"`
	Notice string `json:"n"`
}

// apnsBackgroundPayload is the silent background body sent to APNs. It carries
// only content-available: 1 in aps and the opaque sealed notice frame.
type apnsBackgroundPayload struct {
	APS struct {
		ContentAvailable int `json:"content-available"`
	} `json:"aps"`
	Notice string `json:"n"`
}

// send posts a generic Active alert carrying a sealed notice to the device and
// maps APNs's answer. On failure it returns the APNs reason, or
// "apns_unreachable" when no answer came.
func (c *apnsClient) send(ctx context.Context, now time.Time, claims tokenClaims, notice string, ttl int64) (apnsOutcome, string) {
	var p apnsPayload
	p.APS.Alert.Title = apnsAlertTitle
	p.APS.Alert.Body = apnsAlertBody
	p.APS.MutableContent = 1
	p.APS.InterruptionLevel = apnsInterruptionLevel
	p.APS.Sound = apnsSound
	p.Notice = notice
	body, err := json.Marshal(p)
	if err != nil {
		return apnsFailed, "unknown"
	}
	return c.post(ctx, now, claims, apnsPushType, apnsTransportPriority, ttl, body)
}

// sendBackground posts a silent background push carrying only
// aps.content-available: 1 and the opaque sealed notice frame. It never sets
// alert, sound, badge, interruption-level or apns-collapse-id.
func (c *apnsClient) sendBackground(ctx context.Context, now time.Time, claims tokenClaims, notice string, ttl int64) (apnsOutcome, string) {
	var p apnsBackgroundPayload
	p.APS.ContentAvailable = 1
	p.Notice = notice
	body, err := json.Marshal(p)
	if err != nil {
		return apnsFailed, "unknown"
	}
	return c.post(ctx, now, claims, apnsBackgroundPushType, apnsBackgroundPriority, ttl, body)
}

func (c *apnsClient) post(ctx context.Context, now time.Time, claims tokenClaims, pushType, priority string, ttl int64, body []byte) (apnsOutcome, string) {
	jwt, err := c.bearer(now)
	if err != nil {
		return apnsFailed, "unknown"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.hosts[claims.Environment]+"/3/device/"+claims.DeviceToken, bytes.NewReader(body))
	if err != nil {
		return apnsFailed, "unknown"
	}
	expiration := "0"
	if ttl > 0 {
		expiration = strconv.FormatInt(now.Unix()+ttl, 10)
	}
	req.Header.Set("authorization", "bearer "+jwt)
	req.Header.Set("apns-topic", c.topic)
	req.Header.Set("apns-push-type", pushType)
	req.Header.Set("apns-priority", priority)
	req.Header.Set("apns-expiration", expiration)
	req.Header.Set("content-type", "application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		// The error's text holds the URL, and so the device token: never log it.
		return apnsFailed, "apns_unreachable"
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return apnsSent, ""
	}
	var answer struct {
		Reason string `json:"reason"`
	}
	json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&answer)
	reason := answer.Reason
	if !apnsReasonPattern.MatchString(reason) {
		reason = "unknown"
	}
	if resp.StatusCode == http.StatusGone ||
		(resp.StatusCode == http.StatusBadRequest && (reason == "BadDeviceToken" || reason == "DeviceTokenNotForTopic")) {
		return apnsUnregistered, reason
	}
	return apnsFailed, reason
}

// bearer returns the provider token, ES256 over {"iss":<team id>,"iat":<now>},
// made again once it is jwtLifetime old.
func (c *apnsClient) bearer(now time.Time) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.jwt != "" && now.Sub(c.jwtMade) < jwtLifetime {
		return c.jwt, nil
	}
	header, err := json.Marshal(struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}{"ES256", c.keyID})
	if err != nil {
		return "", err
	}
	claims, err := json.Marshal(struct {
		Iss string `json:"iss"`
		Iat int64  `json:"iat"`
	}{c.teamID, now.Unix()})
	if err != nil {
		return "", err
	}
	input := b64url.EncodeToString(header) + "." + b64url.EncodeToString(claims)
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, c.key, digest[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	c.jwt = input + "." + b64url.EncodeToString(sig)
	c.jwtMade = now
	return c.jwt, nil
}
