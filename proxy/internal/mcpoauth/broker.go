package mcpoauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/keybox"
	"github.com/dsfaccini/scro/proxy/internal/mcp"
	"github.com/dsfaccini/scro/proxy/internal/oauthcache"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
)

const (
	// EnrollIntentTTL is how long an enroll-intent stays active for a machine token.
	EnrollIntentTTL = 15 * time.Minute
	// MaxEnrollIntentsPerToken bounds active enroll-intents per machine token.
	MaxEnrollIntentsPerToken = 16
	// PlaceholderPrefix prefixes synthetic OAuth access/refresh tokens returned to harnesses.
	PlaceholderPrefix = "scro-mcp-"

	maxClients   = 256
	maxFlows     = 64
	maxAuthCodes = 64
	flowTTL      = 10 * time.Minute
	authCodeTTL  = 5 * time.Minute
	maxBodyBytes = 16 << 10
)

// EnrollIntents tracks per-machine-token unenrolled HTTPS MCP hosts temporarily
// opted into TLS termination for initial OAuth discovery and enrollment.
type EnrollIntents struct {
	mu     sync.Mutex
	now    func() time.Time
	tokens map[string][]intentEntry
}

type intentEntry struct {
	host      string
	expiresAt time.Time
}

// NewEnrollIntents returns an empty EnrollIntents tracker.
func NewEnrollIntents(now func() time.Time) *EnrollIntents {
	if now == nil {
		now = time.Now
	}
	return &EnrollIntents{now: now, tokens: map[string][]intentEntry{}}
}

// Add registers host (canonicalized to host:port) for tokenID with EnrollIntentTTL.
// Enforces MaxEnrollIntentsPerToken by evicting the oldest entry.
func (ei *EnrollIntents) Add(tokenID, rawHost string) (canon string, expiresAt time.Time, err error) {
	canon, err = allowlist.CanonicalHost(strings.ToLower(strings.TrimSuffix(rawHost, ".")))
	if err != nil {
		return "", time.Time{}, err
	}
	now := ei.now()
	expiresAt = now.Add(EnrollIntentTTL)
	ei.mu.Lock()
	defer ei.mu.Unlock()
	list := slices.DeleteFunc(ei.tokens[tokenID], func(e intentEntry) bool {
		return !now.Before(e.expiresAt) || e.host == canon
	})
	if len(list) >= MaxEnrollIntentsPerToken {
		list = list[len(list)-MaxEnrollIntentsPerToken+1:]
	}
	list = append(list, intentEntry{host: canon, expiresAt: expiresAt})
	ei.tokens[tokenID] = list
	return canon, expiresAt, nil
}

// Has reports whether tokenID currently has an unexpired enroll-intent for host.
func (ei *EnrollIntents) Has(tokenID, canonHost string) bool {
	now := ei.now()
	ei.mu.Lock()
	defer ei.mu.Unlock()
	list := ei.tokens[tokenID]
	if len(list) == 0 {
		return false
	}
	for i := range list {
		if list[i].host == canonHost && now.Before(list[i].expiresAt) {
			return true
		}
	}
	return false
}

// Clear drops every active enroll-intent (called on Vault.OnClose).
func (ei *EnrollIntents) Clear() {
	ei.mu.Lock()
	defer ei.mu.Unlock()
	clear(ei.tokens)
	ei.tokens = map[string][]intentEntry{}
}

// PendingOffer holds proxy-RAM-only state between Leg 2 code exchange and the
// person's passkey tap (credential.add) committing the offer.
type pendingFlow struct {
	stateP         string
	tokenID        string
	sender         keybox.Sender
	clientID       string
	redirectURI    string
	codeChallengeH string
	stateH         string
	leg1Issuer     string
	resourceURL    string
	resourceOrigin string
	scopes         []string

	upstreamAS     AuthServerMetadata
	upstreamClient DCRClient
	upstreamCB     string
	verifierP      []byte

	// Filled after Leg 2 code exchange, zeroed on Clear or OnOfferStored:
	accessToken  []byte
	refreshToken []byte
	expiresAt    time.Time
	offerID      string

	createdAt     time.Time
	expiresAtFlow time.Time
}

func (f *pendingFlow) zero() {
	clear(f.verifierP)
	clear(f.accessToken)
	clear(f.refreshToken)
	f.verifierP = nil
	f.accessToken = nil
	f.refreshToken = nil
	f.upstreamClient.ClientSecret = ""
}

type authCodeEntry struct {
	code           string
	tokenID        string
	leg1Issuer     string
	credID         string
	clientID       string
	redirectURI    string
	codeChallengeH string
	expiresAt      time.Time
}

type completedEntry struct {
	tokenID     string
	leg1Issuer  string
	redirectURL string
	expiresAt   time.Time
}

type registeredClient struct {
	id           string
	redirectURIs []string
	createdAt    time.Time
}

// OfferDeps supplies vault sealing, keybox submission, and session cache access.
type OfferDeps struct {
	Unlocked    func() bool
	SealToKey   func(info, secret []byte) (enc, ct []byte, err error)
	SendOffer   func(o keybox.Offer) (keybox.Offer, error)
	Cache       *oauthcache.Cache
	VaultOrigin string
	CIMDURL     string
	// AllowInsecureHTTP is true only in isolated unit tests with fake loopback upstreams.
	AllowInsecureHTTP bool
}

// Broker coordinates Leg 1 (harness-facing OAuth 2.1 AS facade) and Leg 2
// (upstream vendor AS client dialed through the SSRF-guarded HTTP client).
type Broker struct {
	Upstream *http.Client
	Now      func() time.Time
	Deps     OfferDeps
	Intents  *EnrollIntents

	mu        sync.Mutex
	clients   map[string]*registeredClient
	cOrder    []string
	flows     map[string]*pendingFlow // keyed by stateP
	byOffer   map[string]*pendingFlow // keyed by base64url(offerID)
	codes     map[string]*authCodeEntry
	completed map[string]*completedEntry // keyed by base64url(offerID)
}

// NewBroker constructs a Broker using upstream (which MUST carry the network guard dialer).
func NewBroker(upstream *http.Client, now func() time.Time, deps OfferDeps) *Broker {
	if now == nil {
		now = time.Now
	}
	return &Broker{
		Upstream:  upstream,
		Now:       now,
		Deps:      deps,
		Intents:   NewEnrollIntents(now),
		clients:   map[string]*registeredClient{},
		flows:     map[string]*pendingFlow{},
		byOffer:   map[string]*pendingFlow{},
		codes:     map[string]*authCodeEntry{},
		completed: map[string]*completedEntry{},
	}
}

// Clear zeroes all in-memory OAuth state (tokens, PKCE verifiers, client secrets,
// pending flows, auth codes, enroll intents) and clears the session cache.
// Registered on Vault.OnClose.
func (b *Broker) Clear() {
	b.mu.Lock()
	for _, f := range b.flows {
		f.zero()
	}
	for _, f := range b.byOffer {
		f.zero()
	}
	b.flows = map[string]*pendingFlow{}
	b.byOffer = map[string]*pendingFlow{}
	b.codes = map[string]*authCodeEntry{}
	b.completed = map[string]*completedEntry{}
	b.mu.Unlock()
	b.Intents.Clear()
	if b.Deps.Cache != nil {
		b.Deps.Cache.Clear()
	}
}

func (b *Broker) sweepLocked(now time.Time) {
	for k, f := range b.flows {
		if !now.Before(f.expiresAtFlow) {
			f.zero()
			delete(b.flows, k)
		}
	}
	for k, f := range b.byOffer {
		if !now.Before(f.expiresAtFlow) {
			f.zero()
			delete(b.byOffer, k)
		}
	}
	for k, c := range b.codes {
		if !now.Before(c.expiresAt) {
			delete(b.codes, k)
		}
	}
	for k, c := range b.completed {
		if !now.Before(c.expiresAt) {
			delete(b.completed, k)
		}
	}
}

// PlaceholderFor returns the synthetic harness token for credID.
func PlaceholderFor(credID string) string {
	return PlaceholderPrefix + credID
}

// ParsePlaceholder extracts credID from "scro-mcp-<cred_id>".
func ParsePlaceholder(tok string) (string, bool) {
	if !strings.HasPrefix(tok, PlaceholderPrefix) {
		return "", false
	}
	id := strings.TrimPrefix(tok, PlaceholderPrefix)
	if id == "" {
		return "", false
	}
	return id, true
}

// HandlePRM serves RFC 9728 Protected Resource Metadata (Leg 1).
func (b *Broker) HandlePRM(w http.ResponseWriter, _ *http.Request, resourceURL, leg1Issuer string) {
	writeJSON(w, http.StatusOK, ProtectedResourceMetadata{
		Resource:               resourceURL,
		AuthorizationServers:   []string{leg1Issuer},
		BearerMethodsSupported: []string{"header"},
	})
}

// HandleASMetadata serves RFC 8414 Authorization Server Metadata (Leg 1).
func (b *Broker) HandleASMetadata(w http.ResponseWriter, _ *http.Request, leg1Issuer string) {
	base := strings.TrimRight(leg1Issuer, "/")
	writeJSON(w, http.StatusOK, AuthServerMetadata{
		Issuer:                            leg1Issuer,
		AuthorizationEndpoint:             base + "/authorize",
		TokenEndpoint:                     base + "/token",
		RegistrationEndpoint:              base + "/register",
		ResponseTypesSupported:            []string{"code"},
		GrantTypesSupported:               []string{"authorization_code", "refresh_token"},
		CodeChallengeMethodsSupported:     []string{"S256"},
		TokenEndpointAuthMethodsSupported: []string{"none"},
		AuthorizationResponseIssParamSupp: true,
	})
}

// HandleRegister serves Leg 1 Dynamic Client Registration (POST /register).
// Only loopback redirect URIs or https://antigravity.google/oauth-callback are accepted.
func (b *Broker) HandleRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeOAuthErr(w, http.StatusMethodNotAllowed, "invalid_request", "POST required")
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil || len(data) > maxBodyBytes {
		writeOAuthErr(w, http.StatusBadRequest, "invalid_request", "unreadable body")
		return
	}
	var req struct {
		RedirectURIs []string `json:"redirect_uris"`
		ClientName   string   `json:"client_name"`
	}
	if err := json.Unmarshal(data, &req); err != nil || len(req.RedirectURIs) == 0 {
		writeOAuthErr(w, http.StatusBadRequest, "invalid_client_metadata", "redirect_uris is required")
		return
	}
	for _, uri := range req.RedirectURIs {
		if err := ValidateHarnessRedirectURI(uri); err != nil {
			writeOAuthErr(w, http.StatusBadRequest, "invalid_redirect_uri", err.Error())
			return
		}
	}
	clientID := "scro-client-" + randB64(12)
	b.mu.Lock()
	if len(b.cOrder) >= maxClients {
		evict := b.cOrder[0]
		b.cOrder = b.cOrder[1:]
		delete(b.clients, evict)
	}
	b.clients[clientID] = &registeredClient{
		id:           clientID,
		redirectURIs: slices.Clone(req.RedirectURIs),
		createdAt:    b.Now(),
	}
	b.cOrder = append(b.cOrder, clientID)
	b.mu.Unlock()
	writeJSON(w, http.StatusCreated, map[string]any{
		"client_id":                  clientID,
		"client_name":                req.ClientName,
		"redirect_uris":              req.RedirectURIs,
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
	})
}

// StartAuthorize validates a Leg 1 /authorize request, discovers upstream PRM
// and AS metadata through the SSRF-guarded HTTP client, registers via CIMD or
// DCR, stores proxy-held PKCE_P + state_P bound to (sender.TokenID, leg1Issuer),
// and returns the 302 upstream redirect URL.
func (b *Broker) StartAuthorize(ctx context.Context, q url.Values, sender keybox.Sender, leg1Issuer, resourceURL, upstreamPRMURL, upstreamCallbackURL string) (string, error) {
	if b.Deps.Unlocked != nil && !b.Deps.Unlocked() {
		return "", vault.ErrLocked
	}
	clientID := q.Get("client_id")
	redirectURI := q.Get("redirect_uri")
	challengeH := q.Get("code_challenge")
	challengeMethod := q.Get("code_challenge_method")
	stateH := q.Get("state")
	scopeStr := q.Get("scope")

	if q.Get("response_type") != "code" {
		return "", errors.New("response_type must be code")
	}
	if challengeMethod != "S256" || challengeH == "" {
		return "", errors.New("PKCE code_challenge_method=S256 is required")
	}
	if err := ValidateHarnessRedirectURI(redirectURI); err != nil {
		return "", err
	}
	b.mu.Lock()
	client, ok := b.clients[clientID]
	registered := ok && slices.Contains(client.redirectURIs, redirectURI)
	b.mu.Unlock()
	if !registered {
		return "", errors.New("unknown client_id or unregistered redirect_uri")
	}

	ru, err := CheckEndpointURL(resourceURL, b.Deps.AllowInsecureHTTP)
	if err != nil {
		return "", err
	}
	resourceOrigin := ru.Scheme + "://" + ru.Host

	prm, err := DiscoverPRM(ctx, b.Upstream, resourceURL, upstreamPRMURL, b.Deps.AllowInsecureHTTP)
	if err != nil {
		return "", fmt.Errorf("upstream PRM discovery: %w", err)
	}
	as, err := DiscoverAS(ctx, b.Upstream, prm.AuthorizationServers[0], b.Deps.AllowInsecureHTTP)
	if err != nil {
		return "", fmt.Errorf("upstream AS discovery: %w", err)
	}
	cimd := b.Deps.CIMDURL
	if cimd == "" {
		cimd = DefaultCIMDURL
	}
	upClient, err := RegisterUpstreamClient(ctx, b.Upstream, as, cimd, upstreamCallbackURL, b.Deps.AllowInsecureHTTP)
	if err != nil {
		return "", fmt.Errorf("upstream client registration: %w", err)
	}
	verifierP, challengeP, err := GeneratePKCE()
	if err != nil {
		return "", err
	}
	stateP := randB64(24)
	now := b.Now()
	flow := &pendingFlow{
		stateP:         stateP,
		tokenID:        sender.TokenID,
		sender:         sender,
		clientID:       clientID,
		redirectURI:    redirectURI,
		codeChallengeH: challengeH,
		stateH:         stateH,
		leg1Issuer:     leg1Issuer,
		resourceURL:    resourceURL,
		resourceOrigin: resourceOrigin,
		scopes:         ParseScopes(scopeStr),
		upstreamAS:     as,
		upstreamClient: upClient,
		upstreamCB:     upstreamCallbackURL,
		verifierP:      []byte(verifierP),
		createdAt:      now,
		expiresAtFlow:  now.Add(flowTTL),
	}
	b.mu.Lock()
	b.sweepLocked(now)
	if len(b.flows) >= maxFlows {
		b.mu.Unlock()
		flow.zero()
		return "", errors.New("too many pending oauth enrollments")
	}
	b.flows[stateP] = flow
	b.mu.Unlock()

	authURL, err := url.Parse(as.AuthorizationEndpoint)
	if err != nil {
		return "", err
	}
	params := authURL.Query()
	params.Set("response_type", "code")
	params.Set("client_id", upClient.ClientID)
	params.Set("redirect_uri", upstreamCallbackURL)
	params.Set("code_challenge", challengeP)
	params.Set("code_challenge_method", "S256")
	params.Set("state", stateP)
	params.Set("resource", resourceURL)
	if len(flow.scopes) > 0 {
		params.Set("scope", strings.Join(flow.scopes, " "))
	}
	authURL.RawQuery = params.Encode()
	return authURL.String(), nil
}

// HandleCallback processes the Leg 2 upstream callback (?code=CODE_UP&state=state_p&iss=...),
// verifies that (tokenID, leg1Issuer) matches the initiating flow, enforces
// RFC 9207 §2.4 issuer validation, exchanges CODE_UP inside proxy RAM, stages
// a keybox credential offer sealing the immutable enrollment root, and returns
// the vault page URL (#offer=<id>).
func (b *Broker) HandleCallback(ctx context.Context, q url.Values, tokenID, leg1Issuer string) (vaultOfferURL string, offer keybox.Offer, err error) {
	if b.Deps.Unlocked != nil && !b.Deps.Unlocked() {
		return "", keybox.Offer{}, vault.ErrLocked
	}
	stateP := q.Get("state")
	codeUp := q.Get("code")
	iss := q.Get("iss")
	if stateP == "" || codeUp == "" {
		return "", keybox.Offer{}, errors.New("missing code or state")
	}
	now := b.Now()
	b.mu.Lock()
	b.sweepLocked(now)
	flow, ok := b.flows[stateP]
	if !ok {
		b.mu.Unlock()
		return "", keybox.Offer{}, errors.New("unknown or expired oauth state")
	}
	if flow.tokenID != tokenID || flow.leg1Issuer != leg1Issuer {
		b.mu.Unlock()
		return "", keybox.Offer{}, errors.New("oauth state does not match caller token or host")
	}
	delete(b.flows, stateP)
	b.mu.Unlock()
	if (flow.upstreamAS.AuthorizationResponseIssParamSupp && iss == "") || (iss != "" && iss != flow.upstreamAS.Issuer) {
		flow.zero()
		return "", keybox.Offer{}, fmt.Errorf("%w: callback iss %q != %q", ErrIssuerMismatch, iss, flow.upstreamAS.Issuer)
	}
	res, err := ExchangeCode(
		ctx, b.Upstream, flow.upstreamAS.TokenEndpoint,
		flow.upstreamClient.ClientID, flow.upstreamClient.ClientSecret,
		codeUp, flow.upstreamCB, string(flow.verifierP), flow.resourceURL,
		now, b.Deps.AllowInsecureHTTP,
	)
	clear(flow.verifierP)
	flow.verifierP = nil
	if err != nil {
		flow.zero()
		return "", keybox.Offer{}, err
	}
	if len(res.RefreshToken) == 0 {
		res.Zero()
		flow.zero()
		return "", keybox.Offer{}, errors.New("upstream AS did not issue a refresh_token")
	}
	refreshHash := sha256.Sum256(res.RefreshToken)
	rootBytes, err := (oauthcache.MCPRoot{
		ClientSecret:              flow.upstreamClient.ClientSecret,
		InitialRefreshTokenSHA256: hex.EncodeToString(refreshHash[:]),
		EnrolledAt:                now.UTC().Format(time.RFC3339),
	}).Marshal()
	if err != nil {
		res.Zero()
		flow.zero()
		return "", keybox.Offer{}, err
	}
	defer clear(rootBytes)

	var offerID [keybox.IDSize]byte
	if _, err := rand.Read(offerID[:]); err != nil {
		res.Zero()
		flow.zero()
		return "", keybox.Offer{}, err
	}
	enc, ct, err := b.Deps.SealToKey(vault.OfferInfo(offerID[:], mcp.Gate), rootBytes)
	if err != nil {
		res.Zero()
		flow.zero()
		return "", keybox.Offer{}, err
	}
	ru, err := url.Parse(flow.resourceOrigin)
	if err != nil {
		res.Zero()
		flow.zero()
		return "", keybox.Offer{}, err
	}
	canonHost, err := allowlist.CanonicalHost(ru.Host)
	if err != nil {
		res.Zero()
		flow.zero()
		return "", keybox.Offer{}, err
	}
	crossSite := CrossSiteTokenEndpoint(flow.resourceOrigin, flow.upstreamAS.TokenEndpoint)
	var forAgents []string
	if flow.sender.AgentID != "" {
		forAgents = []string{flow.sender.AgentID}
	}
	o := keybox.Offer{
		ID:     offerID[:],
		Preset: mcp.Gate,
		Label:  ru.Hostname(),
		For:    forAgents,
		Hosts:  []string{canonHost},
		Allow: []allowlist.Rule{
			{Host: canonHost, Methods: []string{"*"}, Path: "/**"},
		},
		Inject: []store.Injection{
			{Host: canonHost, Scheme: store.SchemeMCPOAuth},
		},
		MCPOAuth: &keybox.MCPOAuthOffer{
			ResourceOrigin:         flow.resourceOrigin,
			TokenEndpoint:          flow.upstreamAS.TokenEndpoint,
			ClientID:               flow.upstreamClient.ClientID,
			Scopes:                 slices.Clone(flow.scopes),
			CrossSiteTokenEndpoint: crossSite,
		},
		Enc:          enc,
		Ciphertext:   ct,
		SealedSHA256: vault.SealedSHA256(enc, ct),
		Sender:       flow.sender,
	}
	sent, err := b.Deps.SendOffer(o)
	if err != nil {
		res.Zero()
		flow.zero()
		return "", keybox.Offer{}, err
	}
	offerIDB64 := base64.RawURLEncoding.EncodeToString(sent.ID)
	flow.offerID = offerIDB64
	flow.accessToken = res.AccessToken
	flow.refreshToken = res.RefreshToken
	flow.expiresAt = res.Expiry
	flow.upstreamClient.ClientSecret = ""
	flow.expiresAtFlow = now.Add(flowTTL)

	b.mu.Lock()
	b.byOffer[offerIDB64] = flow
	b.mu.Unlock()

	vaultURL := strings.TrimRight(b.Deps.VaultOrigin, "/") + "/#offer=" + url.QueryEscape(offerIDB64)
	return vaultURL, sent, nil
}

// OnOfferStored is invoked by admin.credentialAdd once credential.add commits
// an mcp_oauth offer. It seals the pending RAM tokens into oauth_sessions.json
// with AAD = credID || 0x00 || credStamp, mints synthetic CODE_SCRO, zeroes
// the pending RAM buffers, and returns the validated harness callback URL.
func (b *Broker) OnOfferStored(offerID []byte, credID, credStamp string) (string, error) {
	key := base64.RawURLEncoding.EncodeToString(offerID)
	b.mu.Lock()
	flow, ok := b.byOffer[key]
	if ok {
		delete(b.byOffer, key)
	}
	b.mu.Unlock()
	if !ok {
		return "", errors.New("no pending oauth session for offer")
	}
	defer flow.zero()
	if b.Deps.Cache != nil {
		err := b.Deps.Cache.Seed(credID, credStamp, oauthcache.Session{
			AccessToken:  flow.accessToken,
			RefreshToken: flow.refreshToken,
			ExpiresAt:    flow.expiresAt,
			RotationSeq:  1,
		})
		if err != nil {
			return "", err
		}
	}
	code := "scro-code-" + randB64(24)
	now := b.Now()
	b.mu.Lock()
	b.sweepLocked(now)
	if len(b.codes) >= maxAuthCodes {
		b.mu.Unlock()
		return "", errors.New("too many pending authorization codes")
	}
	b.codes[code] = &authCodeEntry{
		code:           code,
		tokenID:        flow.tokenID,
		leg1Issuer:     flow.leg1Issuer,
		credID:         credID,
		clientID:       flow.clientID,
		redirectURI:    flow.redirectURI,
		codeChallengeH: flow.codeChallengeH,
		expiresAt:      now.Add(authCodeTTL),
	}
	b.mu.Unlock()

	cb, err := url.Parse(flow.redirectURI)
	if err != nil {
		return "", err
	}
	q := cb.Query()
	q.Set("code", code)
	if flow.stateH != "" {
		q.Set("state", flow.stateH)
	}
	if flow.leg1Issuer != "" {
		q.Set("iss", flow.leg1Issuer)
	}
	cb.RawQuery = q.Encode()
	redirectURL := cb.String()

	b.mu.Lock()
	b.sweepLocked(now)
	b.completed[key] = &completedEntry{
		tokenID:     flow.tokenID,
		leg1Issuer:  flow.leg1Issuer,
		redirectURL: redirectURL,
		expiresAt:   now.Add(authCodeTTL),
	}
	b.mu.Unlock()

	return redirectURL, nil
}

// CompletedRedirect returns and consumes (single-use) the retained harness
// callback redirect URL for a stored offer id (base64url) when (tokenID, leg1Issuer)
// matches the initiating flow and authCodeTTL has not elapsed.
func (b *Broker) CompletedRedirect(offerIDB64, tokenID, leg1Issuer string) (string, bool) {
	if offerIDB64 == "" {
		return "", false
	}
	now := b.Now()
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweepLocked(now)
	entry, ok := b.completed[offerIDB64]
	if !ok || entry.tokenID != tokenID || entry.leg1Issuer != leg1Issuer {
		return "", false
	}
	delete(b.completed, offerIDB64)
	return entry.redirectURL, true
}

// HandleToken serves Leg 1 POST /token. While the vault is locked (or no
// Unlocked predicate is configured) it returns HTTP 503 (never 401) so
// harnesses do not wipe OAuth state or trigger re-login loops.
func (b *Broker) HandleToken(w http.ResponseWriter, r *http.Request, tokenID, leg1Issuer string, tokenMayUse func(credID string) bool) {
	if r.Method != http.MethodPost {
		writeOAuthErr(w, http.StatusMethodNotAllowed, "invalid_request", "POST required")
		return
	}
	if b.Deps.Unlocked == nil || !b.Deps.Unlocked() {
		writeOAuthErr(w, http.StatusServiceUnavailable, "temporarily_unavailable", "scro: vault is locked; unlock the vault to continue")
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil || len(data) > maxBodyBytes {
		writeOAuthErr(w, http.StatusBadRequest, "invalid_request", "unreadable body")
		return
	}
	form, err := url.ParseQuery(string(data))
	clear(data)
	if err != nil {
		writeOAuthErr(w, http.StatusBadRequest, "invalid_request", "invalid form body")
		return
	}
	switch form.Get("grant_type") {
	case "authorization_code":
		code := form.Get("code")
		clientID := form.Get("client_id")
		redirectURI := form.Get("redirect_uri")
		verifier := form.Get("code_verifier")
		now := b.Now()
		b.mu.Lock()
		b.sweepLocked(now)
		entry, ok := b.codes[code]
		if !ok || entry.tokenID != tokenID || entry.leg1Issuer != leg1Issuer ||
			subtle.ConstantTimeCompare([]byte(entry.clientID), []byte(clientID)) != 1 ||
			entry.redirectURI != redirectURI {
			b.mu.Unlock()
			writeOAuthErr(w, http.StatusBadRequest, "invalid_grant", "invalid or expired authorization code")
			return
		}
		delete(b.codes, code)
		b.mu.Unlock()
		if !VerifyPKCES256(verifier, entry.codeChallengeH) {
			writeOAuthErr(w, http.StatusBadRequest, "invalid_grant", "PKCE code_verifier mismatch")
			return
		}
		if tokenMayUse != nil && !tokenMayUse(entry.credID) {
			writeOAuthErr(w, http.StatusForbidden, "access_denied", "machine token may not use this credential")
			return
		}
		ph := PlaceholderFor(entry.credID)
		writeJSON(w, http.StatusOK, map[string]any{
			"access_token":  ph,
			"refresh_token": ph,
			"token_type":    "Bearer",
			"expires_in":    3600,
		})
	case "refresh_token":
		credID, ok := ParsePlaceholder(form.Get("refresh_token"))
		if !ok {
			writeOAuthErr(w, http.StatusBadRequest, "invalid_grant", "refresh_token is not a scro MCP placeholder")
			return
		}
		if tokenMayUse != nil && !tokenMayUse(credID) {
			writeOAuthErr(w, http.StatusForbidden, "access_denied", "machine token may not use this credential")
			return
		}
		ph := PlaceholderFor(credID)
		writeJSON(w, http.StatusOK, map[string]any{
			"access_token":  ph,
			"refresh_token": ph,
			"token_type":    "Bearer",
			"expires_in":    3600,
		})
	default:
		writeOAuthErr(w, http.StatusBadRequest, "unsupported_grant_type", "only authorization_code and refresh_token are supported")
	}
}

func randB64(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeOAuthErr(w http.ResponseWriter, status int, code, desc string) {
	writeJSON(w, status, map[string]string{
		"error":             code,
		"error_description": desc,
	})
}
