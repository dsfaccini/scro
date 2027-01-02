// Package keybox holds the credential offers and credential requests of
// docs/design/key-onboarding.md §4.3 and §4.4 in memory, each with its
// lifecycle. Pure: no I/O and no logging. A credential offer is a key the
// person's computer sealed to the seal key, waiting to be stored with
// credential.add; a credential request is an agent's ask for a key of one
// preset, holding no secret.
package keybox

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sync"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/azure"
	"github.com/dsfaccini/scro/proxy/internal/gcp"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/workspace"
)

const (
	// IDSize is an offer id's and a request id's length: a 128-bit read
	// capability.
	IDSize = 16
	// OfferTTL is how long an offer lives from its send, stored or not.
	OfferTTL = 10 * time.Minute
	// MaxOffers bounds the offers that wait at once.
	MaxOffers = 8
)

var (
	ErrLocked        = errors.New("credential offers and requests need an unlocked vault")
	ErrNoOffer       = errors.New("no credential offer that is not closed has this id")
	ErrNotWaiting    = errors.New("the credential offer is stored already")
	ErrOfferExists   = errors.New("a credential offer with this id exists")
	ErrOffersFull    = errors.New("8 credential offers wait already")
	ErrIllegalChange = errors.New("illegal credential offer or request transition")
)

// OfferState is a credential offer's lifecycle state:
//
//	— ──send──▶ waiting ──store──▶ stored
//	               │ │               │
//	               │ └──reject──▶ rejected
//	               │                 │
//	               └───── close ─────┴──▶ closed
//
// A batch offer and an SSH key offer can be rejected. close is 10 minutes since the send, a vault
// lock, or a restart, which drops every offer since they live in memory only.
// A stored or rejected offer stays readable until it closes, so a result lost
// in transit can be read again.
type OfferState uint8

const (
	Waiting OfferState = iota
	Stored
	Rejected
	OfferClosed
)

func (s OfferState) String() string {
	switch s {
	case Waiting:
		return "waiting"
	case Stored:
		return "stored"
	case Rejected:
		return "rejected"
	case OfferClosed:
		return "closed"
	}
	return fmt.Sprintf("OfferState(%d)", uint8(s))
}

// OfferEvent moves an offer between states. The send is not an event: it
// creates an offer in Waiting.
type OfferEvent uint8

const (
	// EventStore is a credential.add or credential.add_many naming the offer
	// committing.
	EventStore OfferEvent = iota
	// EventReject is the person rejecting a batch offer or an SSH offer on the
	// vault page.
	EventReject
	// EventClose is expiry, a vault lock or a restart.
	EventClose
)

// Transition returns the state after e in s. Every pair not listed is illegal.
func Transition(s OfferState, e OfferEvent) (OfferState, error) {
	switch {
	case s == Waiting && e == EventStore:
		return Stored, nil
	case s == Waiting && e == EventReject:
		return Rejected, nil
	case (s == Waiting || s == Stored || s == Rejected) && e == EventClose:
		return OfferClosed, nil
	}
	return s, fmt.Errorf("%w: %d in %s", ErrIllegalChange, e, s)
}

// Sender is the capability token that sent an offer or asked a request.
type Sender struct {
	AgentID    string
	TokenID    string
	TokenLabel string
	AgentAddr  string
}

// Offer is one credential offer, as scro add-key sent it, with what the box
// adds: the sender, the times, the code, the request it answers and, once
// stored, what credential.add stored.
type Offer struct {
	ID     []byte
	Preset string
	// Label and Folder are proposed, "" for none.
	Label  string
	Folder string
	// For are the agent ids whose tokens the offer proposes, sorted, unique:
	// the --for ones, and the asking agent of the request it answers.
	For []string
	// Regions are the preset aws's regions or the preset gcp's Vertex AI
	// locations, sorted, unique; none for another preset.
	Regions []string
	// Allow are allow rules the offer proposes beside the preset's, and
	// DropDeny the preset's deny rules it proposes to leave out: each widens
	// access, and the vault page names it in red before the tap.
	Allow    []allowlist.Rule
	Ask      []allowlist.Rule
	DropDeny []allowlist.Rule
	// Hosts, Deny, Inject and Env are a Custom offer's (presets.Custom): the
	// hosts it reaches, its deny rules, how the key is sent and its
	// placeholder names, beside Allow. A preset's offer has no Hosts, Deny or
	// Inject; its Env, when set, replaces the preset's names.
	Hosts  []string
	Deny   []allowlist.Rule
	Inject []store.Injection
	Env    []string
	// Fields are the named fields of a Custom offer whose key has several.
	Fields []store.Field
	// GoogleRoot is what an offer of the preset gcp or google-workspace names
	// of its key, nil for none.
	GoogleRoot *GoogleRoot
	// AzureRoot is what an offer of the preset azure names of its key, nil
	// for none.
	AzureRoot *AzureRoot
	// Gate is an opt-in gate requested by the offer (currently "llm" for
	// Tier-1 direct LLM presets); "" keeps the preset's gate.
	Gate string
	// PlaceholderFormat requests an opt-in placeholder shape ("jwt"); ""
	// keeps the default placeholder shape.
	PlaceholderFormat string
	// MCPOAuth is non-secret metadata for an MCP OAuth 2.1 enrollment offer,
	// nil for non-OAuth offers.
	MCPOAuth *MCPOAuthOffer
	// SSH names the SSH key an offer of the preset ssh seals, nil for any
	// other offer.
	SSH *SSHOffer
	// Replaces is the stored credential id this offer rotates in place
	// (scro key replace), "" for a new credential.
	Replaces string
	// Enc and Ciphertext are the key sealed to the seal key for this offer;
	// SealedSHA256 is SHA-256(enc ‖ ciphertext) and Code the offer code.
	Enc          []byte
	Ciphertext   []byte
	SealedSHA256 [32]byte
	Code         string
	Sender       Sender
	SentAt       time.Time
	ExpiresAt    time.Time
	// Answers is the id of the open request of the same preset the offer
	// answers, nil for none.
	Answers []byte
	State   OfferState
	// Result is what credential.add stored, set once Stored.
	Result *StoredResult
	// Batch is what a batch offer (scro key add-batch) holds in place of one
	// key, nil for any other offer. A batch offer's Preset is BatchPreset and
	// its SealedSHA256 is BatchSHA256 of its values.
	Batch *Batch
}

// GoogleRoot is what a credential offer names of the Google root it seals,
// for the vault page to show before the tap: its kind, and its OAuth client
// id or its service account's email, neither a secret. credential.add
// stores the offer's key only when the key is that root. An offer of the
// preset google-workspace also names the account that signed in and the scopes
// it granted, which must be what Google answers for the key.
type GoogleRoot struct {
	Type        gcp.Kind `json:"type"`
	ClientID    string   `json:"client_id,omitempty"`
	ClientEmail string   `json:"client_email,omitempty"`
	Account     string   `json:"account,omitempty"`
	Scopes      []string `json:"scopes,omitempty"`
}

var googleRootClient = regexp.MustCompile(`^[A-Za-z0-9._@+-]{1,255}$`)

// Check refuses a GoogleRoot that a credential of gate cannot seal. For the
// gate googleworkspace that is one other than an authorized_user with its
// client_id, account and scopes, and for the gate gcp one other than an
// authorized_user with its client_id or a service_account with its
// client_email.
func (r GoogleRoot) Check(gate string) error {
	if gate == workspace.Gate {
		if r.Type != gcp.KindAuthorizedUser || r.ClientEmail != "" || !googleRootClient.MatchString(r.ClientID) {
			return errors.New("the google_root of the preset google-workspace names authorized_user with its client_id, account and scopes")
		}
		return store.ValidateGoogleGrant(&store.GoogleGrant{Account: r.Account, Scopes: r.Scopes})
	}
	switch {
	case r.Account != "" || r.Scopes != nil:
		return errors.New("only the google_root of the preset google-workspace names an account and scopes")
	case r.Type == gcp.KindAuthorizedUser && r.ClientEmail == "" && googleRootClient.MatchString(r.ClientID):
	case r.Type == gcp.KindServiceAccount && r.ClientID == "" && googleRootClient.MatchString(r.ClientEmail):
	default:
		return errors.New("google_root names authorized_user with its client_id, or service_account with its client_email")
	}
	return nil
}

// Names reports whether root is the Google root r names.
func (r GoogleRoot) Names(root gcp.Root) bool {
	return root.Kind == r.Type && root.ClientID == r.ClientID && root.ClientEmail == r.ClientEmail
}

// Grants reports whether g is the account and scopes r names.
func (r GoogleRoot) Grants(g *store.GoogleGrant) bool {
	return g != nil && g.Account == r.Account && slices.Equal(g.Scopes, r.Scopes)
}

// AzureRoot is what a credential offer names of the Azure root it seals, for
// the vault page to show before the tap: how the service principal proves
// itself, its tenant and its client id, none a secret. credential.add stores
// the offer's key only when the key is that root.
type AzureRoot struct {
	Type     azure.Kind `json:"type"`
	TenantID string     `json:"tenant_id"`
	ClientID string     `json:"client_id"`
}

// Check refuses an AzureRoot that is not client_secret or certificate with two
// lowercase GUIDs.
func (r AzureRoot) Check() error {
	if r.Type != azure.KindClientSecret && r.Type != azure.KindCertificate || !azure.IsGUID(r.TenantID) || !azure.IsGUID(r.ClientID) {
		return errors.New("azure_root names client_secret or certificate, with its tenant_id and client_id as lowercase GUIDs")
	}
	return nil
}

// Names reports whether root is the Azure root r names.
func (r AzureRoot) Names(root azure.Root) bool {
	return root.Kind == r.Type && root.TenantID == r.TenantID && root.ClientID == r.ClientID
}

// CheckRoots checks what an offer whose key goes on a credential with gate
// (and sealsGoogle when the preset or credential uses google_oauth) names of
// its key: a Google root when sealsGoogle or workspace.SealsRoot(gate), an
// Azure root with gate azure, and neither with any other.
func CheckRoots(gate string, sealsGoogle bool, google *GoogleRoot, az *AzureRoot) error {
	wantGoogle := sealsGoogle || workspace.SealsRoot(gate)
	switch {
	case (google != nil) != wantGoogle:
		return errors.New("an offer of the preset gcp, google-workspace or google-search-console names its google_root, and only it does")
	case (az != nil) != (gate == azure.Gate):
		return errors.New("an offer of the preset azure names its azure_root, and only it does")
	case google != nil:
		return google.Check(gate)
	case az != nil:
		return az.Check()
	}
	return nil
}

// MCPOAuthOffer carries non-secret OAuth 2.1 metadata displayed on the vault
// page before the person taps to store an mcp_oauth credential.
type MCPOAuthOffer struct {
	ResourceOrigin         string   `json:"resource_origin"`
	TokenEndpoint          string   `json:"token_endpoint"`
	ClientID               string   `json:"client_id"`
	Scopes                 []string `json:"scopes,omitempty"`
	CrossSiteTokenEndpoint bool     `json:"cross_site_token_endpoint,omitempty"`
}

// SSHPreset is the preset name of an offer that seals an SSH key.
const SSHPreset = "ssh"

// SSHOffer is what a credential offer names of the SSH private key it seals,
// for the vault page to show before the tap. credential.add stores the
// offer's key only when it is the private half of PublicKey.
type SSHOffer struct {
	// CredentialID is the id the offer proposes.
	CredentialID string `json:"credential_id"`
	// PublicKey is the key's authorized_keys line without a comment.
	PublicKey          string `json:"public_key"`
	AllowLegacyUnbound bool   `json:"allow_legacy_unbound,omitempty"`
	PinnedTargetID     string `json:"pinned_target_id,omitempty"`
}

var (
	// ErrSSHOffersFull is the answer to an offer past MaxSSHOffers.
	ErrSSHOffersFull = errors.New("16 SSH offers of this kind wait already; store or dismiss them on the vault page, or wait 15 minutes")
	// ErrNoSSHOffer is the answer to a read of an offer that is not there.
	ErrNoSSHOffer = errors.New("this offer no longer waits: 15 minutes passed, the vault locked, or the proxy process restarted")
	// ErrSSHBrokerDisabled is the answer to an SSH offer with SCRO_PROXY_SSH_BROKER=off.
	ErrSSHBrokerDisabled = errors.New("the SSH broker is off on this proxy process (SCRO_PROXY_SSH_BROKER=off)")
)

// SSHKeyRequest is what scro ssh key create asks for: a key scro makes, which
// no machine ever holds.
type SSHKeyRequest struct {
	ID    string `json:"id"`
	Type  string `json:"type"`
	Label string `json:"label,omitempty"`
}

// SSHOfferReply answers a machine's SSH offer, and its later reads of it.
type SSHOfferReply struct {
	OfferID   string    `json:"offer_id"`
	State     string    `json:"state"`
	Code      string    `json:"code"`
	ExpiresAt time.Time `json:"expires_at"`
	// ReviewURL opens the offer on the vault page.
	ReviewURL string `json:"review_url,omitempty"`
	// Stored is the id the person stored it under, with its public key for
	// an SSH key.
	Stored            string `json:"stored,omitempty"`
	PublicKey         string `json:"public_key,omitempty"`
	FingerprintSHA256 string `json:"fingerprint_sha256,omitempty"`
}

// StoredResult is what credential.add stored from an offer.
type StoredResult struct {
	CredentialID string
	// Agents are the agent ids of the tokens that gained the credential.
	Agents []string
	// Env are its placeholder names.
	Env []string
}

// Options wires a Box. Unlocked is required.
type Options struct {
	// Now is the clock; nil means time.Now().Round(0).
	Now func() time.Time
	// Unlocked reports whether the vault is unlocked: offers and requests
	// live only while it is.
	Unlocked func() bool
	// BatchEnded, when set, runs once when a batch offer leaves Waiting, with
	// the state it entered. It must not call the Box.
	BatchEnded func(OfferState)
	// Rand draws request ids; nil means crypto/rand.
	Rand io.Reader
}

// Box holds the offers, requests and recent credential releases, in memory only.
type Box struct {
	o        Options
	mu       sync.Mutex
	offers   []*Offer
	requests []*Request
	releases []Release
}

// New returns an empty Box.
func New(o Options) (*Box, error) {
	if o.Unlocked == nil {
		return nil, errors.New("keybox: Options.Unlocked is required")
	}
	if o.Now == nil {
		o.Now = func() time.Time { return time.Now().Round(0) }
	}
	if o.Rand == nil {
		o.Rand = rand.Reader
	}
	return &Box{o: o}, nil
}

// sweepLocked closes every offer and request whose time is up, or all of
// them while the vault is locked, and drops the closed ones. The caller holds
// b.mu.
func (b *Box) sweepLocked() {
	now, unlocked := b.o.Now().Round(0), b.o.Unlocked()
	b.offers = slices.DeleteFunc(b.offers, func(o *Offer) bool {
		if unlocked && now.Before(o.ExpiresAt) {
			return false
		}
		b.closeOffer(o)
		return true
	})
	b.sweepRequestsLocked(now, unlocked)
	b.sweepReleasesLocked(now)
}

// batchEnded reports a batch offer that leaves Waiting for next.
func (b *Box) batchEnded(o *Offer, next OfferState) {
	if o.Batch != nil && o.State == Waiting && b.o.BatchEnded != nil {
		b.o.BatchEnded(next)
	}
}

func (b *Box) closeOffer(o *Offer) {
	if next, err := Transition(o.State, EventClose); err == nil {
		b.batchEnded(o, next)
		o.State = next
	}
	dropSealed(o)
}

// dropSealed zeroes and drops the sealed keys o holds.
func dropSealed(o *Offer) {
	clear(o.Ciphertext)
	o.Enc, o.Ciphertext = nil, nil
	if o.Batch != nil {
		o.Batch.dropSealed()
	}
}

// Close closes every offer and request: the vault locked, or a new window
// opened, since an offer and a request live in the one window they were made
// in. Every call while locked closes them too.
func (b *Box) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, o := range b.offers {
		b.closeOffer(o)
	}
	b.offers = nil
	b.closeRequestsLocked()
}

func sameID(a, b []byte) bool {
	return len(a) == IDSize && len(b) == IDSize && subtle.ConstantTimeCompare(a, b) == 1
}

func (b *Box) offerLocked(id []byte) (*Offer, error) {
	b.sweepLocked()
	for _, o := range b.offers {
		if sameID(o.ID, id) {
			return o, nil
		}
	}
	return nil, ErrNoOffer
}

func copyOffer(o *Offer) Offer {
	c := *o
	c.ID, c.Answers = bytes.Clone(o.ID), bytes.Clone(o.Answers)
	c.Enc, c.Ciphertext = bytes.Clone(o.Enc), bytes.Clone(o.Ciphertext)
	c.For, c.Regions = slices.Clone(o.For), slices.Clone(o.Regions)
	c.Allow, c.Ask, c.DropDeny = slices.Clone(o.Allow), slices.Clone(o.Ask), slices.Clone(o.DropDeny)
	c.Hosts, c.Deny, c.Inject, c.Env = slices.Clone(o.Hosts), slices.Clone(o.Deny), store.CloneInjections(o.Inject), slices.Clone(o.Env)
	c.Fields = slices.Clone(o.Fields)
	if o.GoogleRoot != nil {
		r := *o.GoogleRoot
		r.Scopes = slices.Clone(r.Scopes)
		c.GoogleRoot = &r
	}
	if o.AzureRoot != nil {
		r := *o.AzureRoot
		c.AzureRoot = &r
	}
	if o.SSH != nil {
		s := *o.SSH
		c.SSH = &s
	}
	if o.MCPOAuth != nil {
		m := *o.MCPOAuth
		m.Scopes = slices.Clone(m.Scopes)
		c.MCPOAuth = &m
	}
	if o.Result != nil {
		r := *o.Result
		r.Agents, r.Env = slices.Clone(r.Agents), slices.Clone(r.Env)
		c.Result = &r
	}
	c.Batch = o.Batch.copy()
	return c
}

// Send takes a new offer: o's id, preset, proposals and sealed key, already
// checked by the caller, and its sender. The box sets the times, the code
// from the caller's code function, and the open request of the same preset
// it answers, whose asking agent it proposes too. It needs an unlocked vault,
// an id no offer has, and fewer than MaxOffers waiting.
func (b *Box) Send(o Offer, code func(id []byte, sealed [32]byte) string) (Offer, error) {
	if len(o.ID) != IDSize {
		return Offer{}, ErrNoOffer
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweepLocked()
	if !b.o.Unlocked() {
		return Offer{}, ErrLocked
	}
	waiting := 0
	for _, x := range b.offers {
		if sameID(x.ID, o.ID) {
			return Offer{}, ErrOfferExists
		}
		if x.State == Waiting {
			waiting++
		}
	}
	if waiting >= MaxOffers {
		return Offer{}, ErrOffersFull
	}
	now := b.o.Now().Round(0)
	n := copyOffer(&o)
	n.State, n.SentAt, n.ExpiresAt, n.Result = Waiting, now, now.Add(OfferTTL), nil
	n.Code = code(n.ID, n.SealedSHA256)
	if n.Replaces == "" && n.Batch == nil {
		n.Answers, n.For = b.answersLocked(n)
	}
	b.offers = append(b.offers, &n)
	return copyOffer(&n), nil
}

// Offers returns the offers that wait, in send order.
func (b *Box) Offers() []Offer {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweepLocked()
	var out []Offer
	for _, o := range b.offers {
		if o.State == Waiting {
			out = append(out, copyOffer(o))
		}
	}
	return out
}

// Offer returns the offer id names, waiting or stored.
func (b *Box) Offer(id []byte) (Offer, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	o, err := b.offerLocked(id)
	if err != nil {
		return Offer{}, err
	}
	return copyOffer(o), nil
}

// Result returns the offer id names for the token that sent it: another
// token gets ErrNoOffer, as for an offer that never was.
func (b *Box) Result(id []byte, tokenID string) (Offer, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	o, err := b.offerLocked(id)
	if err != nil || o.Sender.TokenID != tokenID {
		return Offer{}, ErrNoOffer
	}
	return copyOffer(o), nil
}

// Store moves the waiting offer id names to stored with what credential.add
// stored, after it committed, and drops the sealed key.
func (b *Box) Store(id []byte, r StoredResult) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	o, err := b.offerLocked(id)
	if err != nil {
		return err
	}
	next, err := Transition(o.State, EventStore)
	if err != nil {
		return ErrNotWaiting
	}
	r.Agents, r.Env = slices.Clone(r.Agents), slices.Clone(r.Env)
	dropSealed(o)
	o.State, o.Result = next, &r
	return nil
}
