package intake

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"io"
	"slices"
	"sync"
	"time"
)

const (
	// TTL is how long an intake lives from intake.open (docs/intake.md §1).
	TTL = 10 * time.Minute
	// MaxWrongCodes wrong codes in all close the intake, the setup code's
	// pattern (proxy D49).
	MaxWrongCodes = 5
	// IDSize is the intake id's length: a 128-bit read capability.
	IDSize = 16
	// CodeLength is the code's length in Crockford base32 characters: 50 bits.
	CodeLength = 10
	// PointSize is an uncompressed P-256 point: the page's public key and enc.
	PointSize = 65
	// MaxCiphertextBytes bounds an upload's ciphertext (docs/intake.md §3).
	MaxCiphertextBytes = 64 << 10
	// MinCiphertextBytes is AES-GCM's 16-byte tag and one byte of plaintext.
	MinCiphertextBytes = 17
)

// CodeAlphabet is Crockford's base32: the digits and the letters but I, L, O and U.
const CodeAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

var (
	ErrLocked          = errors.New("an intake needs an unlocked vault")
	ErrIntakeOpen      = errors.New("an intake is open already")
	ErrNoIntake        = errors.New("no intake that is not closed has this id")
	ErrWrongCode       = errors.New("no intake has this code")
	ErrAlreadyUploaded = errors.New("the intake has its upload already")
	ErrNotUploaded     = errors.New("the intake holds no upload yet")
	ErrSealed          = errors.New("the intake is sealed already")
	ErrPoint           = errors.New("not an uncompressed P-256 point of 65 bytes")
	ErrCiphertextSize  = errors.New("ciphertext must be 17 bytes to 64 KiB")
)

// CheckPoint reports whether b is an uncompressed P-256 point on the curve,
// as the page's public key and an upload's enc must be.
func CheckPoint(b []byte) error {
	if len(b) != PointSize || b[0] != 0x04 {
		return ErrPoint
	}
	if _, err := ecdh.P256().NewPublicKey(b); err != nil {
		return ErrPoint
	}
	return nil
}

// CanonicalCode is a code in Crockford's canonical form (docs/intake.md §3):
// ASCII letters upper case, spaces and hyphens dropped, I and L read as 1, O
// as 0. Any other byte stays, so a code with one never matches.
func CanonicalCode(s string) string {
	out := make([]byte, 0, len(s))
	for i := range len(s) {
		c := s[i]
		if c == ' ' || c == '-' {
			continue
		}
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		switch c {
		case 'I', 'L':
			c = '1'
		case 'O':
			c = '0'
		}
		out = append(out, c)
	}
	return string(out)
}

// Opened is what intake.open answers.
type Opened struct {
	ID        []byte
	Code      string
	ExpiresAt time.Time
}

// Key is what the key route answers: the intake id, which the HPKE info
// names, and the page's public key.
type Key struct {
	ID        []byte
	PublicKey []byte
}

// Upload is one upload and the capability token that made it.
type Upload struct {
	AgentID    string
	AgentAddr  string
	Enc        []byte
	Ciphertext []byte
}

// Record is what the vault listener's read serves: the state and, once
// uploaded, the upload and when it arrived.
type Record struct {
	State      State
	Upload     *Upload
	UploadedAt time.Time
}

// SealedEntry is one entry the seal stored: the upload's entry index, the
// credential it became, the placeholder name its value answers to and that
// name's placeholder value.
type SealedEntry struct {
	Index        int
	CredentialID string
	EnvName      string
	Placeholder  string
}

// Result is what the result route answers. Entries and Setup are empty
// unless the intake is sealed.
type Result struct {
	State   State
	Entries []SealedEntry
	Setup   []string
}

// Options wires a Box. Unlocked is required.
type Options struct {
	// Now is the clock; nil means time.Now().Round(0).
	Now func() time.Time
	// Unlocked reports whether the vault is unlocked. An intake lives only
	// while it is: a locked vault closes it.
	Unlocked func() bool
	// Rand draws the intake id and code; nil means crypto/rand.
	Rand io.Reader
	// OnClose, if set, hears why an intake closed. It must not call the Box.
	OnClose func(reason string)
}

// Box holds the one intake, in memory only (docs/intake.md). It does no I/O
// and logs nothing; OnClose is the caller's.
type Box struct {
	o   Options
	mu  sync.Mutex
	cur *intake // the last intake, closed or not; nil before the first
}

type intake struct {
	id         []byte
	code       string
	publicKey  []byte
	expiresAt  time.Time
	state      State
	wrongCodes int
	upload     *Upload
	uploadedAt time.Time
	entries    []SealedEntry
	setup      []string
}

// NewBox returns an empty Box.
func NewBox(o Options) (*Box, error) {
	if o.Unlocked == nil {
		return nil, errors.New("intake: Options.Unlocked is required")
	}
	if o.Now == nil {
		o.Now = func() time.Time { return time.Now().Round(0) }
	}
	if o.Rand == nil {
		o.Rand = rand.Reader
	}
	return &Box{o: o}, nil
}

// liveLocked returns the intake that is not closed, or nil. It first closes
// one that expired or whose vault locked. The caller holds b.mu.
func (b *Box) liveLocked() *intake {
	c := b.cur
	if c == nil || c.state == Closed {
		return nil
	}
	switch {
	case !b.o.Now().Round(0).Before(c.expiresAt):
		b.closeLocked("expired")
		return nil
	case !b.o.Unlocked():
		b.closeLocked("vault locked")
		return nil
	}
	return c
}

// closeLocked closes the current intake and drops its upload and seal. The
// caller holds b.mu.
func (b *Box) closeLocked(reason string) {
	c := b.cur
	next, err := Transition(c.state, EventClose)
	if err != nil {
		return
	}
	c.state = next
	if c.upload != nil {
		clear(c.upload.Ciphertext)
	}
	c.upload, c.entries, c.setup = nil, nil, nil
	if b.o.OnClose != nil {
		b.o.OnClose(reason)
	}
}

// byIDLocked returns the live intake when id names it. The caller holds b.mu.
func (b *Box) byIDLocked(id []byte) (*intake, error) {
	c := b.liveLocked()
	if c == nil || len(id) != IDSize || subtle.ConstantTimeCompare(c.id, id) != 1 {
		return nil, ErrNoIntake
	}
	return c, nil
}

// byCodeLocked returns the live intake when code is its code. A wrong code
// counts toward the five that close it; with no live intake nothing counts.
// The caller holds b.mu.
func (b *Box) byCodeLocked(code string) (*intake, error) {
	c := b.liveLocked()
	if c == nil {
		return nil, ErrWrongCode
	}
	if subtle.ConstantTimeCompare([]byte(CanonicalCode(code)), []byte(c.code)) != 1 {
		c.wrongCodes++
		if c.wrongCodes >= MaxWrongCodes {
			b.closeLocked("five wrong codes")
		}
		return nil, ErrWrongCode
	}
	return c, nil
}

// Open opens a new intake for the page's one-time HPKE public key, for TTL.
// It needs an unlocked vault and no intake that is not closed.
func (b *Box) Open(publicKey []byte) (Opened, error) {
	if err := CheckPoint(publicKey); err != nil {
		return Opened{}, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.o.Unlocked() {
		return Opened{}, ErrLocked
	}
	if b.liveLocked() != nil {
		return Opened{}, ErrIntakeOpen
	}
	raw := make([]byte, IDSize+CodeLength)
	defer clear(raw)
	if _, err := io.ReadFull(b.o.Rand, raw); err != nil {
		return Opened{}, err
	}
	code := make([]byte, CodeLength)
	for i, c := range raw[IDSize:] {
		// 256 is a multiple of 32, so each character is uniform: 5 bits each.
		code[i] = CodeAlphabet[c&31]
	}
	b.cur = &intake{
		id:        slices.Clone(raw[:IDSize]),
		code:      string(code),
		publicKey: slices.Clone(publicKey),
		expiresAt: b.o.Now().Round(0).Add(TTL),
		state:     Open,
	}
	return Opened{ID: slices.Clone(b.cur.id), Code: b.cur.code, ExpiresAt: b.cur.expiresAt}, nil
}

// Cancel closes the intake id names (intake.cancel).
func (b *Box) Cancel(id []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, err := b.byIDLocked(id); err != nil {
		return err
	}
	b.closeLocked("cancelled")
	return nil
}

// Close closes the intake that is not closed, if any: the vault locked, or a
// new window opened.
func (b *Box) Close(reason string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.liveLocked() != nil {
		b.closeLocked(reason)
	}
}

// Read returns the intake id names, for the vault page. Reading changes nothing.
func (b *Box) Read(id []byte) (Record, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	c, err := b.byIDLocked(id)
	if err != nil {
		return Record{}, err
	}
	r := Record{State: c.state, UploadedAt: c.uploadedAt}
	if c.upload != nil {
		u := *c.upload
		u.Enc, u.Ciphertext = slices.Clone(u.Enc), slices.Clone(u.Ciphertext)
		r.Upload = &u
	}
	return r, nil
}

// Sealable reports whether a credential.put_many may name the intake: only
// one that is uploaded, once.
func (b *Box) Sealable(id []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	c, err := b.byIDLocked(id)
	if err != nil {
		return err
	}
	return sealable(c.state)
}

func sealable(s State) error {
	switch s {
	case Uploaded:
		return nil
	case Sealed:
		return ErrSealed
	}
	return ErrNotUploaded
}

// Seal moves the uploaded intake id names to sealed with the entries and
// setup lines the result serves, after the credential.put_many naming it
// committed.
func (b *Box) Seal(id []byte, entries []SealedEntry, setup []string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	c, err := b.byIDLocked(id)
	if err != nil {
		return err
	}
	if err := sealable(c.state); err != nil {
		return err
	}
	next, err := Transition(c.state, EventSeal)
	if err != nil {
		return err
	}
	c.state, c.entries, c.setup = next, slices.Clone(entries), slices.Clone(setup)
	return nil
}

// Key returns the intake id and the page's public key for code.
func (b *Box) Key(code string) (Key, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	c, err := b.byCodeLocked(code)
	if err != nil {
		return Key{}, err
	}
	return Key{ID: slices.Clone(c.id), PublicKey: slices.Clone(c.publicKey)}, nil
}

// Upload takes the first upload for code. The Box cannot open it and does not
// try; it checks only that enc is a P-256 point and the ciphertext's size.
func (b *Box) Upload(code string, u Upload) error {
	if err := CheckPoint(u.Enc); err != nil {
		return err
	}
	if len(u.Ciphertext) < MinCiphertextBytes || len(u.Ciphertext) > MaxCiphertextBytes {
		return ErrCiphertextSize
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	c, err := b.byCodeLocked(code)
	if err != nil {
		return err
	}
	if c.state != Open {
		return ErrAlreadyUploaded
	}
	next, err := Transition(c.state, EventUpload)
	if err != nil {
		return err
	}
	u.Enc, u.Ciphertext = bytes.Clone(u.Enc), bytes.Clone(u.Ciphertext)
	c.state, c.upload, c.uploadedAt = next, &u, b.o.Now().Round(0)
	return nil
}

// Result returns the state for code and, once sealed, what the seal stored.
// Reading it changes nothing, so a result lost in transit can be read again.
func (b *Box) Result(code string) (Result, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	c, err := b.byCodeLocked(code)
	if err != nil {
		return Result{}, err
	}
	return Result{State: c.state, Entries: slices.Clone(c.entries), Setup: slices.Clone(c.setup)}, nil
}
