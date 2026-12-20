package intake

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestTransition walks every state and event: the four moves of the
// lifecycle table are legal, every other pair is refused and leaves the
// state as it was.
func TestTransition(t *testing.T) {
	legal := map[[2]uint8]State{
		{uint8(Open), uint8(EventUpload)}:    Uploaded,
		{uint8(Uploaded), uint8(EventSeal)}:  Sealed,
		{uint8(Open), uint8(EventClose)}:     Closed,
		{uint8(Uploaded), uint8(EventClose)}: Closed,
		{uint8(Sealed), uint8(EventClose)}:   Closed,
	}
	for s := Open; s <= Closed+1; s++ {
		for e := EventUpload; e <= EventClose+1; e++ {
			got, err := Transition(s, e)
			want, ok := legal[[2]uint8{uint8(s), uint8(e)}]
			switch {
			case ok && (err != nil || got != want):
				t.Errorf("%s in %s = %s, %v; want %s", e, s, got, err, want)
			case !ok && (!errors.Is(err, ErrIllegalTransition) || got != s):
				t.Errorf("%s in %s = %s, %v; want refused", e, s, got, err)
			}
		}
	}
}

type testBox struct {
	*Box
	mu       sync.Mutex
	now      time.Time
	unlocked bool
	closed   []string
}

func newTestBox(t *testing.T) *testBox {
	t.Helper()
	tb := &testBox{now: time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC), unlocked: true}
	b, err := NewBox(Options{
		Now:      func() time.Time { tb.mu.Lock(); defer tb.mu.Unlock(); return tb.now },
		Unlocked: func() bool { tb.mu.Lock(); defer tb.mu.Unlock(); return tb.unlocked },
		OnClose:  func(reason string) { tb.closed = append(tb.closed, reason) },
	})
	if err != nil {
		t.Fatal(err)
	}
	tb.Box = b
	return tb
}

func (tb *testBox) advance(d time.Duration) {
	tb.mu.Lock()
	tb.now = tb.now.Add(d)
	tb.mu.Unlock()
}

func (tb *testBox) setUnlocked(v bool) {
	tb.mu.Lock()
	tb.unlocked = v
	tb.mu.Unlock()
}

func point(t *testing.T) []byte {
	t.Helper()
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey().Bytes()
}

func upload(t *testing.T) Upload {
	t.Helper()
	return Upload{AgentID: "laptop-claude", AgentAddr: "203.0.113.7", Enc: point(t), Ciphertext: bytes.Repeat([]byte{7}, 100)}
}

func mustOpen(t *testing.T, tb *testBox) Opened {
	t.Helper()
	o, err := tb.Open(point(t))
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func TestOpenAnswer(t *testing.T) {
	tb := newTestBox(t)
	pk := point(t)
	o, err := tb.Open(pk)
	if err != nil {
		t.Fatal(err)
	}
	if len(o.ID) != IDSize || len(o.Code) != CodeLength || !o.ExpiresAt.Equal(tb.now.Add(10*time.Minute)) {
		t.Fatalf("opened = %+v", o)
	}
	for _, c := range o.Code {
		if !strings.ContainsRune(CodeAlphabet, c) {
			t.Fatalf("code %q holds %q, not Crockford base32", o.Code, c)
		}
	}
	k, err := tb.Key(o.Code)
	if err != nil || !bytes.Equal(k.ID, o.ID) || !bytes.Equal(k.PublicKey, pk) {
		t.Fatalf("key = %+v, %v", k, err)
	}
	r, err := tb.Read(o.ID)
	if err != nil || r.State != Open || r.Upload != nil {
		t.Fatalf("read = %+v, %v", r, err)
	}
	// A second intake.open while one is not closed: 409 intake_open.
	if _, err := tb.Open(point(t)); !errors.Is(err, ErrIntakeOpen) {
		t.Fatalf("second open: %v", err)
	}
	for _, bad := range [][]byte{nil, pk[:64], append([]byte{0x02}, pk[1:]...), append(bytes.Clone(pk[:64]), pk[64]^1)} {
		if _, err := newTestBox(t).Open(bad); !errors.Is(err, ErrPoint) {
			t.Errorf("open with %x: %v, want ErrPoint", bad, err)
		}
	}
}

func TestOpenNeedsUnlocked(t *testing.T) {
	tb := newTestBox(t)
	tb.setUnlocked(false)
	if _, err := tb.Open(point(t)); !errors.Is(err, ErrLocked) {
		t.Fatalf("open while locked: %v", err)
	}
}

// Crockford's canonical form: upper case, spaces and hyphens dropped, I and L
// read as 1, O as 0.
func TestCanonicalCode(t *testing.T) {
	for in, want := range map[string]string{
		"abcde-fghij":   "ABCDEFGH1J",
		"ABCDE FGHIJ":   "ABCDEFGH1J",
		"o0il1":         "00111",
		" 0O-lL-iI ":    "001111",
		"ÄBC":           "ÄBC",
		"ABCDEFGHJK\n":  "ABCDEFGHJK\n",
		"":              "",
		"z-z-z z z zzz": "ZZZZZZZZ",
	} {
		if got := CanonicalCode(in); got != want {
			t.Errorf("CanonicalCode(%q) = %q, want %q", in, got, want)
		}
	}
	tb := newTestBox(t)
	o := mustOpen(t, tb)
	typed := strings.ToLower(o.Code[:5]) + " - " + o.Code[5:]
	typed = strings.NewReplacer("1", "l", "0", "O").Replace(typed)
	if _, err := tb.Key(typed); err != nil {
		t.Fatalf("the code as a person types it: %v", err)
	}
}

// Five wrong codes in all close the intake; a wrong code of any route counts,
// and so does the code of a closed intake. The right code then gets the same
// answer as a wrong one.
func TestFiveWrongCodes(t *testing.T) {
	tb := newTestBox(t)
	o := mustOpen(t, tb)
	wrong := "0000000000"
	if o.Code == wrong {
		wrong = "1111111111"
	}
	calls := []func() error{
		func() error { _, err := tb.Key(wrong); return err },
		func() error { return tb.Upload(wrong, upload(t)) },
		func() error { _, err := tb.Result(wrong); return err },
		func() error { _, err := tb.Key(""); return err },
	}
	for i, call := range calls {
		if err := call(); !errors.Is(err, ErrWrongCode) {
			t.Fatalf("wrong code %d: %v", i+1, err)
		}
	}
	if _, err := tb.Key(o.Code); err != nil {
		t.Fatalf("after four wrong codes the intake is still open: %v", err)
	}
	if _, err := tb.Result("not a code at all"); !errors.Is(err, ErrWrongCode) {
		t.Fatal(err)
	}
	if _, err := tb.Key(o.Code); !errors.Is(err, ErrWrongCode) {
		t.Fatalf("after the fifth wrong code: %v, want closed", err)
	}
	if _, err := tb.Read(o.ID); !errors.Is(err, ErrNoIntake) {
		t.Fatalf("read after close: %v", err)
	}
	if strings.Join(tb.closed, ",") != "five wrong codes" {
		t.Fatalf("closed for %v", tb.closed)
	}
	// With no intake open, a code counts toward nothing and a new intake opens.
	if _, err := tb.Key(wrong); !errors.Is(err, ErrWrongCode) {
		t.Fatal(err)
	}
	if _, err := tb.Open(point(t)); err != nil {
		t.Fatal(err)
	}
}

func TestUploadAndResult(t *testing.T) {
	tb := newTestBox(t)
	o := mustOpen(t, tb)
	if r, err := tb.Result(o.Code); err != nil || r.State != Open || len(r.Entries) != 0 || len(r.Setup) != 0 {
		t.Fatalf("result while open = %+v, %v", r, err)
	}
	u := upload(t)
	tb.advance(time.Minute)
	if err := tb.Upload(o.Code, u); err != nil {
		t.Fatal(err)
	}
	// The second upload: 409 already_uploaded, and the first stays.
	other := upload(t)
	other.AgentID = "other"
	if err := tb.Upload(o.Code, other); !errors.Is(err, ErrAlreadyUploaded) {
		t.Fatalf("second upload: %v", err)
	}
	r, err := tb.Read(o.ID)
	if err != nil || r.State != Uploaded || r.Upload == nil || r.Upload.AgentID != "laptop-claude" || r.Upload.AgentAddr != "203.0.113.7" ||
		!bytes.Equal(r.Upload.Enc, u.Enc) || !bytes.Equal(r.Upload.Ciphertext, u.Ciphertext) || !r.UploadedAt.Equal(tb.now) {
		t.Fatalf("read = %+v, %v", r, err)
	}
	r.Upload.Ciphertext[0] ^= 1
	if again, _ := tb.Read(o.ID); !bytes.Equal(again.Upload.Ciphertext, u.Ciphertext) {
		t.Fatal("Read hands out the box's own slice")
	}
	if res, err := tb.Result(o.Code); err != nil || res.State != Uploaded || len(res.Entries) != 0 {
		t.Fatalf("result while uploaded = %+v, %v", res, err)
	}
	// The key route still answers: the CLI may retry it.
	if _, err := tb.Key(o.Code); err != nil {
		t.Fatal(err)
	}
}

func TestUploadBounds(t *testing.T) {
	tb := newTestBox(t)
	o := mustOpen(t, tb)
	for name, u := range map[string]Upload{
		"enc 64 bytes":        {Enc: point(t)[:64], Ciphertext: make([]byte, 100)},
		"enc off the curve":   {Enc: append([]byte{4}, bytes.Repeat([]byte{1}, 64)...), Ciphertext: make([]byte, 100)},
		"ciphertext 16 bytes": {Enc: point(t), Ciphertext: make([]byte, 16)},
		"ciphertext 64 KiB+1": {Enc: point(t), Ciphertext: make([]byte, MaxCiphertextBytes+1)},
	} {
		if err := tb.Upload(o.Code, u); !errors.Is(err, ErrPoint) && !errors.Is(err, ErrCiphertextSize) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A malformed upload counts no wrong code and leaves the intake open.
	if err := tb.Upload(o.Code, Upload{Enc: point(t), Ciphertext: make([]byte, MaxCiphertextBytes)}); err != nil {
		t.Fatalf("a 64 KiB ciphertext: %v", err)
	}
}

func TestSeal(t *testing.T) {
	tb := newTestBox(t)
	o := mustOpen(t, tb)
	entries := []SealedEntry{{Index: 0, CredentialID: "openai", EnvName: "OPENAI_API_KEY", Placeholder: "scro"}}
	setup := []string{"export OPENAI_API_KEY=scro"}
	if err := tb.Sealable(o.ID); !errors.Is(err, ErrNotUploaded) {
		t.Fatalf("sealable while open: %v", err)
	}
	if err := tb.Seal(o.ID, entries, setup); !errors.Is(err, ErrNotUploaded) {
		t.Fatalf("seal while open: %v", err)
	}
	if err := tb.Upload(o.Code, upload(t)); err != nil {
		t.Fatal(err)
	}
	if err := tb.Sealable(o.ID); err != nil {
		t.Fatal(err)
	}
	if err := tb.Sealable(append(bytes.Clone(o.ID[:15]), o.ID[15]^1)); !errors.Is(err, ErrNoIntake) {
		t.Fatalf("sealable with another id: %v", err)
	}
	if err := tb.Seal(o.ID, entries, setup); err != nil {
		t.Fatal(err)
	}
	// One seal per intake.
	if err := tb.Seal(o.ID, entries, setup); !errors.Is(err, ErrSealed) {
		t.Fatalf("second seal: %v", err)
	}
	if err := tb.Sealable(o.ID); !errors.Is(err, ErrSealed) {
		t.Fatalf("sealable once sealed: %v", err)
	}
	// Sealed stays readable, and reading changes nothing.
	for range 3 {
		r, err := tb.Result(o.Code)
		if err != nil || r.State != Sealed || len(r.Entries) != 1 || r.Entries[0] != entries[0] || strings.Join(r.Setup, "\n") != setup[0] {
			t.Fatalf("sealed result = %+v, %v", r, err)
		}
	}
	if r, err := tb.Read(o.ID); err != nil || r.State != Sealed || r.Upload == nil {
		t.Fatalf("sealed read = %+v, %v", r, err)
	}
	if err := tb.Upload(o.Code, upload(t)); !errors.Is(err, ErrAlreadyUploaded) {
		t.Fatalf("upload once sealed: %v", err)
	}
	// Cancel closes a sealed intake too.
	if err := tb.Cancel(o.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := tb.Result(o.Code); !errors.Is(err, ErrWrongCode) {
		t.Fatalf("result after cancel: %v", err)
	}
}

// An intake closes 10 minutes after open, at intake.cancel, when the vault
// locks, and on Close; a closed intake answers no id and no code.
func TestClose(t *testing.T) {
	for _, tt := range []struct {
		name, reason string
		close        func(*testBox, Opened)
	}{
		{"expiry", "expired", func(tb *testBox, _ Opened) { tb.advance(10 * time.Minute) }},
		{"cancel", "cancelled", func(tb *testBox, o Opened) {
			if err := tb.Cancel(o.ID); err != nil {
				panic(err)
			}
		}},
		{"lock", "vault locked", func(tb *testBox, _ Opened) { tb.setUnlocked(false) }},
		{"lock and unlock", "vault locked", func(tb *testBox, _ Opened) { tb.Close("vault locked") }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tb := newTestBox(t)
			o := mustOpen(t, tb)
			if err := tb.Upload(o.Code, upload(t)); err != nil {
				t.Fatal(err)
			}
			tb.advance(10*time.Minute - time.Second)
			if _, err := tb.Read(o.ID); err != nil {
				t.Fatalf("read just before expiry: %v", err)
			}
			tt.close(tb, o)
			if _, err := tb.Read(o.ID); !errors.Is(err, ErrNoIntake) {
				t.Fatalf("read: %v", err)
			}
			if err := tb.Cancel(o.ID); !errors.Is(err, ErrNoIntake) {
				t.Fatalf("cancel a closed intake: %v", err)
			}
			if err := tb.Sealable(o.ID); !errors.Is(err, ErrNoIntake) {
				t.Fatalf("sealable: %v", err)
			}
			tb.setUnlocked(true)
			if _, err := tb.Result(o.Code); !errors.Is(err, ErrWrongCode) {
				t.Fatalf("result: %v", err)
			}
			if len(tb.closed) != 1 || tb.closed[0] != tt.reason {
				t.Fatalf("closed for %v, want [%s]", tb.closed, tt.reason)
			}
			if _, err := tb.Open(point(t)); err != nil {
				t.Fatalf("open after close: %v", err)
			}
		})
	}
}

func TestNewBoxNeedsUnlocked(t *testing.T) {
	if _, err := NewBox(Options{}); err == nil {
		t.Fatal("NewBox without Unlocked")
	}
}
