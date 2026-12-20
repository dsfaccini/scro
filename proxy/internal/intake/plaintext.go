// Package intake holds the intake of docs/intake.md: its formats, the
// plaintext checks, and the one intake in memory with its lifecycle. Pure: no
// I/O and no logging.
package intake

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// Bounds of an intake plaintext (docs/intake.md §2). Field bounds count the
// UTF-8 bytes of the decoded string. MaxPlaintextBytes leaves room for
// AES-GCM's 16-byte tag in the 64 KiB upload.
const (
	MaxPlaintextBytes = 64<<10 - 16
	MaxEntries        = 64
	MaxSourceBytes    = 512
	MaxNameBytes      = 128
	MaxValueBytes     = 8 << 10
)

var (
	ErrPlaintextTooLarge = errors.New("intake plaintext exceeds 65520 bytes")
	// ErrNotStrictJSON means a plaintext or an intake body is not strict JSON
	// with exactly its members (docs/intake.md §2, §3): a duplicate key, an
	// unknown, missing or case-folded member, a wrong type, or anything the
	// canonical-action parser refuses.
	ErrNotStrictJSON    = errors.New("not strict JSON with exactly its members")
	ErrEntryCount       = errors.New("intake plaintext must carry 1 to 64 entries")
	ErrIndex            = errors.New("intake entry index must equal its position: 0, 1, 2, …")
	ErrEmptyField       = errors.New("intake entry source, name and value must each be at least 1 byte")
	ErrSourceTooLong    = errors.New("intake entry source exceeds 512 bytes")
	ErrNameTooLong      = errors.New("intake entry name exceeds 128 bytes")
	ErrValueTooLong     = errors.New("intake entry value exceeds 8 KiB")
	ErrControlCharacter = errors.New("intake entry source or name contains a C0 control character or DEL, or value contains NUL")
)

// Entry is one value scro import found on the agent machine.
type Entry struct {
	Index  int    `json:"index"`
	Source string `json:"source"`
	Name   string `json:"name"`
	Value  string `json:"value"`
}

type plaintext struct {
	Entries []Entry `json:"entries"`
}

// ParsePlaintext checks an opened intake plaintext against docs/intake.md §2
// and returns its entries. It refuses a plaintext over 65 520 bytes, what the
// canonical-action parser refuses (docs/formats.md), a member set other than
// exactly `entries` and, per entry, `index`, `source`, `name` and `value`, a
// count outside 1 to 64, an index other than the entry's position, an empty
// field or one over its bound, a C0 control character or DEL in `source` or
// `name`, and NUL in `value`. Two entries may share a name.
func ParsePlaintext(b []byte) ([]Entry, error) {
	if len(b) > MaxPlaintextBytes {
		return nil, ErrPlaintextTooLarge
	}
	var p plaintext
	if err := DecodeStrict(b, &p); err != nil {
		return nil, err
	}
	if len(p.Entries) < 1 || len(p.Entries) > MaxEntries {
		return nil, ErrEntryCount
	}
	for i, e := range p.Entries {
		switch {
		case e.Index != i:
			return nil, ErrIndex
		case e.Source == "" || e.Name == "" || e.Value == "":
			return nil, ErrEmptyField
		case len(e.Source) > MaxSourceBytes:
			return nil, ErrSourceTooLong
		case len(e.Name) > MaxNameBytes:
			return nil, ErrNameTooLong
		case len(e.Value) > MaxValueBytes:
			return nil, ErrValueTooLong
		case hasControl(e.Source) || hasControl(e.Name) || strings.IndexByte(e.Value, 0) >= 0:
			return nil, ErrControlCharacter
		}
	}
	return p.Entries, nil
}

// hasControl reports a C0 control character or DEL. The canonical-action
// parser has refused invalid UTF-8, and no multibyte sequence holds a byte
// below 0x80, so a byte scan finds exactly those code points.
func hasControl(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// DecodeStrict decodes b into v under the canonical-action parser's rules
// (docs/formats.md) with exactly v's members: a duplicate key, an unknown,
// missing, null or case-folded member, a wrong type and trailing data are
// ErrNotStrictJSON. The plaintext and the agent host's intake bodies use it.
func DecodeStrict(b []byte, v any) error {
	canonical, err := webauthn.CanonicalObject(b)
	if err != nil {
		return errors.Join(ErrNotStrictJSON, err)
	}
	dec := json.NewDecoder(bytes.NewReader(canonical))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return errors.Join(ErrNotStrictJSON, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return ErrNotStrictJSON
	}
	// Re-encoding must give the canonical form back, so a missing, null or
	// case-folded member is refused: the decoder accepts all three.
	again, err := json.Marshal(v)
	if err != nil {
		return err
	}
	reCanonical, err := webauthn.CanonicalObject(again)
	if err != nil || !bytes.Equal(reCanonical, canonical) {
		return ErrNotStrictJSON
	}
	return nil
}
