// Package wsframetest writes and reads RFC 6455 frames for tests: masked
// client frames and unmasked server frames. Its reader is written apart from
// internal/wsframe, so a test does not grade the Pump by its own parser.
// Tests only: make check fails if cmd/scro-proxy depends on internal/testing
// (D21).
package wsframetest

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/dsfaccini/scro/proxy/internal/wsframe"
)

// Frame is one frame, with its payload unmasked.
type Frame struct {
	Fin bool
	// RSV holds the three RSV bits in its low bits.
	RSV     byte
	Op      wsframe.Opcode
	Masked  bool
	Payload []byte
}

// maskKey is the masking key of every masked frame Encode writes.
var maskKey = [4]byte{0x37, 0xfa, 0x21, 0x3d}

// maxRead is the largest payload ReadFrame accepts.
const maxRead = 64 << 20

// Encode returns f on the wire, its length in the shortest form. Op is
// written as given, so an unknown opcode can be encoded.
func Encode(f Frame) []byte {
	b0 := f.RSV<<4&0x70 | byte(f.Op)&0x0F
	if f.Fin {
		b0 |= 0x80
	}
	out := []byte{b0, 0}
	switch n := len(f.Payload); {
	case n <= 125:
		out[1] = byte(n)
	case n <= 0xFFFF:
		out[1] = 126
		out = binary.BigEndian.AppendUint16(out, uint16(n))
	default:
		out[1] = 127
		out = binary.BigEndian.AppendUint64(out, uint64(n))
	}
	if !f.Masked {
		return append(out, f.Payload...)
	}
	out[1] |= 0x80
	out = append(out, maskKey[:]...)
	for i, c := range f.Payload {
		out = append(out, c^maskKey[i%4])
	}
	return out
}

// EncodeMessage returns one data message on the wire as frames of at most
// size payload bytes, or as one frame when size is 0.
func EncodeMessage(op wsframe.Opcode, payload []byte, size int, masked bool) []byte {
	if size <= 0 || len(payload) <= size {
		return Encode(Frame{Fin: true, Op: op, Masked: masked, Payload: payload})
	}
	var out []byte
	for i := 0; i < len(payload); i += size {
		end := min(i+size, len(payload))
		out = append(out, Encode(Frame{Fin: end == len(payload), Op: op, Masked: masked, Payload: payload[i:end]})...)
		op = wsframe.OpContinuation
	}
	return out
}

// ReadFrame reads one frame from r and unmasks its payload. It returns io.EOF
// only when r ends before the frame's first byte.
func ReadFrame(r io.Reader) (Frame, error) {
	var h [8]byte
	if _, err := io.ReadFull(r, h[:2]); err != nil {
		return Frame{}, err
	}
	f := Frame{Fin: h[0]&0x80 != 0, RSV: h[0] >> 4 & 7, Op: wsframe.Opcode(h[0] & 0x0F), Masked: h[1]&0x80 != 0}
	n := uint64(h[1] & 0x7F)
	switch n {
	case 126:
		if _, err := io.ReadFull(r, h[:2]); err != nil {
			return Frame{}, unexpected(err)
		}
		n = uint64(binary.BigEndian.Uint16(h[:2]))
	case 127:
		if _, err := io.ReadFull(r, h[:8]); err != nil {
			return Frame{}, unexpected(err)
		}
		n = binary.BigEndian.Uint64(h[:8])
	}
	if n > maxRead {
		return Frame{}, fmt.Errorf("wsframetest: a payload of %d bytes", n)
	}
	var key [4]byte
	if f.Masked {
		if _, err := io.ReadFull(r, key[:]); err != nil {
			return Frame{}, unexpected(err)
		}
	}
	f.Payload = make([]byte, n)
	if _, err := io.ReadFull(r, f.Payload); err != nil {
		return Frame{}, unexpected(err)
	}
	if f.Masked {
		for i := range f.Payload {
			f.Payload[i] ^= key[i%4]
		}
	}
	return f, nil
}

func unexpected(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// Message is a whole data message or one control frame, with the frames it
// came in.
type Message struct {
	Op      wsframe.Opcode
	Payload []byte
	Frames  []Frame
}

// Reader reads frames and puts data messages back together.
type Reader struct {
	r      io.Reader
	masked bool
	open   *Message
}

// NewReader returns a Reader of r. masked says whether every frame must be
// masked: true for what a client sends, false for what a server sends.
func NewReader(r io.Reader, masked bool) *Reader { return &Reader{r: r, masked: masked} }

// Next returns the next whole data message or control frame, in the order
// each completes. It refuses a frame masked otherwise than NewReader asked, a
// set RSV bit, an unknown opcode, a control frame over 125 bytes or without
// FIN, a continuation with no message open, and a data frame while a message
// is open. It returns io.EOF when r ends between messages.
func (r *Reader) Next() (Message, error) {
	for {
		f, err := ReadFrame(r.r)
		if err != nil {
			if errors.Is(err, io.EOF) && r.open != nil {
				err = io.ErrUnexpectedEOF
			}
			return Message{}, err
		}
		if err := r.check(f); err != nil {
			return Message{}, err
		}
		if f.Op.Control() {
			return Message{Op: f.Op, Payload: f.Payload, Frames: []Frame{f}}, nil
		}
		if r.open == nil {
			r.open = &Message{Op: f.Op}
		}
		r.open.Payload = append(r.open.Payload, f.Payload...)
		r.open.Frames = append(r.open.Frames, f)
		if f.Fin {
			m := *r.open
			r.open = nil
			return m, nil
		}
	}
}

func (r *Reader) check(f Frame) error {
	switch {
	case f.Masked != r.masked:
		return fmt.Errorf("wsframetest: masked %t, want %t", f.Masked, r.masked)
	case f.RSV != 0:
		return errors.New("wsframetest: an RSV bit set")
	case f.Op != wsframe.OpContinuation && f.Op != wsframe.OpText && f.Op != wsframe.OpBinary &&
		f.Op != wsframe.OpClose && f.Op != wsframe.OpPing && f.Op != wsframe.OpPong:
		return fmt.Errorf("wsframetest: unknown opcode %#x", byte(f.Op))
	case f.Op.Control() && (!f.Fin || len(f.Payload) > 125):
		return errors.New("wsframetest: a control frame fragmented or over 125 bytes")
	case f.Op == wsframe.OpContinuation && r.open == nil:
		return errors.New("wsframetest: a continuation with no message open")
	case f.Op != wsframe.OpContinuation && !f.Op.Control() && r.open != nil:
		return errors.New("wsframetest: a data frame while a message is open")
	}
	return nil
}

// ReadAll reads messages and control frames from r until it ends.
func (r *Reader) ReadAll() ([]Message, error) {
	var out []Message
	for {
		m, err := r.Next()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		out = append(out, m)
	}
}
