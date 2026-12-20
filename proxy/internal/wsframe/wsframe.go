// Package wsframe carries the upstream-to-client half of a carried socket as
// RFC 6455 frames, and writes the proxy process's own close frame
// (docs/design/websocket.md §5). Pure: it reads and writes only the readers
// and writers it is given.
//
// A Pump reads the server's frames from its source. It refuses, with a
// *ProtocolError, a masked frame, a set RSV bit, an unknown opcode, a control
// frame over 125 bytes or without FIN, a close frame with a 1-byte payload, a
// continuation with no message open, a data frame while a message is open,
// and a 64-bit length with its top bit set. Each data message, from its first
// frame to its FIN frame, is one stream through one Scrub reader, which reads
// io.EOF at the message's end. The scrubbed bytes go out as frames of at most
// MaxPayload bytes: the first with the message's opcode, the rest
// continuations, FIN on the last. A control frame goes out as it arrives, also
// between the frames of a message, with its payload scrubbed whole, by
// ScrubControl when set and else through Scrub, and cut to 125 bytes. The
// Pump holds one MaxPayload chunk and never a whole message.
//
// A Writer writes unmasked frames, each whole under one mutex, so the proxy
// process's own close frame never lands inside a frame the Pump writes.
package wsframe

import (
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"
)

// Opcode is a frame's opcode (RFC 6455 §5.2).
type Opcode byte

const (
	OpContinuation Opcode = 0x0
	OpText         Opcode = 0x1
	OpBinary       Opcode = 0x2
	OpClose        Opcode = 0x8
	OpPing         Opcode = 0x9
	OpPong         Opcode = 0xA
)

// Control reports whether o is a control opcode, known or not.
func (o Opcode) Control() bool { return o&0x8 != 0 }

func (o Opcode) known() bool {
	switch o {
	case OpContinuation, OpText, OpBinary, OpClose, OpPing, OpPong:
		return true
	}
	return false
}

// Close codes the proxy process sends or reports (RFC 6455 §7.4.1).
const (
	CloseGoingAway     uint16 = 1001
	CloseProtocolError uint16 = 1002
	// CloseNoStatus is what Pump.Run reports for a close frame without a
	// code. It is never sent.
	CloseNoStatus        uint16 = 1005
	ClosePolicyViolation uint16 = 1008
)

// MaxPayload is the most payload a data frame the Pump writes carries.
const MaxPayload = 32 << 10

const (
	maxControl = 125
	maxReason  = maxControl - 2
	acceptGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
)

// AcceptKey returns the Sec-WebSocket-Accept value that answers key
// (RFC 6455 §4.2.2).
func AcceptKey(key string) string {
	sum := sha1.Sum([]byte(key + acceptGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// ValidKey reports whether key is a Sec-WebSocket-Key: the padded base64 of 16
// bytes (RFC 6455 §4.1).
func ValidKey(key string) bool {
	if len(key) != 24 || strings.ContainsAny(key, "\r\n") {
		return false
	}
	b, err := base64.StdEncoding.DecodeString(key)
	return err == nil && len(b) == 16
}

// ProtocolError is a source frame the Pump refuses. The caller closes the
// socket with CloseProtocolError.
type ProtocolError struct {
	Reason string
}

func (e *ProtocolError) Error() string { return "wsframe: protocol error: " + e.Reason }

func protocolError(reason string) error { return &ProtocolError{Reason: reason} }

// WriteError is a failed write to the client.
type WriteError struct {
	Err error
}

func (e *WriteError) Error() string { return "wsframe: write: " + e.Err.Error() }

func (e *WriteError) Unwrap() error { return e.Err }

// Writer writes unmasked frames. Each frame goes out whole under one mutex,
// so concurrent callers never interleave. After a write fails, every later
// call returns that *WriteError: a frame cut short leaves the stream unframed.
type Writer struct {
	w       io.Writer
	written atomic.Int64
	mu      sync.Mutex
	err     error
	hdr     [10]byte
}

// NewWriter returns a Writer that writes frames to w.
func NewWriter(w io.Writer) *Writer { return &Writer{w: w} }

// BytesWritten returns the bytes written so far, frame headers included. It
// is safe to call while another goroutine writes.
func (w *Writer) BytesWritten() int64 { return w.written.Load() }

// WriteFrame writes one frame. A control frame needs fin and at most 125
// bytes of payload.
func (w *Writer) WriteFrame(fin bool, op Opcode, payload []byte) error {
	if !op.known() {
		return fmt.Errorf("wsframe: unknown opcode %#x", byte(op))
	}
	if op.Control() && (!fin || len(payload) > maxControl) {
		return errors.New("wsframe: a control frame needs FIN and at most 125 bytes")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.err != nil {
		return w.err
	}
	h := w.hdr[:2]
	h[0] = byte(op)
	if fin {
		h[0] |= 0x80
	}
	switch n := len(payload); {
	case n <= 125:
		h[1] = byte(n)
	case n <= 0xFFFF:
		h[1] = 126
		h = binary.BigEndian.AppendUint16(h, uint16(n))
	default:
		h[1] = 127
		h = binary.BigEndian.AppendUint64(h, uint64(n))
	}
	if err := w.write(h); err != nil {
		return err
	}
	return w.write(payload)
}

// WriteClose writes a close frame with code and reason, the reason cut to 123
// bytes on a UTF-8 boundary.
func (w *Writer) WriteClose(code uint16, reason string) error {
	var p [maxControl]byte
	binary.BigEndian.PutUint16(p[:], code)
	n := 2 + copy(p[2:], cutUTF8(reason, maxReason))
	return w.WriteFrame(true, OpClose, p[:n])
}

func (w *Writer) write(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	n, err := w.w.Write(b)
	w.written.Add(int64(n))
	if err != nil {
		w.err = &WriteError{Err: err}
		return w.err
	}
	return nil
}

// cutUTF8 returns s cut to at most n bytes, on a rune boundary when one is
// within the last 3 bytes.
func cutUTF8[T string | []byte](s T, n int) T {
	if len(s) <= n {
		return s
	}
	for i := n; i > n-utf8.UTFMax && i > 0; i-- {
		if utf8.RuneStart(s[i]) {
			return s[:i]
		}
	}
	return s[:n]
}

// Pump carries one socket's frames from its source to the client. Its
// counters are safe to read while Run runs.
type Pump struct {
	// Scrub wraps the payload stream of each data message and, without
	// ScrubControl, the payload of each control frame. It may change lengths,
	// and releases what it holds when its source returns io.EOF. Run refuses
	// a nil Scrub.
	Scrub func(io.Reader) io.Reader
	// ScrubControl, when set, scrubs the payload of each control frame in
	// place of Scrub, for a scrub that is cheaper over a whole buffer. It may
	// change the length and return another slice.
	ScrubControl func([]byte) []byte
	// Activity, when set, is called after each read from the source that
	// returned bytes.
	Activity func()

	read atomic.Int64
}

// BytesRead returns the bytes read from the source so far, frame headers
// included.
func (p *Pump) BytesRead() int64 { return p.read.Load() }

// Run carries frames from src to dst. After it writes the source's close
// frame it returns that frame's code, CloseNoStatus when it has none, and a
// nil error. Otherwise it returns the error that ended it: io.EOF when the
// source ends between messages, io.ErrUnexpectedEOF when it ends inside a
// frame or a message, a *ProtocolError, a *WriteError, or the source's or the
// scrub's own error. A message cut short by an error is never written.
func (p *Pump) Run(src io.Reader, dst *Writer) (uint16, error) {
	if p.Scrub == nil {
		return 0, errors.New("wsframe: Pump.Scrub is nil")
	}
	r := &run{p: p, src: counted{r: src, p: p}, dst: dst, buf: make([]byte, MaxPayload)}
	for {
		h, err := r.header()
		if err == nil {
			switch {
			case h.op.Control():
				err = r.control(h)
			case h.op == OpContinuation:
				err = protocolError("a continuation frame with no message open")
			default:
				err = r.message(h)
			}
		}
		if r.closed {
			return r.code, nil
		}
		if err != nil {
			return 0, err
		}
	}
}

type counted struct {
	r io.Reader
	p *Pump
}

func (c counted) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	if n > 0 {
		c.p.read.Add(int64(n))
		if c.p.Activity != nil {
			c.p.Activity()
		}
	}
	return n, err
}

// errClosed ends a message read when the source's close frame arrives inside
// it.
var errClosed = errors.New("wsframe: the source sent a close frame")

type run struct {
	p      *Pump
	src    io.Reader
	dst    *Writer
	hdr    [8]byte
	ctl    [maxControl]byte
	out    [maxControl + 1]byte
	buf    []byte
	peek   [1]byte
	closed bool
	code   uint16
}

type header struct {
	fin    bool
	op     Opcode
	length uint64
}

// header reads one frame header. It returns io.EOF only when the source ends
// before the header's first byte.
func (r *run) header() (header, error) {
	b := r.hdr[:2]
	if _, err := io.ReadFull(r.src, b); err != nil {
		return header{}, err
	}
	h := header{fin: b[0]&0x80 != 0, op: Opcode(b[0] & 0x0F)}
	switch {
	case b[0]&0x70 != 0:
		return header{}, protocolError("a frame with an RSV bit set")
	case !h.op.known():
		return header{}, protocolError(fmt.Sprintf("a frame with the unknown opcode %#x", b[0]&0x0F))
	case b[1]&0x80 != 0:
		return header{}, protocolError("a masked frame from the server")
	}
	switch n := b[1] & 0x7F; n {
	case 126:
		if _, err := io.ReadFull(r.src, r.hdr[:2]); err != nil {
			return header{}, unexpected(err)
		}
		h.length = uint64(binary.BigEndian.Uint16(r.hdr[:2]))
	case 127:
		if _, err := io.ReadFull(r.src, r.hdr[:8]); err != nil {
			return header{}, unexpected(err)
		}
		h.length = binary.BigEndian.Uint64(r.hdr[:8])
		if h.length>>63 != 0 {
			return header{}, protocolError("a 64-bit length with its top bit set")
		}
	default:
		h.length = uint64(n)
	}
	if h.op.Control() && !h.fin {
		return header{}, protocolError("a fragmented control frame")
	}
	if h.op.Control() && h.length > maxControl {
		return header{}, protocolError("a control frame over 125 bytes")
	}
	return h, nil
}

func unexpected(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

// control reads a control frame's payload, scrubs it whole, cuts it to 125
// bytes and writes the frame. After a close frame it returns errClosed.
func (r *run) control(h header) error {
	payload := r.ctl[:h.length]
	if _, err := io.ReadFull(r.src, payload); err != nil {
		return unexpected(err)
	}
	if h.op == OpClose && len(payload) == 1 {
		return protocolError("a close frame with a 1-byte payload")
	}
	var out []byte
	if r.p.ScrubControl != nil {
		out = r.p.ScrubControl(payload)
	} else {
		n, err := io.ReadFull(r.p.Scrub(bytes.NewReader(payload)), r.out[:])
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return err
		}
		out = r.out[:n]
	}
	if h.op == OpClose {
		out = cutClose(out)
	} else {
		out = out[:min(len(out), maxControl)]
	}
	if err := r.dst.WriteFrame(true, h.op, out); err != nil {
		return err
	}
	if h.op != OpClose {
		return nil
	}
	r.closed, r.code = true, CloseNoStatus
	if len(out) >= 2 {
		r.code = binary.BigEndian.Uint16(out)
	}
	return errClosed
}

// cutClose cuts a close payload to 125 bytes: the 2-byte code, then the
// reason cut on a UTF-8 boundary.
func cutClose(p []byte) []byte {
	if len(p) < 2 {
		return p[:0]
	}
	return p[:2+len(cutUTF8(p[2:], maxReason))]
}

// message carries one data message whose first frame has header h. It writes
// a full chunk only once one more scrubbed byte follows it, so the FIN frame
// carries the message's last bytes, and an empty message is one empty FIN
// frame.
func (r *run) message(h header) error {
	m := &message{r: r, remaining: h.length, fin: h.fin}
	s := r.p.Scrub(m)
	op, n := h.op, 0
	for {
		k, err := io.ReadFull(s, r.buf[n:])
		n += k
		if err == nil {
			if _, err = io.ReadFull(s, r.peek[:]); err == nil {
				if err := r.dst.WriteFrame(false, op, r.buf); err != nil {
					return err
				}
				op, n = OpContinuation, 1
				r.buf[0] = r.peek[0]
				continue
			}
		}
		if err := m.end(err); err != nil {
			return err
		}
		return r.dst.WriteFrame(true, op, r.buf[:n])
	}
}

// message reads the payload of one data message across its frames, and
// writes each control frame that arrives between them. It reads io.EOF after
// the FIN frame's payload.
type message struct {
	r         *run
	remaining uint64
	fin       bool
	err       error
}

func (m *message) Read(b []byte) (int, error) {
	if m.err != nil {
		return 0, m.err
	}
	for m.remaining == 0 {
		if m.fin {
			return 0, io.EOF
		}
		if err := m.next(); err != nil {
			m.err = err
			return 0, err
		}
	}
	if uint64(len(b)) > m.remaining {
		b = b[:m.remaining]
	}
	n, err := m.r.src.Read(b)
	m.remaining -= uint64(n)
	if err == io.EOF {
		if m.remaining == 0 && m.fin {
			return n, nil
		}
		err = io.ErrUnexpectedEOF
	}
	m.err = err
	return n, err
}

// next reads frame headers until the message's next continuation, writing
// each control frame on the way.
func (m *message) next() error {
	h, err := m.r.header()
	switch {
	case err != nil:
		return unexpected(err)
	case h.op.Control():
		return m.r.control(h)
	case h.op != OpContinuation:
		return protocolError("a data frame while a message is open")
	}
	m.remaining, m.fin = h.length, h.fin
	return nil
}

// end returns nil when err, from the scrub, marks the end of the whole
// message, and otherwise the error that ended the read.
func (m *message) end(err error) error {
	switch {
	case m.err != nil:
		return m.err
	case err != io.EOF && err != io.ErrUnexpectedEOF:
		return err
	case m.remaining != 0 || !m.fin:
		return errors.New("wsframe: the scrub ended before its message")
	}
	return nil
}
