// Package sshkey holds the SSH user keys scro signs with and the host key
// signatures it checks. It reads and writes the SSH wire format (RFC 4251,
// RFC 4253), the OpenSSH private key file, and the signature formats of each
// supported algorithm with the standard library alone.
package sshkey

import (
	"encoding/binary"
	"errors"
	"math/big"
)

// MaxFieldBytes bounds one length-prefixed field. The largest field scro
// reads is a composite post-quantum signature of 2484 bytes.
const MaxFieldBytes = 64 << 10

// ErrTruncated means a length-prefixed message ended early or a length is
// longer than the message.
var ErrTruncated = errors.New("ssh message is truncated")

// ErrTrailing means bytes follow the last field of a message.
var ErrTrailing = errors.New("ssh message has trailing bytes")

// Reader takes RFC 4251 fields off the front of a message. The first error
// sticks, so a caller reads every field and then checks Done.
type Reader struct {
	rest []byte
	err  error
}

// NewReader reads fields from b. Fields alias b.
func NewReader(b []byte) *Reader { return &Reader{rest: b} }

// Byte reads one byte.
func (r *Reader) Byte() byte {
	if r.err != nil {
		return 0
	}
	if len(r.rest) < 1 {
		r.err = ErrTruncated
		return 0
	}
	b := r.rest[0]
	r.rest = r.rest[1:]
	return b
}

// Bool reads a boolean and refuses any encoding but 0 and 1.
func (r *Reader) Bool() bool {
	switch r.Byte() {
	case 0:
		return false
	case 1:
		return true
	}
	if r.err == nil {
		r.err = errors.New("ssh boolean is neither 0 nor 1")
	}
	return false
}

// Uint32 reads a big-endian uint32.
func (r *Reader) Uint32() uint32 {
	if r.err != nil {
		return 0
	}
	if len(r.rest) < 4 {
		r.err = ErrTruncated
		return 0
	}
	n := binary.BigEndian.Uint32(r.rest)
	r.rest = r.rest[4:]
	return n
}

// String reads a length-prefixed string.
func (r *Reader) String() []byte {
	n := r.Uint32()
	if r.err != nil {
		return nil
	}
	if n > MaxFieldBytes || int(n) > len(r.rest) {
		r.err = ErrTruncated
		return nil
	}
	s := r.rest[:n:n]
	r.rest = r.rest[n:]
	return s
}

// Mpint reads a positive multiple-precision integer in its shortest form.
func (r *Reader) Mpint() *big.Int {
	b := r.String()
	if r.err != nil {
		return new(big.Int)
	}
	if len(b) == 0 || b[0]&0x80 != 0 || (b[0] == 0 && (len(b) == 1 || b[1]&0x80 == 0)) {
		r.err = errors.New("ssh integer is not positive or not in its shortest form")
		return new(big.Int)
	}
	return new(big.Int).SetBytes(b)
}

// Err returns the first error any read met.
func (r *Reader) Err() error { return r.err }

// Len returns how many bytes are left.
func (r *Reader) Len() int { return len(r.rest) }

// Done returns the first error, or ErrTrailing when bytes are left.
func (r *Reader) Done() error {
	if r.err != nil {
		return r.err
	}
	if len(r.rest) > 0 {
		return ErrTrailing
	}
	return nil
}

// AppendString appends s with its length prefix.
func AppendString[T ~[]byte | ~string](dst []byte, s T) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(s)))
	return append(dst, s...)
}

// AppendMpint appends a positive integer as an mpint.
func AppendMpint(dst []byte, n *big.Int) []byte {
	b := n.Bytes()
	if len(b) > 0 && b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return AppendString(dst, b)
}
