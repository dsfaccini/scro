package redact

import (
	"bytes"
	"io"
)

const (
	streamBufSize            = 32 << 10
	maxConsecutiveEmptyReads = 100
)

// Reader wraps an io.Reader and streams data with every leftmost-longest match
// replaced by the Redactor's replacement. It holds back only the trailing bytes
// that could begin a match split across reads: at most MaxPatternLen-1 bytes,
// and when LineSafe is true, only those after the last '\n'.
//
// Holdback depends only on compiled pattern lengths and newline positions
// (never on prefix-match state against incoming bytes), so the size and timing
// of emitted chunks cannot probe for secret prefixes.
type Reader struct {
	red     *Redactor
	r       io.Reader
	keep    int
	buf     []byte
	carry   []byte
	work    []byte
	scratch []byte
	out     []byte
	err     error
}

// NewReader returns a streaming Reader backed by r. Its internal buffers are
// reused across Reset calls so a single Reader can serve every message of a
// long-lived socket with near-zero steady-state allocations.
func (r *Redactor) NewReader(src io.Reader) *Reader {
	keep := 0
	if !r.Empty() && r.maxLen > 1 {
		keep = r.maxLen - 1
	}
	var buf []byte
	if !r.Empty() {
		buf = make([]byte, streamBufSize)
	}
	return &Reader{
		red:  r,
		r:    src,
		keep: keep,
		buf:  buf,
	}
}

// Reset rebinds the Reader to src while retaining its allocated buffers,
// deterministically zeroing their full capacities, and discarding any prior
// carry or error state.
func (rd *Reader) Reset(src io.Reader) {
	rd.r = src
	clear(rd.carry[:cap(rd.carry)])
	clear(rd.work[:cap(rd.work)])
	clear(rd.scratch[:cap(rd.scratch)])
	rd.carry = rd.carry[:0]
	rd.work = rd.work[:0]
	rd.scratch = rd.scratch[:0]
	rd.out = nil
	rd.err = nil
}

// Clear deterministically zeroes all internal buffers of rd and releases its
// references. Safe on a nil or already-cleared Reader.
func (rd *Reader) Clear() {
	if rd == nil {
		return
	}
	clear(rd.buf[:cap(rd.buf)])
	clear(rd.carry[:cap(rd.carry)])
	clear(rd.work[:cap(rd.work)])
	clear(rd.scratch[:cap(rd.scratch)])
	rd.buf = nil
	rd.carry = nil
	rd.work = nil
	rd.scratch = nil
	rd.out = nil
	rd.err = nil
	rd.r = nil
}

func (rd *Reader) clearScratchBuffers() {
	clear(rd.carry[:cap(rd.carry)])
	clear(rd.work[:cap(rd.work)])
	clear(rd.scratch[:cap(rd.scratch)])
	rd.carry = rd.carry[:0]
	rd.work = rd.work[:0]
	rd.scratch = rd.scratch[:0]
}

// holdBack returns how many trailing bytes of data must remain buffered until
// more input or EOF arrives.
func (rd *Reader) holdBack(data []byte) int {
	h := min(rd.keep, len(data))
	if rd.red.LineSafe() {
		if nl := bytes.LastIndexByte(data, '\n'); nl >= 0 {
			if after := len(data) - 1 - nl; after < h {
				h = after
			}
		}
	}
	return h
}

func (rd *Reader) Read(p []byte) (int, error) {
	if rd.red.Empty() {
		if rd.err != nil {
			return 0, rd.err
		}
		n, err := rd.r.Read(p)
		if err != nil {
			rd.err = err
		}
		return n, err
	}
	for len(rd.out) == 0 {
		if rd.err != nil {
			return 0, rd.err
		}
		var n int
		var err error
		for empty := 0; ; {
			n, err = rd.r.Read(rd.buf)
			if n > 0 || err != nil {
				break
			}
			empty++
			if empty >= maxConsecutiveEmptyReads {
				// Fail closed on stalled upstream readers.
				clear(rd.buf[:cap(rd.buf)])
				rd.clearScratchBuffers()
				rd.out = nil
				rd.err = io.ErrNoProgress
				return 0, io.ErrNoProgress
			}
		}
		if err != nil && err != io.EOF {
			// Fail closed: discard held carry and any unscrubbed tail bytes on
			// non-EOF read errors so partial secrets are never released.
			clear(rd.buf[:n])
			rd.clearScratchBuffers()
			rd.out = nil
			rd.err = err
			return 0, err
		}
		rd.work = append(append(rd.work[:0], rd.carry...), rd.buf[:n]...)
		clear(rd.buf[:n])
		clear(rd.carry[:cap(rd.carry)])
		rd.carry = rd.carry[:0]
		if err == io.EOF {
			cut := len(rd.work)
			out, matched, _ := rd.red.redactPrefix(rd.work, cut, rd.scratch[:0])
			if matched {
				rd.scratch = out
			}
			rd.out = out
			rd.err = io.EOF
			break
		}
		cut := len(rd.work) - rd.holdBack(rd.work)
		out, matched, nextCarry := rd.red.redactPrefix(rd.work, cut, rd.scratch[:0])
		if matched {
			rd.scratch = out
		}
		rd.out = out
		rd.carry = append(rd.carry[:0], rd.work[nextCarry:]...)
	}
	n := copy(p, rd.out)
	rd.out = rd.out[n:]
	if len(rd.out) == 0 && rd.err != nil {
		rd.clearScratchBuffers()
		return n, rd.err
	}
	return n, nil
}
