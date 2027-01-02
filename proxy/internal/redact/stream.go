package redact

import (
	"bytes"
	"io"
	"sync"
)

const (
	streamBufSize            = 32 << 10
	maxConsecutiveEmptyReads = 100
	// maxPooledReaderCap bounds retained buffer capacity in readerPool so an
	// unusually large pattern or output expansion is zeroed and dropped rather
	// than pinned in the pool.
	maxPooledReaderCap = 256 << 10
)

type readerBufs struct {
	work    []byte
	scratch []byte
}

var readerPool = sync.Pool{}

// appendZeroed appends src to dst, clearing the entire retired backing array if
// dst must be reallocated.
func appendZeroed(dst, src []byte) []byte {
	if len(src) == 0 {
		return dst
	}
	need := len(dst) + len(src)
	if need <= cap(dst) {
		return append(dst, src...)
	}
	newCap := max(cap(dst)*2, need)
	next := make([]byte, need, newCap)
	copy(next, dst)
	copy(next[len(dst):], src)
	clear(dst[:cap(dst)])
	return next
}

// resetZeroed returns dst[:0] with capacity at least need, clearing the entire
// retired backing array if a new slice is allocated.
func resetZeroed(dst []byte, need int) []byte {
	if cap(dst) >= need {
		return dst[:0]
	}
	clear(dst[:cap(dst)])
	return make([]byte, 0, need)
}

// Reader wraps an io.Reader and streams data with every leftmost-longest match
// replaced by the Redactor's replacement. It holds back only the trailing bytes
// that could begin a match split across reads: at most MaxPatternLen-1 bytes,
// and when LineSafe is true, only those after the last '\n'.
//
// Holdback depends only on compiled pattern lengths and newline positions
// (never on prefix-match state against incoming bytes), so the size and timing
// of emitted chunks cannot probe for secret prefixes.
//
// Input and held-back bytes share a single sliding window work[workStart:workEnd]
// that compacts only when remaining tail room drops below streamBufSize and
// grows geometrically when needed, keeping 1-byte chunk streaming amortized O(N).
// Owned internal buffers (work, scratch) and any retired backing array replaced
// on buffer growth are deterministically zeroed with clear.
type Reader struct {
	red       *Redactor
	r         io.Reader
	bufs      *readerBufs
	keep      int
	work      []byte
	workStart int
	workEnd   int
	scratch   []byte
	out       []byte
	err       error
}

func (rd *Reader) initialWorkCap() int {
	return max(2*rd.keep, 2*streamBufSize, rd.keep+2*streamBufSize)
}

// ensureTailRoom guarantees at least streamBufSize bytes remain between
// workEnd and cap(work). It must only be called when len(rd.out) == 0 so no
// returned slice aliases work[:workStart].
func (rd *Reader) ensureTailRoom() {
	if cap(rd.work)-rd.workEnd >= streamBufSize {
		return
	}
	active := rd.workEnd - rd.workStart
	if cap(rd.work)-active < streamBufSize {
		newCap := max(cap(rd.work)*2, rd.initialWorkCap(), active+2*streamBufSize)
		next := make([]byte, newCap)
		copy(next, rd.work[rd.workStart:rd.workEnd])
		clear(rd.work[:cap(rd.work)])
		rd.work = next
	} else {
		copy(rd.work, rd.work[rd.workStart:rd.workEnd])
		clear(rd.work[active:rd.workEnd])
	}
	rd.workStart = 0
	rd.workEnd = active
}

// NewReader returns a streaming Reader backed by r. Its internal buffers are
// reused across Reset calls so a single Reader can serve every message of a
// long-lived socket with near-zero steady-state allocations.
func (r *Redactor) NewReader(src io.Reader) *Reader {
	keep := 0
	if !r.Empty() && r.maxLen > 1 {
		keep = r.maxLen - 1
	}
	rd := &Reader{
		red:  r,
		r:    src,
		keep: keep,
	}
	if !r.Empty() {
		rd.work = make([]byte, rd.initialWorkCap())
	}
	return rd
}

// AcquireReader returns a streaming Reader backed by r, reusing zeroed buffers
// from a process-wide pool. Callers must call Release when done so internal
// buffers are deterministically zeroed and returned to the pool (and no
// reference to r or src is retained).
func (r *Redactor) AcquireReader(src io.Reader) *Reader {
	if r.Empty() {
		return &Reader{red: r, r: src}
	}
	keep := 0
	if r.maxLen > 1 {
		keep = r.maxLen - 1
	}
	b, _ := readerPool.Get().(*readerBufs)
	if b == nil {
		b = &readerBufs{}
	}
	rd := &Reader{
		red:  r,
		r:    src,
		bufs: b,
		keep: keep,
	}
	need := rd.initialWorkCap()
	if cap(b.work) < need {
		clear(b.work[:cap(b.work)])
		b.work = make([]byte, need)
	} else {
		b.work = b.work[:cap(b.work)]
	}
	b.scratch = b.scratch[:0]
	rd.work = b.work
	rd.scratch = b.scratch
	return rd
}

// Release deterministically zeroes all internal buffers of rd, drops its
// Redactor and source references, and returns reasonably sized pooled buffers
// at most once. Safe on a nil or already-released Reader.
func (rd *Reader) Release() {
	if rd == nil {
		return
	}
	clear(rd.work[:cap(rd.work)])
	clear(rd.scratch[:cap(rd.scratch)])
	b := rd.bufs
	work, scratch := rd.work, rd.scratch
	rd.bufs = nil
	rd.red = nil
	rd.r = nil
	rd.keep = 0
	rd.work = nil
	rd.workStart = 0
	rd.workEnd = 0
	rd.scratch = nil
	rd.out = nil
	rd.err = nil
	if b == nil {
		return
	}
	if cap(work) == 0 || cap(work) > maxPooledReaderCap || cap(scratch) > maxPooledReaderCap {
		b.work = nil
		b.scratch = nil
		return
	}
	b.work = work[:cap(work)]
	b.scratch = scratch[:0]
	readerPool.Put(b)
}

// Reset rebinds the Reader to src while retaining its allocated buffers,
// deterministically zeroing their full capacities, and discarding any prior
// carry or error state.
func (rd *Reader) Reset(src io.Reader) {
	rd.r = src
	rd.clearScratchBuffers()
	rd.out = nil
	rd.err = nil
}

// Clear deterministically zeroes all internal buffers of rd and releases its
// references. Safe on a nil or already-cleared Reader.
func (rd *Reader) Clear() {
	if rd == nil {
		return
	}
	clear(rd.work[:cap(rd.work)])
	clear(rd.scratch[:cap(rd.scratch)])
	if b := rd.bufs; b != nil {
		b.work = nil
		b.scratch = nil
		rd.bufs = nil
	}
	rd.work = nil
	rd.workStart = 0
	rd.workEnd = 0
	rd.scratch = nil
	rd.out = nil
	rd.err = nil
	rd.r = nil
}

func (rd *Reader) clearScratchBuffers() {
	clear(rd.work[:cap(rd.work)])
	clear(rd.scratch[:cap(rd.scratch)])
	rd.workStart = 0
	rd.workEnd = 0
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
		rd.ensureTailRoom()
		var n int
		var err error
		for empty := 0; ; {
			n, err = rd.r.Read(rd.work[rd.workEnd : rd.workEnd+streamBufSize])
			if n > 0 || err != nil {
				break
			}
			empty++
			if empty >= maxConsecutiveEmptyReads {
				// Fail closed on stalled upstream readers.
				rd.clearScratchBuffers()
				rd.out = nil
				rd.err = io.ErrNoProgress
				return 0, io.ErrNoProgress
			}
		}
		rd.workEnd += n
		if err != nil && err != io.EOF {
			// Fail closed: discard held bytes and any unscrubbed tail bytes on
			// non-EOF read errors so partial secrets are never released.
			rd.clearScratchBuffers()
			rd.out = nil
			rd.err = err
			return 0, err
		}
		window := rd.work[rd.workStart:rd.workEnd]
		if err == io.EOF {
			cut := len(window)
			out, matched, _ := rd.red.redactPrefix(window, cut, rd.scratch[:0])
			if matched {
				rd.scratch = out
			}
			rd.out = out
			rd.workStart = rd.workEnd
			rd.err = io.EOF
			break
		}
		cut := len(window) - rd.holdBack(window)
		out, matched, nextCarry := rd.red.redactPrefix(window, cut, rd.scratch[:0])
		if matched {
			rd.scratch = out
		}
		rd.out = out
		rd.workStart += nextCarry
	}
	n := copy(p, rd.out)
	rd.out = rd.out[n:]
	if len(rd.out) == 0 && rd.err != nil {
		rd.clearScratchBuffers()
		return n, rd.err
	}
	return n, nil
}
