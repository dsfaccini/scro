package redact

import (
	"cmp"
	"slices"
)

type acEdge struct {
	next uint32
	b    byte
}

type acState struct {
	fail      uint32
	edgeStart uint32
	depth     uint32
	matchLen  uint32
	edgeLen   uint16
}

// Redactor is an immutable, goroutine-safe leftmost-longest Aho-Corasick
// matcher and replacer. Call Clear when finished to deterministically zero
// automaton state.
type Redactor struct {
	root        [256]uint32
	states      []acState
	edges       []acEdge
	replacement []byte
	maxLen      int
	lineSafe    bool
	empty       bool
}

type buildNode struct {
	edges    []acEdge
	depth    uint32
	matchLen uint32
}

// New compiles spec into a Redactor that replaces every leftmost-longest match
// with replacement. All intermediate pattern buffers are zeroed before New
// returns. The caller retains ownership of spec's slices.
func New(spec Spec, replacement []byte) *Redactor {
	patterns, maxLen, lineSafe := expandSpec(spec)
	if len(patterns) == 0 {
		return &Redactor{lineSafe: true, empty: true}
	}
	defer func() {
		for _, p := range patterns {
			clear(p)
		}
		clear(patterns)
	}()

	nodes := make([]buildNode, 1, 64)
	totalEdges := 0
	for _, p := range patterns {
		st := uint32(0)
		for i, b := range p {
			next, ok := findBuildEdge(nodes[st].edges, b)
			if !ok {
				next = uint32(len(nodes))
				nodes = append(nodes, buildNode{depth: uint32(i + 1)})
				nodes[st].edges = append(nodes[st].edges, acEdge{next: next, b: b})
				totalEdges++
			}
			st = next
		}
		if uint32(len(p)) > nodes[st].matchLen {
			nodes[st].matchLen = uint32(len(p))
		}
	}

	r := &Redactor{
		states:      make([]acState, len(nodes)),
		edges:       make([]acEdge, 0, totalEdges),
		replacement: bytesClone(replacement),
		maxLen:      maxLen,
		lineSafe:    lineSafe,
	}

	for i := range nodes {
		es := nodes[i].edges
		slices.SortFunc(es, func(a, b acEdge) int { return cmp.Compare(a.b, b.b) })
		start := uint32(len(r.edges))
		r.edges = append(r.edges, es...)
		r.states[i] = acState{
			edgeStart: start,
			depth:     nodes[i].depth,
			matchLen:  nodes[i].matchLen,
			edgeLen:   uint16(len(es)),
		}
		clear(es)
	}
	clear(nodes)

	// Populate O(1) root dispatch table and seed BFS queue with depth-1 states.
	rootEdges := r.edges[r.states[0].edgeStart : r.states[0].edgeStart+uint32(r.states[0].edgeLen)]
	queue := make([]uint32, 0, len(r.states))
	for _, e := range rootEdges {
		r.root[e.b] = e.next
		queue = append(queue, e.next)
	}

	// Build failure links and propagate longest matching suffix length.
	for head := 0; head < len(queue); head++ {
		u := queue[head]
		us := r.states[u]
		ues := r.edges[us.edgeStart : us.edgeStart+uint32(us.edgeLen)]
		for _, e := range ues {
			v := e.next
			f := us.fail
			for f != 0 {
				if next, ok := r.findEdge(f, e.b); ok {
					f = next
					break
				}
				f = r.states[f].fail
			}
			if f == 0 {
				f = r.root[e.b]
			}
			r.states[v].fail = f
			if r.states[f].matchLen > r.states[v].matchLen {
				r.states[v].matchLen = r.states[f].matchLen
			}
			queue = append(queue, v)
		}
	}
	clear(queue)
	return r
}

func bytesClone(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

func findBuildEdge(edges []acEdge, b byte) (uint32, bool) {
	for _, e := range edges {
		if e.b == b {
			return e.next, true
		}
	}
	return 0, false
}

const binarySearchEdgeThreshold = 8

func (r *Redactor) findEdge(st uint32, b byte) (uint32, bool) {
	s := r.states[st]
	es := r.edges[s.edgeStart : s.edgeStart+uint32(s.edgeLen)]
	if s.edgeLen <= binarySearchEdgeThreshold {
		for _, e := range es {
			if e.b == b {
				return e.next, true
			}
			if e.b > b {
				return 0, false
			}
		}
		return 0, false
	}
	lo, hi := 0, len(es)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		eb := es[mid].b
		if eb < b {
			lo = mid + 1
		} else if eb > b {
			hi = mid
		} else {
			return es[mid].next, true
		}
	}
	return 0, false
}

func (r *Redactor) step(st uint32, b byte) uint32 {
	if st == 0 {
		return r.root[b]
	}
	for st != 0 {
		if next, ok := r.findEdge(st, b); ok {
			return next
		}
		st = r.states[st].fail
	}
	return r.root[b]
}

// Empty reports whether r has no patterns to match. Safe on a nil Redactor.
func (r *Redactor) Empty() bool {
	return r == nil || r.empty
}

// MaxPatternLen returns the length in bytes of the longest compiled pattern.
// Safe on a nil Redactor.
func (r *Redactor) MaxPatternLen() int {
	if r == nil || r.empty {
		return 0
	}
	return r.maxLen
}

// LineSafe reports whether no compiled pattern contains '\n'. Safe on a nil
// Redactor (returns true).
func (r *Redactor) LineSafe() bool {
	if r == nil || r.empty {
		return true
	}
	return r.lineSafe
}

// Clear zeroes the automaton tables and replacement bytes. It is safe on a nil
// or already-cleared Redactor and must not run concurrently with matching calls.
func (r *Redactor) Clear() {
	if r == nil {
		return
	}
	clear(r.root[:])
	clear(r.states)
	clear(r.edges)
	clear(r.replacement)
	r.states = nil
	r.edges = nil
	r.replacement = nil
	r.maxLen = 0
	r.lineSafe = true
	r.empty = true
}

// Contains reports whether any pattern occurs in b.
func (r *Redactor) Contains(b []byte) bool {
	if r.Empty() || len(b) == 0 {
		return false
	}
	st := uint32(0)
	for _, c := range b {
		st = r.step(st, c)
		if r.states[st].matchLen > 0 {
			return true
		}
	}
	return false
}

func (r *Redactor) containsString(s string) bool {
	st := uint32(0)
	for i := range len(s) {
		st = r.step(st, s[i])
		if r.states[st].matchLen > 0 {
			return true
		}
	}
	return false
}

// RedactBytes returns b with every leftmost-longest match replaced by the
// redactor's replacement. Emitted replacement bytes are never re-scanned.
// When no pattern matches, b itself is returned without allocating.
func (r *Redactor) RedactBytes(b []byte) []byte {
	if r.Empty() || len(b) == 0 {
		return b
	}
	out, matched, _ := r.redactPrefix(b, len(b), nil)
	if !matched {
		return b
	}
	return out
}

// RedactString returns s with every leftmost-longest match replaced by the
// redactor's replacement. When no pattern matches, s itself is returned without
// allocating.
func (r *Redactor) RedactString(s string) string {
	if r.Empty() || len(s) == 0 || !r.containsString(s) {
		return s
	}
	out, _, _ := r.redactPrefix([]byte(s), len(s), nil)
	return string(out)
}

// redactPrefix scans data and commits every leftmost-longest match whose start
// index is strictly less than cut. It assumes every match starting before cut
// ends within data (guaranteed by holdBack or cut == len(data)).
//
// When no match starts before cut, it returns (data[:cut], false, cut) without
// writing to dst. Otherwise it appends the scrubbed output through cut (or
// through the end of the last match that crossed cut) into dst[:0] and returns
// (out, true, nextCarryStart).
func (r *Redactor) redactPrefix(data []byte, cut int, dst []byte) (out []byte, matched bool, nextCarry int) {
	if cut <= 0 {
		return nil, false, 0
	}
	n := len(data)
	cursor := 0
	st := uint32(0)
	haveBest := false
	bestStart, bestEnd := 0, 0
	i := 0
	for {
		for i < n {
			st = r.step(st, data[i])
			depth := int(r.states[st].depth)
			if haveBest && i+1-depth > bestStart {
				if bestStart >= cut {
					i = n
					haveBest = false
					break
				}
				if !matched {
					if cap(dst) < len(data) {
						dst = make([]byte, 0, len(data))
					} else {
						dst = dst[:0]
					}
					matched = true
				}
				dst = append(dst, data[cursor:bestStart]...)
				dst = append(dst, r.replacement...)
				cursor = bestEnd
				haveBest = false
				st = 0
				i = bestEnd
				continue
			}
			if mLen := int(r.states[st].matchLen); mLen > 0 {
				mStart := i + 1 - mLen
				mEnd := i + 1
				if !haveBest || mStart < bestStart || (mStart == bestStart && mEnd > bestEnd) {
					haveBest = true
					bestStart = mStart
					bestEnd = mEnd
				}
			}
			if i >= cut && !haveBest && i+1-depth >= cut {
				break
			}
			i++
		}
		if haveBest && bestStart < cut {
			if !matched {
				if cap(dst) < len(data) {
					dst = make([]byte, 0, len(data))
				} else {
					dst = dst[:0]
				}
				matched = true
			}
			dst = append(dst, data[cursor:bestStart]...)
			dst = append(dst, r.replacement...)
			cursor = bestEnd
			haveBest = false
			st = 0
			i = bestEnd
			if i < n && i < cut {
				continue
			}
			// Even if i >= cut, a match that ended at bestEnd >= cut ends the scan.
		}
		break
	}
	if !matched {
		return data[:cut], false, cut
	}
	if cursor < cut {
		dst = append(dst, data[cursor:cut]...)
		nextCarry = cut
	} else {
		nextCarry = cursor
	}
	return dst, true, nextCarry
}
