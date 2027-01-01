package redact

import (
	"bytes"
	"cmp"
	"slices"
)

type acEdge struct {
	next uint32
	b    byte
}

type acState struct {
	fail      uint32
	dict      uint32
	edgeStart uint32
	depth     uint32
	matchLen  uint32
	edgeLen   uint16
}

type matchSpan struct {
	start int
	end   int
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

type buildEdge struct {
	next    uint32
	sibling uint32
	b       byte
}

type buildNode struct {
	firstEdge uint32 // 1-based index into buildEdges; 0 means no edges
	depth     uint32
	matchLen  uint32
}

// New compiles spec into a Redactor that replaces every leftmost-longest match
// with replacement. All intermediate pattern buffers are zeroed before New
// returns. The caller retains ownership of spec's slices.
func New(spec Spec, replacement []byte) *Redactor {
	required, derived, maxLen, lineSafe := expandSpec(spec)
	if len(required) == 0 && len(derived) == 0 {
		return &Redactor{lineSafe: true, empty: true}
	}
	defer func() {
		for _, p := range required {
			clear(p)
		}
		clear(required)
		for _, p := range derived {
			clear(p)
		}
		clear(derived)
	}()

	tier1Upper := 1
	for _, p := range required {
		tier1Upper += len(p)
	}
	sumDerived := 0
	for _, p := range derived {
		sumDerived += len(p)
	}
	capNodes := tier1Upper
	if tier1Upper < DefaultMaxStates {
		capNodes = min(tier1Upper+sumDerived, DefaultMaxStates)
	}

	nodes := make([]buildNode, 1, capNodes)
	buildEdges := make([]buildEdge, 1, capNodes) // index 0 is sentinel; 0 means no edges
	insert := func(p []byte) {
		st := uint32(0)
		for i, b := range p {
			next, ok := findBuildEdge(buildEdges, nodes[st].firstEdge, b)
			if !ok {
				next = uint32(len(nodes))
				nodes = append(nodes, buildNode{depth: uint32(i + 1)})
				edgeIdx := uint32(len(buildEdges))
				buildEdges = append(buildEdges, buildEdge{
					next:    next,
					sibling: nodes[st].firstEdge,
					b:       b,
				})
				nodes[st].firstEdge = edgeIdx
			}
			st = next
		}
		if uint32(len(p)) > nodes[st].matchLen {
			nodes[st].matchLen = uint32(len(p))
		}
	}

	// Tier 1 (required): always admitted in full.
	for _, p := range required {
		insert(p)
	}

	// Tier 2 (derived): admitted while staying within DefaultMaxStates.
	for _, p := range derived {
		if len(nodes)+len(p) > DefaultMaxStates {
			continue
		}
		insert(p)
		if len(p) > maxLen {
			maxLen = len(p)
		}
		if lineSafe && bytes.IndexByte(p, '\n') >= 0 {
			lineSafe = false
		}
	}
	if len(nodes) == 1 {
		clear(nodes)
		clear(buildEdges)
		return &Redactor{lineSafe: true, empty: true}
	}

	totalEdges := len(buildEdges) - 1
	r := &Redactor{
		states:      make([]acState, len(nodes)),
		edges:       make([]acEdge, 0, totalEdges),
		replacement: bytesClone(replacement),
		maxLen:      maxLen,
		lineSafe:    lineSafe,
	}

	for i := range nodes {
		start := uint32(len(r.edges))
		for idx := nodes[i].firstEdge; idx != 0; idx = buildEdges[idx].sibling {
			e := buildEdges[idx]
			r.edges = append(r.edges, acEdge{next: e.next, b: e.b})
		}
		es := r.edges[start:]
		if len(es) > 1 {
			slices.SortFunc(es, func(a, b acEdge) int { return cmp.Compare(a.b, b.b) })
		}
		r.states[i] = acState{
			edgeStart: start,
			depth:     nodes[i].depth,
			matchLen:  nodes[i].matchLen,
			edgeLen:   uint16(len(es)),
		}
	}
	clear(nodes)
	clear(buildEdges)
	nodes = nil
	buildEdges = nil

	// Populate O(1) root dispatch table and seed BFS queue with depth-1 states.
	topOut := make([]uint32, len(r.states))
	rootEdges := r.edges[r.states[0].edgeStart : r.states[0].edgeStart+uint32(r.states[0].edgeLen)]
	queue := make([]uint32, 0, len(r.states))
	for _, e := range rootEdges {
		r.root[e.b] = e.next
		if r.states[e.next].matchLen > 0 {
			topOut[e.next] = e.next
		}
		queue = append(queue, e.next)
	}

	// Build failure links, dictionary (output) suffix links, and propagate
	// longest matching suffix length.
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
			if r.states[v].matchLen > 0 {
				topOut[v] = v
				r.states[v].dict = topOut[f]
			} else {
				topOut[v] = topOut[f]
				r.states[v].matchLen = r.states[f].matchLen
				if topOut[f] != 0 {
					r.states[v].dict = r.states[topOut[f]].dict
				}
			}
			queue = append(queue, v)
		}
	}
	clear(topOut)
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

func findBuildEdge(edges []buildEdge, first uint32, b byte) (uint32, bool) {
	for idx := first; idx != 0; idx = edges[idx].sibling {
		if edges[idx].b == b {
			return edges[idx].next, true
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
	in := []byte(s)
	defer clear(in)
	out, _, _ := r.redactPrefix(in, len(in), nil)
	return string(out)
}

// redactPrefix scans data monotonically in one pass and commits every
// leftmost-longest match whose start index is strictly less than cut. It
// assumes every match starting before cut ends within data (guaranteed by
// holdBack or cut == len(data)).
//
// When no match starts before cut, it returns (data[:cut], false, cut) without
// writing to dst. Otherwise it writes the scrubbed output through cut (or
// through the end of the last match that crossed cut) into dst[:0], clearing
// any retired dst backing array on growth, and returns (out, true, nextCarryStart).
func (r *Redactor) redactPrefix(data []byte, cut int, dst []byte) (out []byte, matched bool, nextCarry int) {
	return r.redactPrefixWithSteps(data, cut, dst, nil)
}

func (r *Redactor) redactPrefixWithSteps(data []byte, cut int, dst []byte, steps *int) (out []byte, matched bool, nextCarry int) {
	if cut <= 0 {
		return nil, false, 0
	}
	n := len(data)
	cursor := 0
	st := uint32(0)
	var candBuf [16]matchSpan
	cands := candBuf[:0]
	head := 0

	emit := func(c matchSpan) {
		if !matched {
			dst = resetZeroed(dst, len(data)+len(r.replacement))
			matched = true
		}
		dst = appendZeroed(dst, data[cursor:c.start])
		dst = appendZeroed(dst, r.replacement)
		cursor = c.end
	}
	pushCand := func(c matchSpan) {
		if len(cands) == cap(cands) {
			if head >= cap(cands)/2 {
				rem := copy(cands, cands[head:])
				cands = cands[:rem]
				head = 0
			} else if head > 0 {
				rem := len(cands) - head
				next := make([]matchSpan, rem, cap(cands)*2)
				copy(next, cands[head:])
				cands = next
				head = 0
			}
		}
		cands = append(cands, c)
	}

	for i := range n {
		if steps != nil {
			*steps++
		}
		st = r.step(st, data[i])
		earliestPossible := i + 1 - int(r.states[st].depth)

		for head < len(cands) && cands[head].start < earliestPossible {
			emit(cands[head])
			head++
			if head == len(cands) {
				head = 0
				cands = cands[:0]
			}
			if cursor >= cut {
				break
			}
		}
		if cursor >= cut {
			break
		}
		if i >= cut && head == len(cands) && earliestPossible >= cut {
			break
		}

		if mLen := int(r.states[st].matchLen); mLen > 0 {
			u := r.states[st].dict
			for {
				mStart := i + 1 - mLen
				if mStart >= cut {
					break
				}
				if mStart >= cursor {
					active := cands[head:]
					lo, hi := 0, len(active)
					for lo < hi {
						mid := int(uint(lo+hi) >> 1)
						if active[mid].end <= mStart {
							lo = mid + 1
						} else {
							hi = mid
						}
					}
					idx := lo
					if idx == len(active) {
						pushCand(matchSpan{start: mStart, end: i + 1})
						break
					}
					if mStart <= active[idx].start {
						cands = cands[:head+idx]
						pushCand(matchSpan{start: mStart, end: i + 1})
						break
					}
					// Otherwise active[idx].start < mStart < active[idx].end; try shorter dict match.
				}
				if u == 0 {
					break
				}
				mLen = int(r.states[u].matchLen)
				u = r.states[u].dict
			}
		}
	}

	for i := head; i < len(cands); i++ {
		emit(cands[i])
	}
	if !matched {
		return data[:cut], false, cut
	}
	if cursor < cut {
		dst = appendZeroed(dst, data[cursor:cut])
		nextCarry = cut
	} else {
		nextCarry = cursor
	}
	return dst, true, nextCarry
}
