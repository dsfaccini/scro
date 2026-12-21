package mcp

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	// MaxTrimmedFields bounds the number of string leaves recorded in
	// mcp_trimmed_fields on a single authorize call.
	MaxTrimmedFields = 256
	// maxJSONNodes bounds total JSON AST nodes allocated while parsing an
	// oversized MCP POST body so flat numeric/boolean arrays cannot amplify heap.
	maxJSONNodes = 32768
)

// TrimmedField records one string leaf whose value was replaced with "" in
// the compact preview sent over /v1/authorize. Bytes and SHA256 cover the
// exact decoded UTF-8 string bytes of the original value.
type TrimmedField struct {
	Path   string `json:"path"`
	Bytes  int    `json:"bytes"`
	SHA256 string `json:"sha256"`
}

// PreviewResult is the output of PreparePreview.
type PreviewResult struct {
	Preview  []byte
	Trimmed  []TrimmedField
	ToolName string
	Method   string
}

var protectedPaths = map[string]struct{}{
	"/jsonrpc":     {},
	"/id":          {},
	"/method":      {},
	"/params/name": {},
	"/params/uri":  {},
}

var allowedTopLevelKeys = map[string]struct{}{
	"jsonrpc": {},
	"id":      {},
	"method":  {},
	"params":  {},
}

var allowedToolCallParamsKeys = map[string]struct{}{
	"name":        {},
	"arguments":   {},
	"_meta":       {},
	"annotations": {},
}

var allowedResourceReadParamsKeys = map[string]struct{}{
	"uri":   {},
	"_meta": {},
}

var allowedPromptGetParamsKeys = map[string]struct{}{
	"name":      {},
	"arguments": {},
	"_meta":     {},
}

type jsonNodeKind int

const (
	kindObject jsonNodeKind = iota
	kindArray
	kindString
	kindRaw
)

type jsonNode struct {
	kind jsonNodeKind
	obj  []jsonMember
	arr  []*jsonNode
	str  string
	raw  string
}

type jsonMember struct {
	key string
	val *jsonNode
}

type trimCandidate struct {
	path string
	node *jsonNode
	// encodedLen is the exact compact JSON byte length of node.str including quotes.
	encodedLen int
}

type parseState struct {
	nodes      int
	candidates []trimCandidate
}

// hasLoneUTF16Surrogate reports whether raw JSON bytes contain an unpaired
// \uD800-\uDFFF escape sequence inside any JSON string literal. Go's
// encoding/json silently replaces lone surrogates with U+FFFD, which would
// collapse distinct payloads to the same decoded string.
func hasLoneUTF16Surrogate(body []byte) bool {
	inString := false
	for i := 0; i < len(body); i++ {
		c := body[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			continue
		}
		if c == '"' {
			inString = false
			continue
		}
		if c != '\\' {
			continue
		}
		i++
		if i >= len(body) {
			return false
		}
		if body[i] != 'u' {
			continue
		}
		code, ok := parseHex4(body, i+1)
		if !ok {
			return false
		}
		i += 4
		switch {
		case code >= 0xD800 && code <= 0xDBFF:
			if i+6 >= len(body) || body[i+1] != '\\' || body[i+2] != 'u' {
				return true
			}
			low, ok := parseHex4(body, i+3)
			if !ok || low < 0xDC00 || low > 0xDFFF {
				return true
			}
			i += 6
		case code >= 0xDC00 && code <= 0xDFFF:
			return true
		}
	}
	return false
}

func parseHex4(body []byte, start int) (uint16, bool) {
	if start+4 > len(body) {
		return 0, false
	}
	var v uint16
	for j := 0; j < 4; j++ {
		b := body[start+j]
		var d uint16
		switch {
		case b >= '0' && b <= '9':
			d = uint16(b - '0')
		case b >= 'a' && b <= 'f':
			d = uint16(b-'a') + 10
		case b >= 'A' && b <= 'F':
			d = uint16(b-'A') + 10
		default:
			return 0, false
		}
		v = (v << 4) | d
	}
	return v, true
}

// encodedJSONStringLen returns the exact byte length of encoding s with
// json.Encoder{SetEscapeHTML(false)} (matching writeJSONString) with zero allocations.
func encodedJSONStringLen(s string) int {
	n := 2 // opening and closing quotes
	for i := 0; i < len(s); {
		b := s[i]
		if b < utf8.RuneSelf {
			switch b {
			case '"', '\\', '\b', '\f', '\n', '\r', '\t':
				n += 2
			case 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
				0x0b, 0x0e, 0x0f,
				0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
				0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f:
				n += 6
			default:
				n++
			}
			i++
			continue
		}
		r, w := utf8.DecodeRuneInString(s[i:])
		if r == '\u2028' || r == '\u2029' {
			n += 6
		} else {
			n += w
		}
		i += w
	}
	return n
}

// PreparePreview validates an entire MCP JSON-RPC 2.0 POST body strictly and
// produces a compact JSON preview whose byte length is <= limit. Oversized
// string leaves outside protected metadata paths (/jsonrpc, /id, /method,
// /params/name, /params/uri) are replaced with "" largest-first and recorded
// in Trimmed (sorted lexicographically by RFC 6901 JSON Pointer).
//
// Rejects invalid UTF-8, unpaired UTF-16 surrogates, batch arrays, duplicate
// keys at any depth, trailing tokens, nesting depth > 64, total JSON nodes >
// maxJSONNodes, unknown top-level or params keys, non-object tools/call
// arguments, missing/invalid jsonrpc or method, > 256 trimmed fields, and
// previews that still exceed limit after trimming.
func PreparePreview(body []byte, limit int) (PreviewResult, error) {
	if limit <= 0 {
		return PreviewResult{}, errors.New("MCP preview limit must be positive")
	}
	if !utf8.Valid(body) {
		return PreviewResult{}, errors.New("MCP POST body is not valid UTF-8")
	}
	if hasLoneUTF16Surrogate(body) {
		return PreviewResult{}, errors.New("JSON-RPC request contains an unpaired UTF-16 surrogate")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var st parseState
	root, size, err := parseStrictNode(dec, 0, "", &st)
	if err != nil {
		return PreviewResult{}, err
	}
	if tok, err := dec.Token(); err != io.EOF {
		if err != nil {
			return PreviewResult{}, fmt.Errorf("MCP POST body has trailing bytes: %w", err)
		}
		return PreviewResult{}, errors.New("MCP POST body has trailing JSON tokens")
	} else if tok != nil {
		return PreviewResult{}, errors.New("MCP POST body has trailing JSON tokens")
	}
	if root.kind != kindObject {
		return PreviewResult{}, errors.New("MCP POST body must be a single JSON-RPC 2.0 object")
	}
	for _, m := range root.obj {
		if _, ok := allowedTopLevelKeys[m.key]; !ok {
			return PreviewResult{}, fmt.Errorf("JSON-RPC request contains unexpected top-level key %q", m.key)
		}
	}
	rpcNode, ok := objectField(root, "jsonrpc")
	if !ok || rpcNode.kind != kindString || rpcNode.str != "2.0" {
		return PreviewResult{}, errors.New("JSON-RPC version must be \"2.0\"")
	}
	methodNode, ok := objectField(root, "method")
	if !ok || methodNode.kind != kindString || methodNode.str == "" {
		return PreviewResult{}, errors.New("JSON-RPC method must be a non-empty string")
	}
	var toolName string
	if paramsNode, hasParams := objectField(root, "params"); hasParams {
		switch methodNode.str {
		case "tools/call":
			if paramsNode.kind != kindObject {
				return PreviewResult{}, errors.New("tools/call params must be a JSON object")
			}
			for _, m := range paramsNode.obj {
				if _, ok := allowedToolCallParamsKeys[m.key]; !ok {
					return PreviewResult{}, fmt.Errorf("tools/call params contains unexpected key %q", m.key)
				}
			}
			if argsNode, hasArgs := objectField(paramsNode, "arguments"); hasArgs && argsNode.kind != kindObject {
				return PreviewResult{}, errors.New("tools/call params.arguments must be a JSON object")
			}
			if nameNode, ok := objectField(paramsNode, "name"); ok && nameNode.kind == kindString && nameNode.str != "" {
				toolName = nameNode.str
			}
		case "resources/read":
			if paramsNode.kind != kindObject {
				return PreviewResult{}, errors.New("resources/read params must be a JSON object")
			}
			for _, m := range paramsNode.obj {
				if _, ok := allowedResourceReadParamsKeys[m.key]; !ok {
					return PreviewResult{}, fmt.Errorf("resources/read params contains unexpected key %q", m.key)
				}
			}
		case "prompts/get":
			if paramsNode.kind != kindObject {
				return PreviewResult{}, errors.New("prompts/get params must be a JSON object")
			}
			for _, m := range paramsNode.obj {
				if _, ok := allowedPromptGetParamsKeys[m.key]; !ok {
					return PreviewResult{}, fmt.Errorf("prompts/get params contains unexpected key %q", m.key)
				}
			}
		}
	}

	var trimmed []TrimmedField
	if size > limit {
		slices.SortFunc(st.candidates, func(a, b trimCandidate) int {
			if a.encodedLen != b.encodedLen {
				return b.encodedLen - a.encodedLen
			}
			return strings.Compare(a.path, b.path)
		})
		for _, c := range st.candidates {
			if size <= limit {
				break
			}
			if len(trimmed) >= MaxTrimmedFields {
				return PreviewResult{}, fmt.Errorf("MCP POST body requires trimming more than %d fields", MaxTrimmedFields)
			}
			orig := c.node.str
			sum := sha256.Sum256([]byte(orig))
			trimmed = append(trimmed, TrimmedField{
				Path:   c.path,
				Bytes:  len(orig),
				SHA256: hex.EncodeToString(sum[:]),
			})
			c.node.str = ""
			// Replacing any JSON string with `""` (2 bytes) shrinks the compact
			// serialized output by exactly encodedLen - 2 bytes.
			size -= c.encodedLen - 2
		}
		if size > limit {
			return PreviewResult{}, errors.New("MCP POST body exceeds preview limit even after trimming eligible string fields")
		}
	}
	var buf bytes.Buffer
	buf.Grow(size)
	serializeNode(&buf, root)
	if buf.Len() > limit {
		return PreviewResult{}, errors.New("MCP POST body exceeds preview limit even after trimming eligible string fields")
	}
	slices.SortFunc(trimmed, func(a, b TrimmedField) int {
		return strings.Compare(a.Path, b.Path)
	})
	return PreviewResult{
		Preview:  append([]byte(nil), buf.Bytes()...),
		Trimmed:  trimmed,
		ToolName: toolName,
		Method:   methodNode.str,
	}, nil
}

func objectField(obj *jsonNode, key string) (*jsonNode, bool) {
	if obj == nil || obj.kind != kindObject {
		return nil, false
	}
	for _, m := range obj.obj {
		if m.key == key {
			return m.val, true
		}
	}
	return nil, false
}

func parseStrictNode(dec *json.Decoder, depth int, path string, st *parseState) (*jsonNode, int, error) {
	if depth > maxCanonicalDepth {
		return nil, 0, errors.New("JSON nesting depth exceeds 64")
	}
	st.nodes++
	if st.nodes > maxJSONNodes {
		return nil, 0, errors.New("JSON body exceeds maximum node limit")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, 0, fmt.Errorf("MCP POST body is not valid JSON: %w", err)
	}
	switch v := tok.(type) {
	case json.Delim:
		switch v {
		case '{':
			seen := make(map[string]struct{})
			var members []jsonMember
			size := 2 // {}
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return nil, 0, fmt.Errorf("MCP POST body is not valid JSON: %w", err)
				}
				key, ok := keyTok.(string)
				if !ok {
					return nil, 0, errors.New("expected JSON object key string")
				}
				if _, dup := seen[key]; dup {
					return nil, 0, errors.New("JSON-RPC request contains duplicate JSON object keys")
				}
				seen[key] = struct{}{}
				childPath := path + "/" + escapeJSONPointer(key)
				val, valSize, err := parseStrictNode(dec, depth+1, childPath, st)
				if err != nil {
					return nil, 0, err
				}
				if len(members) > 0 {
					size++ // comma
				}
				size += encodedJSONStringLen(key) + 1 + valSize // "key":val
				members = append(members, jsonMember{key: key, val: val})
			}
			endTok, err := dec.Token()
			if err != nil || endTok != json.Delim('}') {
				return nil, 0, errors.New("expected closing brace in JSON object")
			}
			return &jsonNode{kind: kindObject, obj: members}, size, nil
		case '[':
			var arr []*jsonNode
			size := 2 // []
			for dec.More() {
				childPath := path + "/" + strconv.Itoa(len(arr))
				elem, elemSize, err := parseStrictNode(dec, depth+1, childPath, st)
				if err != nil {
					return nil, 0, err
				}
				if len(arr) > 0 {
					size++ // comma
				}
				size += elemSize
				arr = append(arr, elem)
			}
			endTok, err := dec.Token()
			if err != nil || endTok != json.Delim(']') {
				return nil, 0, errors.New("expected closing bracket in JSON array")
			}
			return &jsonNode{kind: kindArray, arr: arr}, size, nil
		default:
			return nil, 0, errors.New("unexpected JSON delimiter")
		}
	case string:
		node := &jsonNode{kind: kindString, str: v}
		encLen := encodedJSONStringLen(v)
		if len(v) > 0 {
			if _, protected := protectedPaths[path]; !protected {
				st.candidates = append(st.candidates, trimCandidate{
					path:       path,
					node:       node,
					encodedLen: encLen,
				})
			}
		}
		return node, encLen, nil
	case bool:
		if v {
			return &jsonNode{kind: kindRaw, raw: "true"}, 4, nil
		}
		return &jsonNode{kind: kindRaw, raw: "false"}, 5, nil
	case json.Number:
		s := v.String()
		return &jsonNode{kind: kindRaw, raw: s}, len(s), nil
	case nil:
		return &jsonNode{kind: kindRaw, raw: "null"}, 4, nil
	default:
		return nil, 0, errors.New("unexpected JSON token")
	}
}

func escapeJSONPointer(segment string) string {
	segment = strings.ReplaceAll(segment, "~", "~0")
	return strings.ReplaceAll(segment, "/", "~1")
}

func serializeNode(buf *bytes.Buffer, node *jsonNode) {
	switch node.kind {
	case kindObject:
		buf.WriteByte('{')
		for i, m := range node.obj {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeJSONString(buf, m.key)
			buf.WriteByte(':')
			serializeNode(buf, m.val)
		}
		buf.WriteByte('}')
	case kindArray:
		buf.WriteByte('[')
		for i, elem := range node.arr {
			if i > 0 {
				buf.WriteByte(',')
			}
			serializeNode(buf, elem)
		}
		buf.WriteByte(']')
	case kindString:
		writeJSONString(buf, node.str)
	case kindRaw:
		buf.WriteString(node.raw)
	}
}
