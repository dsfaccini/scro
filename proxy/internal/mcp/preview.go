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

// MaxTrimmedFields bounds the number of string leaves recorded in
// mcp_trimmed_fields on a single authorize call.
const MaxTrimmedFields = 256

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
}

var protectedPaths = map[string]struct{}{
	"/jsonrpc":     {},
	"/id":          {},
	"/method":      {},
	"/params/name": {},
	"/params/uri":  {},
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

// PreparePreview validates an entire MCP JSON-RPC 2.0 POST body strictly and
// produces a compact JSON preview whose byte length is <= limit. Oversized
// string leaves outside protected metadata paths (/jsonrpc, /id, /method,
// /params/name, /params/uri) are replaced with "" largest-first and recorded
// in Trimmed (sorted lexicographically by RFC 6901 JSON Pointer).
//
// Rejects invalid UTF-8, batch arrays, duplicate keys at any depth, trailing
// tokens, nesting depth > 64, missing/invalid jsonrpc or method, > 256
// trimmed fields, and previews that still exceed limit after trimming.
func PreparePreview(body []byte, limit int) (PreviewResult, error) {
	if limit <= 0 {
		return PreviewResult{}, errors.New("MCP preview limit must be positive")
	}
	if !utf8.Valid(body) {
		return PreviewResult{}, errors.New("MCP POST body is not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	root, err := parseStrictNode(dec, 0)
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
	rpcNode, ok := objectField(root, "jsonrpc")
	if !ok || rpcNode.kind != kindString || rpcNode.str != "2.0" {
		return PreviewResult{}, errors.New("JSON-RPC version must be \"2.0\"")
	}
	methodNode, ok := objectField(root, "method")
	if !ok || methodNode.kind != kindString || methodNode.str == "" {
		return PreviewResult{}, errors.New("JSON-RPC method must be a non-empty string")
	}
	var toolName string
	if methodNode.str == "tools/call" {
		if paramsNode, ok := objectField(root, "params"); ok && paramsNode.kind == kindObject {
			if nameNode, ok := objectField(paramsNode, "name"); ok && nameNode.kind == kindString && nameNode.str != "" {
				toolName = nameNode.str
			}
		}
	}

	var buf bytes.Buffer
	serializeNode(&buf, root)
	size := buf.Len()

	var trimmed []TrimmedField
	if size > limit {
		var candidates []trimCandidate
		collectTrimCandidates(root, "", &candidates)
		slices.SortFunc(candidates, func(a, b trimCandidate) int {
			if a.encodedLen != b.encodedLen {
				return b.encodedLen - a.encodedLen
			}
			return strings.Compare(a.path, b.path)
		})
		for _, c := range candidates {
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
		buf.Reset()
		serializeNode(&buf, root)
	}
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

func parseStrictNode(dec *json.Decoder, depth int) (*jsonNode, error) {
	if depth > maxCanonicalDepth {
		return nil, errors.New("JSON nesting depth exceeds 64")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("MCP POST body is not valid JSON: %w", err)
	}
	switch v := tok.(type) {
	case json.Delim:
		switch v {
		case '{':
			seen := make(map[string]struct{})
			var members []jsonMember
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return nil, fmt.Errorf("MCP POST body is not valid JSON: %w", err)
				}
				key, ok := keyTok.(string)
				if !ok {
					return nil, errors.New("expected JSON object key string")
				}
				if _, dup := seen[key]; dup {
					return nil, errors.New("JSON-RPC request contains duplicate JSON object keys")
				}
				seen[key] = struct{}{}
				val, err := parseStrictNode(dec, depth+1)
				if err != nil {
					return nil, err
				}
				members = append(members, jsonMember{key: key, val: val})
			}
			endTok, err := dec.Token()
			if err != nil || endTok != json.Delim('}') {
				return nil, errors.New("expected closing brace in JSON object")
			}
			return &jsonNode{kind: kindObject, obj: members}, nil
		case '[':
			var arr []*jsonNode
			for dec.More() {
				elem, err := parseStrictNode(dec, depth+1)
				if err != nil {
					return nil, err
				}
				arr = append(arr, elem)
			}
			endTok, err := dec.Token()
			if err != nil || endTok != json.Delim(']') {
				return nil, errors.New("expected closing bracket in JSON array")
			}
			return &jsonNode{kind: kindArray, arr: arr}, nil
		default:
			return nil, errors.New("unexpected JSON delimiter")
		}
	case string:
		return &jsonNode{kind: kindString, str: v}, nil
	case bool:
		if v {
			return &jsonNode{kind: kindRaw, raw: "true"}, nil
		}
		return &jsonNode{kind: kindRaw, raw: "false"}, nil
	case json.Number:
		return &jsonNode{kind: kindRaw, raw: v.String()}, nil
	case nil:
		return &jsonNode{kind: kindRaw, raw: "null"}, nil
	default:
		return nil, errors.New("unexpected JSON token")
	}
}

func escapeJSONPointer(segment string) string {
	segment = strings.ReplaceAll(segment, "~", "~0")
	return strings.ReplaceAll(segment, "/", "~1")
}

func collectTrimCandidates(node *jsonNode, path string, out *[]trimCandidate) {
	switch node.kind {
	case kindObject:
		for _, m := range node.obj {
			collectTrimCandidates(m.val, path+"/"+escapeJSONPointer(m.key), out)
		}
	case kindArray:
		for i, elem := range node.arr {
			collectTrimCandidates(elem, path+"/"+strconv.Itoa(i), out)
		}
	case kindString:
		if len(node.str) == 0 {
			return
		}
		if _, protected := protectedPaths[path]; protected {
			return
		}
		var tmp bytes.Buffer
		writeJSONString(&tmp, node.str)
		*out = append(*out, trimCandidate{
			path:       path,
			node:       node,
			encodedLen: tmp.Len(),
		})
	}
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
