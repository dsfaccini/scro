package mcp

import (
	"bytes"
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
)

const (
	// DefaultMaxSchemaEntries bounds the in-memory tools/list schema LRU cache.
	DefaultMaxSchemaEntries = 4096
	// MaxObservedResponseBytes bounds passive buffering of a single JSON
	// tools/list response or a single SSE event block.
	MaxObservedResponseBytes = 4 << 20
	// MaxCanonicalDepth guards recursive JSON canonicalization against stack overflow.
	maxCanonicalDepth = 64
)

type schemaKey struct {
	credID   string
	stamp    string
	toolName string
}

type schemaEntry struct {
	key    schemaKey
	sha256 string
}

// SchemaCache passively stores SHA-256(canonical(inputSchema)) observed from
// HTTP 200 JSON and SSE tools/list responses, keyed by (credID, stamp, toolName).
// Safe for concurrent use; cleared on Vault.OnClose.
type SchemaCache struct {
	mu      sync.Mutex
	maxSize int
	order   *list.List
	items   map[schemaKey]*list.Element
}

// NewSchemaCache returns a bounded LRU SchemaCache. If maxSize <= 0,
// DefaultMaxSchemaEntries is used.
func NewSchemaCache(maxSize int) *SchemaCache {
	if maxSize <= 0 {
		maxSize = DefaultMaxSchemaEntries
	}
	return &SchemaCache{
		maxSize: maxSize,
		order:   list.New(),
		items:   map[schemaKey]*list.Element{},
	}
}

// Set stores sha256Hex for (credID, stamp, toolName), evicting the least
// recently used entry when full.
func (c *SchemaCache) Set(credID, stamp, toolName, sha256Hex string) {
	if c == nil || credID == "" || stamp == "" || toolName == "" || sha256Hex == "" {
		return
	}
	k := schemaKey{credID: credID, stamp: stamp, toolName: toolName}
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[k]; ok {
		el.Value.(*schemaEntry).sha256 = sha256Hex
		c.order.MoveToFront(el)
		return
	}
	el := c.order.PushFront(&schemaEntry{key: k, sha256: sha256Hex})
	c.items[k] = el
	for c.order.Len() > c.maxSize {
		tail := c.order.Back()
		if tail == nil {
			break
		}
		c.order.Remove(tail)
		delete(c.items, tail.Value.(*schemaEntry).key)
	}
}

// Lookup returns the last observed inputSchema SHA-256 hex for
// (credID, stamp, toolName), or "" if none is cached.
func (c *SchemaCache) Lookup(credID, stamp, toolName string) string {
	if c == nil || credID == "" || stamp == "" || toolName == "" {
		return ""
	}
	k := schemaKey{credID: credID, stamp: stamp, toolName: toolName}
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[k]
	if !ok {
		return ""
	}
	c.order.MoveToFront(el)
	return el.Value.(*schemaEntry).sha256
}

// Clear drops every cached schema hash (called on Vault.OnClose).
func (c *SchemaCache) Clear() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.order.Init()
	clear(c.items)
}

// Len returns the number of cached entries.
func (c *SchemaCache) Len() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.items)
}

// ObserveToolsList parses a JSON-RPC tools/list response payload and records
// each tool's canonical inputSchema SHA-256 in c under (credID, stamp, name).
// Malformed payloads or tools without inputSchema are ignored without error.
func (c *SchemaCache) ObserveToolsList(credID, stamp string, payload []byte) {
	if c == nil || len(payload) == 0 {
		return
	}
	obj, ok := parseStrictObject(payload)
	if !ok {
		return
	}
	var rpc string
	if err := json.Unmarshal(obj["jsonrpc"], &rpc); err != nil || rpc != "2.0" {
		return
	}
	rawResult, hasResult := obj["result"]
	if !hasResult {
		return
	}
	result, ok := parseStrictObject(rawResult)
	if !ok {
		return
	}
	rawTools, hasTools := result["tools"]
	if !hasTools {
		return
	}
	var tools []json.RawMessage
	if err := json.Unmarshal(rawTools, &tools); err != nil {
		return
	}
	for _, rawTool := range tools {
		toolObj, ok := parseStrictObject(rawTool)
		if !ok {
			continue
		}
		var name string
		if err := json.Unmarshal(toolObj["name"], &name); err != nil || name == "" {
			continue
		}
		rawSchema, hasSchema := toolObj["inputSchema"]
		if !hasSchema {
			continue
		}
		sum, err := SchemaSHA256(rawSchema)
		if err != nil {
			continue
		}
		c.Set(credID, stamp, name, sum)
	}
}

// SchemaSHA256 returns the lowercase hex SHA-256 of canonical(rawJSON).
// Duplicate object keys at any depth, trailing bytes, or excessive nesting
// return an error.
func SchemaSHA256(raw []byte) (string, error) {
	canon, err := CanonicalJSON(raw)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:]), nil
}

// CanonicalJSON encodes raw as compact UTF-8 JSON with recursively sorted
// object keys and raw HTML characters, rejecting duplicate object keys at any
// depth and trailing bytes.
func CanonicalJSON(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var buf bytes.Buffer
	if err := writeCanonicalValue(dec, &buf, 0); err != nil {
		return nil, err
	}
	if tok, err := dec.Token(); err != io.EOF {
		if err != nil {
			return nil, err
		}
		return nil, errors.New("trailing JSON token")
	} else if tok != nil {
		return nil, errors.New("trailing JSON token")
	}
	return buf.Bytes(), nil
}

func writeCanonicalValue(dec *json.Decoder, buf *bytes.Buffer, depth int) error {
	if depth > maxCanonicalDepth {
		return errors.New("JSON nesting too deep")
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	return writeCanonicalToken(dec, buf, tok, depth)
}

func writeCanonicalToken(dec *json.Decoder, buf *bytes.Buffer, tok json.Token, depth int) error {
	switch v := tok.(type) {
	case json.Delim:
		switch v {
		case '{':
			entries := make(map[string][]byte)
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return err
				}
				key, ok := keyTok.(string)
				if !ok {
					return errors.New("expected JSON object key string")
				}
				if _, dup := entries[key]; dup {
					return errors.New("duplicate JSON object key")
				}
				var valBuf bytes.Buffer
				if err := writeCanonicalValue(dec, &valBuf, depth+1); err != nil {
					return err
				}
				entries[key] = valBuf.Bytes()
			}
			endTok, err := dec.Token()
			if err != nil || endTok != json.Delim('}') {
				return errors.New("expected closing brace")
			}
			keys := make([]string, 0, len(entries))
			for k := range entries {
				keys = append(keys, k)
			}
			slices.Sort(keys)
			buf.WriteByte('{')
			for i, k := range keys {
				if i > 0 {
					buf.WriteByte(',')
				}
				writeJSONString(buf, k)
				buf.WriteByte(':')
				buf.Write(entries[k])
			}
			buf.WriteByte('}')
			return nil
		case '[':
			buf.WriteByte('[')
			first := true
			for dec.More() {
				if !first {
					buf.WriteByte(',')
				}
				first = false
				if err := writeCanonicalValue(dec, buf, depth+1); err != nil {
					return err
				}
			}
			endTok, err := dec.Token()
			if err != nil || endTok != json.Delim(']') {
				return errors.New("expected closing bracket")
			}
			buf.WriteByte(']')
			return nil
		default:
			return errors.New("unexpected JSON delimiter")
		}
	case string:
		writeJSONString(buf, v)
		return nil
	case bool:
		if v {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
		return nil
	case json.Number:
		// Normalize numeric representation so equivalent JSON numbers hash identically.
		s := v.String()
		if f, err := strconv.ParseFloat(s, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
			if f == 0 {
				buf.WriteByte('0')
				return nil
			}
			if _, ierr := strconv.ParseInt(s, 10, 64); ierr == nil {
				buf.WriteString(s)
				return nil
			}
			buf.WriteString(strconv.FormatFloat(f, 'g', -1, 64))
			return nil
		}
		buf.WriteString(s)
		return nil
	case nil:
		buf.WriteString("null")
		return nil
	default:
		return errors.New("unexpected JSON token")
	}
}

func writeJSONString(buf *bytes.Buffer, s string) {
	var tmp bytes.Buffer
	enc := json.NewEncoder(&tmp)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	b := bytes.TrimSuffix(tmp.Bytes(), []byte("\n"))
	buf.Write(b)
}

// parseStrictObject parses raw as a single JSON object with no duplicate keys
// at any depth and no trailing bytes.
func parseStrictObject(raw []byte) (map[string]json.RawMessage, bool) {
	if _, err := CanonicalJSON(raw); err != nil {
		return nil, false
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, false
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil || obj == nil {
		return nil, false
	}
	return obj, true
}

// NewObserver wraps rc so every byte passes through immediately with zero
// holdback while passively observing HTTP 200 JSON or SSE tools/list responses.
func NewObserver(rc io.ReadCloser, cache *SchemaCache, credID, stamp, contentType string) io.ReadCloser {
	if rc == nil || cache == nil {
		return rc
	}
	media := strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))
	switch media {
	case "application/json":
		return &jsonObserver{ReadCloser: rc, cache: cache, credID: credID, stamp: stamp}
	case "text/event-stream":
		return &sseObserver{ReadCloser: rc, cache: cache, credID: credID, stamp: stamp}
	default:
		return rc
	}
}

type jsonObserver struct {
	io.ReadCloser
	cache    *SchemaCache
	credID   string
	stamp    string
	buf      []byte
	overflow bool
	done     bool
}

func (o *jsonObserver) Read(p []byte) (int, error) {
	n, err := o.ReadCloser.Read(p)
	if n > 0 && !o.overflow && !o.done {
		if len(o.buf)+n > MaxObservedResponseBytes {
			o.overflow = true
			o.buf = nil
		} else {
			o.buf = append(o.buf, p[:n]...)
		}
	}
	if errors.Is(err, io.EOF) && !o.done {
		o.done = true
		if !o.overflow && len(o.buf) > 0 {
			o.cache.ObserveToolsList(o.credID, o.stamp, o.buf)
		}
		o.buf = nil
	}
	return n, err
}

func (o *jsonObserver) Close() error {
	o.done = true
	o.buf = nil
	return o.ReadCloser.Close()
}

type sseObserver struct {
	io.ReadCloser
	cache    *SchemaCache
	credID   string
	stamp    string
	lineBuf  []byte
	dataBuf  bytes.Buffer
	hasData  bool
	overflow bool
}

func (o *sseObserver) Read(p []byte) (int, error) {
	n, err := o.ReadCloser.Read(p)
	if n > 0 {
		o.feed(p[:n])
	}
	if errors.Is(err, io.EOF) {
		if len(o.lineBuf) > 0 {
			o.processLine(o.lineBuf)
			o.lineBuf = nil
		}
		o.flushEvent()
	}
	return n, err
}

func (o *sseObserver) feed(chunk []byte) {
	for len(chunk) > 0 {
		idx := bytes.IndexByte(chunk, '\n')
		if idx < 0 {
			if !o.overflow {
				if len(o.lineBuf)+len(chunk) > MaxObservedResponseBytes {
					o.overflow = true
					o.lineBuf = nil
					o.dataBuf.Reset()
					o.hasData = false
				} else {
					o.lineBuf = append(o.lineBuf, chunk...)
				}
			}
			return
		}
		line := chunk[:idx]
		chunk = chunk[idx+1:]
		if len(o.lineBuf) > 0 {
			if !o.overflow {
				if len(o.lineBuf)+len(line) > MaxObservedResponseBytes {
					o.overflow = true
				} else {
					o.lineBuf = append(o.lineBuf, line...)
					o.processLine(o.lineBuf)
				}
			}
			o.lineBuf = nil
			continue
		}
		o.processLine(line)
	}
}

func (o *sseObserver) processLine(line []byte) {
	line = bytes.TrimSuffix(line, []byte("\r"))
	if len(line) == 0 {
		o.flushEvent()
		return
	}
	if o.overflow {
		return
	}
	if after, ok := bytes.CutPrefix(line, []byte("data:")); ok {
		if len(after) > 0 && after[0] == ' ' {
			after = after[1:]
		}
		if o.dataBuf.Len()+len(after)+1 > MaxObservedResponseBytes {
			o.overflow = true
			o.dataBuf.Reset()
			o.hasData = false
			return
		}
		if o.hasData {
			o.dataBuf.WriteByte('\n')
		}
		o.dataBuf.Write(after)
		o.hasData = true
	}
}

func (o *sseObserver) flushEvent() {
	if !o.overflow && o.hasData {
		o.cache.ObserveToolsList(o.credID, o.stamp, o.dataBuf.Bytes())
	}
	o.dataBuf.Reset()
	o.hasData = false
	o.overflow = false
}

func (o *sseObserver) Close() error {
	o.lineBuf = nil
	o.dataBuf.Reset()
	o.hasData = false
	return o.ReadCloser.Close()
}
