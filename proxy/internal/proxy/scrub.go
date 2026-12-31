package proxy

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/dsfaccini/scro/proxy/internal/sigv4"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// Redacted replaces a secret in a scrubbed response.
const Redacted = "[scro:redacted]"

// scrubReader streams r with every occurrence of each secret replaced by
// Redacted. It holds back the bytes that could start an occurrence split across
// reads: the last len(longest secret)-1 bytes, and when no secret contains '\n'
// only those after the last '\n'. The held length never depends on the secrets'
// content, so the size or timing of what leaves cannot probe for a secret
// prefix. Its buffers live as long as it does, and reset starts it on another
// source, so one scrubReader serves every message of a carried socket.
type scrubReader struct {
	r       io.Reader
	secrets [][]byte
	keep    int
	// lineSafe: no secret contains '\n', so no occurrence spans one.
	lineSafe bool
	carry    []byte
	out      []byte
	err      error
	buf      []byte
	// work holds carry and the bytes of the last read, which redact scrubs.
	work []byte
}

func newScrubReader(r io.Reader, secrets ...[]byte) *scrubReader {
	s := &scrubReader{r: r, buf: make([]byte, 32<<10), secrets: longestFirst(secrets), lineSafe: true}
	if len(s.secrets) > 0 {
		s.keep = len(s.secrets[0]) - 1
	}
	for _, sec := range s.secrets {
		s.lineSafe = s.lineSafe && bytes.IndexByte(sec, '\n') < 0
	}
	return s
}

// holdBack returns how many trailing bytes of scrubbed data wait for the next
// read. An occurrence that starts before them is complete in data, so it was
// replaced: one that starts more than keep bytes from the end fits in data, and
// one that starts at or before the last '\n' ends before it.
func (s *scrubReader) holdBack(data []byte) int {
	h := min(s.keep, len(data))
	if s.lineSafe {
		h = min(h, len(data)-1-bytes.LastIndexByte(data, '\n'))
	}
	return h
}

// longestFirst returns the non-empty secrets, longest first, so a wire form
// such as "token {secret}" is replaced whole before the bare secret inside it.
func longestFirst(secrets [][]byte) [][]byte {
	out := slices.DeleteFunc(slices.Clone(secrets), func(s []byte) bool { return len(s) == 0 })
	slices.SortStableFunc(out, func(a, b []byte) int { return cmp.Compare(len(b), len(a)) })
	return out
}

// WireForms returns what a response is scrubbed of for this injection (D84),
// longest first: the value Inject sends when it differs from the secret —
// "Bearer {secret}", "token {secret}", "Key {secret}", "FlyV1 {secret}" or
// base64("{name}:{secret}") — then the secret. For flyv1 it also returns each
// macaroon of the comma-separated secret, any of which a holder can attenuate
// offline (docs/design/fly.md §2.2). For sigv4 it is the signature Inject
// returned, the secret access key and the access key id
// (docs/design/aws-proxy.md §8). The caller clears each slice when the
// request is done.
func WireForms(inj store.Injection, secret []byte, signature string) [][]byte {
	if len(secret) == 0 {
		return nil
	}
	var out [][]byte
	switch inj.Scheme {
	case store.SchemeBearer, store.SchemeGoogleOAuth, store.SchemeAzureOAuth, store.SchemeMCPOAuth:
		out = append(out, append([]byte("Bearer "), secret...))
	case store.SchemeToken:
		out = append(out, append([]byte("token "), secret...))
	case store.SchemeKey:
		out = append(out, append([]byte("Key "), secret...))
	case store.SchemeFlyV1:
		out = append(out, append([]byte("FlyV1 "), secret...))
		if parts := bytes.Split(secret, []byte(",")); len(parts) > 1 {
			for _, part := range parts {
				out = append(out, bytes.Clone(part))
			}
		}
	case store.SchemeBasic:
		pair := append([]byte(inj.Name+":"), secret...)
		enc := make([]byte, base64.StdEncoding.EncodedLen(len(pair)))
		base64.StdEncoding.Encode(enc, pair)
		clear(pair)
		out = append(out, enc)
	case store.SchemeSigV4:
		if key, err := sigv4.ParseSecretOn(inj.Host, secret); err == nil {
			return longestFirst([][]byte{[]byte(signature), bytes.Clone(key.SecretAccessKey()), bytes.Clone(key.AccessKeyID())})
		}
	}
	return append(out, bytes.Clone(secret))
}

// clearAll zeroes every slice.
func clearAll(b [][]byte) {
	for _, s := range b {
		clear(s)
	}
}

// reset starts s on r, as newScrubReader would, keeping its buffers.
func (s *scrubReader) reset(r io.Reader) {
	s.r, s.carry, s.out, s.err = r, s.carry[:0], nil, nil
}

func (s *scrubReader) Read(p []byte) (int, error) {
	for len(s.out) == 0 {
		if s.err != nil {
			return 0, s.err
		}
		n, err := s.r.Read(s.buf)
		s.work = append(append(s.work[:0], s.carry...), s.buf[:n]...)
		data := redact(s.work, s.secrets)
		s.carry = s.carry[:0]
		if err != nil {
			s.out, s.err = data, err
			break
		}
		cut := len(data) - s.holdBack(data)
		s.out = data[:cut]
		s.carry = append(s.carry, data[cut:]...)
	}
	n := copy(p, s.out)
	s.out = s.out[n:]
	if len(s.out) == 0 && s.err != nil {
		return n, s.err
	}
	return n, nil
}

// redact returns data with every occurrence of each secret replaced by
// Redacted, in the order given, which is longest first wherever a scrub reads
// it. It scrubs a whole buffer, such as a control frame's payload, with no
// reader and no carry. It returns data itself, not a copy, when no secret
// occurs in it.
func redact(data []byte, secrets [][]byte) []byte {
	for _, sec := range secrets {
		if bytes.Contains(data, sec) {
			data = bytes.ReplaceAll(data, sec, []byte(Redacted))
		}
	}
	return data
}

// hopByHop are response header names that never pass through the proxy.
var hopByHop = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
	"Te", "Trailer", "Transfer-Encoding", "Upgrade", "Content-Length",
}

// scrubHeader copies an upstream response header without hop-by-hop fields and
// with each secret replaced in every value. A field whose name contains a
// secret is dropped.
func scrubHeader(h http.Header, secrets ...[]byte) http.Header {
	out := h.Clone()
	for _, f := range out.Values("Connection") {
		for _, name := range strings.Split(f, ",") {
			out.Del(strings.TrimSpace(name))
		}
	}
	for _, name := range hopByHop {
		out.Del(name)
	}
	secrets = longestFirst(secrets)
	for name, vals := range out {
		for _, sec := range secrets {
			if strings.Contains(name, string(sec)) {
				delete(out, name)
				break
			}
			for i, v := range vals {
				vals[i] = strings.ReplaceAll(v, string(sec), Redacted)
			}
		}
	}
	return out
}
