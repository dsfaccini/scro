package proxy

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/dsfaccini/scro/proxy/internal/redact"
	"github.com/dsfaccini/scro/proxy/internal/sigv4"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
)

// Redacted replaces a secret in a scrubbed response.
const Redacted = "[scro:redacted]"

// newRedactor compiles secrets into a multi-encoding Redactor replacing
// leftmost-longest matches with Redacted.
func newRedactor(secrets ...[]byte) *redact.Redactor {
	return redact.New(redact.Spec{Seeds: secrets}, []byte(Redacted))
}

// newRedactorSpec compiles spec into a Redactor replacing leftmost-longest
// matches with Redacted.
func newRedactorSpec(spec redact.Spec) *redact.Redactor {
	return redact.New(spec, []byte(Redacted))
}

// compileRedactor compiles spec through p.redactors while bounding the wait
// by p.cfg.GateTimeout (counting time the machine sleeps), proxy shutdown, and (when non-nil) windowEnd.
func (p *Proxy) compileRedactor(ctx context.Context, spec redact.Spec, windowEnd <-chan struct{}) (*redact.Redactor, func(), error) {
	timeoutCtx, cancelTimeout := vault.WithSuspendTimeout(ctx, p.clock, p.cfg.GateTimeout)
	defer cancelTimeout()
	compileCtx, cancelStop := p.stopContext(timeoutCtx, windowEnd)
	defer cancelStop()
	return p.redactors.Compile(compileCtx, spec, []byte(Redacted))
}

// newScrubReader wraps r with a streaming Redactor. When red is nil or empty,
// it still returns a passthrough *redact.Reader.
func newScrubReader(r io.Reader, red *redact.Redactor) *redact.Reader {
	return red.NewReader(r)
}

// acquireScrubReader wraps r with a pooled streaming Redactor. Callers must
// call Release on the returned Reader when finished.
func acquireScrubReader(r io.Reader, red *redact.Redactor) *redact.Reader {
	return red.AcquireReader(r)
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

// WireSpec returns the owned slices to clear on teardown and the redact.Spec
// for this injection (D84). For SchemeBasic it puts the raw secret and
// "{name}:{secret}" in Seeds (so secrets of at least redact.MinEncodedLen bytes
// receive full multi-encoding expansion) and base64("{name}:{secret}") in
// Literals (so short secrets are still matched in wire form without
// double-encoding). For all other schemes every wire form is placed in Seeds.
func WireSpec(inj store.Injection, secret []byte, signature string) ([][]byte, redact.Spec) {
	if len(secret) == 0 {
		return nil, redact.Spec{}
	}
	if inj.Scheme == store.SchemeBasic {
		pair := append([]byte(inj.Name+":"), secret...)
		enc := make([]byte, base64.StdEncoding.EncodedLen(len(pair)))
		base64.StdEncoding.Encode(enc, pair)
		sec := bytes.Clone(secret)
		forms := [][]byte{enc, pair, sec}
		spec := redact.Spec{
			Seeds:    [][]byte{pair, sec},
			Literals: [][]byte{enc},
		}
		return forms, spec
	}
	forms := longestFirst(WireForms(inj, secret, signature))
	return forms, redact.Spec{Seeds: forms}
}

// clearAll zeroes every slice.
func clearAll(b [][]byte) {
	for _, s := range b {
		clear(s)
	}
}

// hopByHop are response header names that never pass through the proxy.
var hopByHop = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
	"Te", "Trailer", "Transfer-Encoding", "Upgrade", "Content-Length",
}

// scrubHeader copies an upstream response header without hop-by-hop fields and
// with each match from red replaced in every value. A field whose name matches
// any pattern in red is dropped.
func scrubHeader(h http.Header, red *redact.Redactor) http.Header {
	out := h.Clone()
	for _, f := range out.Values("Connection") {
		for _, name := range strings.Split(f, ",") {
			out.Del(strings.TrimSpace(name))
		}
	}
	for _, name := range hopByHop {
		out.Del(name)
	}
	if red.Empty() {
		return out
	}
	for name, vals := range out {
		if red.Contains([]byte(name)) {
			delete(out, name)
			continue
		}
		for i, v := range vals {
			vals[i] = red.RedactString(v)
		}
	}
	return out
}
