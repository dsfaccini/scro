package wsframe_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"unicode/utf8"

	"github.com/dsfaccini/scro/proxy/internal/testing/wsframetest"
	"github.com/dsfaccini/scro/proxy/internal/wsframe"
)

const (
	secret = "sk-live-0123456789abcdef"
	marker = "[x]"
)

// holdScrub replaces each occurrence of old with repl, holding back
// len(old)-1 bytes until its source returns an error, as the proxy process's
// scrub does.
type holdScrub struct {
	r         io.Reader
	old, repl []byte
	buf       []byte
	carry     []byte
	out       []byte
	err       error
}

func scrubber(old, repl string) func(io.Reader) io.Reader {
	return func(r io.Reader) io.Reader {
		return &holdScrub{r: r, old: []byte(old), repl: []byte(repl), buf: make([]byte, 7)}
	}
}

func (s *holdScrub) Read(p []byte) (int, error) {
	for len(s.out) == 0 {
		if s.err != nil {
			return 0, s.err
		}
		n, err := s.r.Read(s.buf)
		data := bytes.ReplaceAll(append(s.carry, s.buf[:n]...), s.old, s.repl)
		s.carry = nil
		if err != nil {
			s.out, s.err = data, err
			break
		}
		cut := len(data) - min(len(s.old)-1, len(data))
		s.out, s.carry = data[:cut], bytes.Clone(data[cut:])
	}
	n := copy(p, s.out)
	s.out = s.out[n:]
	if len(s.out) == 0 && s.err != nil {
		return n, s.err
	}
	return n, nil
}

func identity(r io.Reader) io.Reader { return r }

func frame(fin bool, op wsframe.Opcode, payload string) []byte {
	return wsframetest.Encode(wsframetest.Frame{Fin: fin, Op: op, Payload: []byte(payload)})
}

func closeFrame(code uint16, reason string) []byte {
	return frame(true, wsframe.OpClose, string(binary.BigEndian.AppendUint16(nil, code))+reason)
}

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i % 251)
	}
	return b
}

func pump(scrub func(io.Reader) io.Reader, src io.Reader) ([]byte, uint16, error) {
	var out bytes.Buffer
	code, err := (&wsframe.Pump{Scrub: scrub}).Run(src, wsframe.NewWriter(&out))
	return out.Bytes(), code, err
}

// messages parses out as a server's frames and checks that every data frame
// but a message's last carries exactly MaxPayload bytes.
func messages(t *testing.T, out []byte) []wsframetest.Message {
	t.Helper()
	msgs, err := wsframetest.NewReader(bytes.NewReader(out), false).ReadAll()
	if err != nil {
		t.Fatalf("output does not parse: %v", err)
	}
	for _, m := range msgs {
		for i, f := range m.Frames {
			if i < len(m.Frames)-1 && len(f.Payload) != wsframe.MaxPayload || len(f.Payload) > wsframe.MaxPayload {
				t.Fatalf("frame %d of %d carries %d bytes", i, len(m.Frames), len(f.Payload))
			}
		}
	}
	return msgs
}

func TestAcceptKey(t *testing.T) {
	// RFC 6455 §1.3.
	if got := wsframe.AcceptKey("dGhlIHNhbXBsZSBub25jZQ=="); got != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		t.Fatalf("AcceptKey = %q", got)
	}
}

func TestValidKey(t *testing.T) {
	for key, want := range map[string]bool{
		"dGhlIHNhbXBsZSBub25jZQ==":     true,
		"AAAAAAAAAAAAAAAAAAAAAA==":     true,
		"":                             false,
		"dGhlIHNhbXBsZSBub25jZQ":       false,
		"dGhlIHNhbXBsZSBub25j":         false,
		"dGhlIHNhbXBsZSBub25jZQ==AAAA": false,
		"AAAAAAAAAAAAAAAAAAAAAAA=":     false,
		"dGhlIHNhbXBsZSBub25jZ!==":     false,
		"dGhlIHNhbXBsZSBub25j\nZQ=":    false,
		"dGhlIHNhbXBsZSBub25jZQ==\n":   false,
	} {
		if got := wsframe.ValidKey(key); got != want {
			t.Errorf("ValidKey(%q) = %t, want %t", key, got, want)
		}
	}
}

// TestRefused: each frame shape a server must not send ends the pump with a
// *ProtocolError, and what it wrote before still parses.
func TestRefused(t *testing.T) {
	enc := wsframetest.Encode
	type F = wsframetest.Frame
	long := strings.Repeat("x", 126)
	for _, tt := range []struct {
		name   string
		src    []byte
		reason string
	}{
		{"masked", enc(F{Fin: true, Op: wsframe.OpText, Masked: true, Payload: []byte("hi")}), "masked"},
		{"masked control", enc(F{Fin: true, Op: wsframe.OpPing, Masked: true}), "masked"},
		{"rsv1", enc(F{Fin: true, RSV: 4, Op: wsframe.OpText, Payload: []byte("hi")}), "RSV"},
		{"rsv2", enc(F{Fin: true, RSV: 2, Op: wsframe.OpText, Payload: []byte("hi")}), "RSV"},
		{"rsv3", enc(F{Fin: true, RSV: 1, Op: wsframe.OpText, Payload: []byte("hi")}), "RSV"},
		{"opcode 3", enc(F{Fin: true, Op: 0x3}), "unknown opcode"},
		{"opcode 7", enc(F{Fin: true, Op: 0x7}), "unknown opcode"},
		{"opcode b", enc(F{Fin: true, Op: 0xB}), "unknown opcode"},
		{"opcode f", enc(F{Fin: true, Op: 0xF}), "unknown opcode"},
		{"ping over 125", frame(true, wsframe.OpPing, long), "over 125"},
		{"pong over 125", frame(true, wsframe.OpPong, long), "over 125"},
		{"close over 125", closeFrame(1000, long), "over 125"},
		{"fragmented ping", frame(false, wsframe.OpPing, "p"), "fragmented control"},
		{"fragmented close", enc(F{Op: wsframe.OpClose}), "fragmented control"},
		{"close of 1 byte", frame(true, wsframe.OpClose, "\x03"), "1-byte"},
		{"continuation with no message", frame(true, wsframe.OpContinuation, "x"), "no message open"},
		{"continuation after a message", cat(frame(true, wsframe.OpText, "a"), frame(true, wsframe.OpContinuation, "b")), "no message open"},
		{"text inside a message", cat(frame(false, wsframe.OpText, "a"), frame(true, wsframe.OpText, "b")), "while a message is open"},
		{"binary inside a message", cat(frame(false, wsframe.OpText, "a"), frame(true, wsframe.OpBinary, "b")), "while a message is open"},
		{"masked continuation", cat(frame(false, wsframe.OpText, "a"), enc(F{Fin: true, Op: wsframe.OpContinuation, Masked: true, Payload: []byte("b")})), "masked"},
		{"fragmented ping inside a message", cat(frame(false, wsframe.OpText, "a"), frame(false, wsframe.OpPing, "")), "fragmented control"},
		{"64-bit length with its top bit", []byte{0x82, 127, 0x80, 0, 0, 0, 0, 0, 0, 1}, "top bit"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			out, code, err := pump(identity, bytes.NewReader(tt.src))
			if perr, ok := errors.AsType[*wsframe.ProtocolError](err); !ok || code != 0 || !strings.Contains(perr.Reason, tt.reason) {
				t.Fatalf("Run = %d, %v; want a *ProtocolError on %q", code, err, tt.reason)
			}
			messages(t, out)
		})
	}
}

// TestRoundTrip: with an identity scrub every message comes out byte for byte,
// re-framed at MaxPayload, and the pump returns io.EOF at the source's end.
func TestRoundTrip(t *testing.T) {
	const max = wsframe.MaxPayload
	big := pattern(100 << 10)
	type msg struct {
		op      wsframe.Opcode
		payload []byte
		frames  int
	}
	for _, tt := range []struct {
		name string
		src  []byte
		want []msg
	}{
		{"single frame", frame(true, wsframe.OpText, "hello"), []msg{{wsframe.OpText, []byte("hello"), 1}}},
		{"binary", wsframetest.EncodeMessage(wsframe.OpBinary, pattern(300), 0, false), []msg{{wsframe.OpBinary, pattern(300), 1}}},
		{"fragmented", cat(frame(false, wsframe.OpText, "hel"), frame(false, wsframe.OpContinuation, "lo"), frame(true, wsframe.OpContinuation, "!")), []msg{{wsframe.OpText, []byte("hello!"), 1}}},
		{"empty", frame(true, wsframe.OpText, ""), []msg{{wsframe.OpText, nil, 1}}},
		{"empty fragments", cat(frame(false, wsframe.OpBinary, ""), frame(true, wsframe.OpContinuation, "")), []msg{{wsframe.OpBinary, nil, 1}}},
		{"exactly MaxPayload", wsframetest.EncodeMessage(wsframe.OpBinary, big[:max], 0, false), []msg{{wsframe.OpBinary, big[:max], 1}}},
		{"MaxPayload plus one", wsframetest.EncodeMessage(wsframe.OpBinary, big[:max+1], 0, false), []msg{{wsframe.OpBinary, big[:max+1], 2}}},
		{"twice MaxPayload", wsframetest.EncodeMessage(wsframe.OpBinary, big[:2*max], 0, false), []msg{{wsframe.OpBinary, big[:2*max], 2}}},
		{"over MaxPayload in one frame", wsframetest.EncodeMessage(wsframe.OpBinary, big, 0, false), []msg{{wsframe.OpBinary, big, 4}}},
		{"over MaxPayload in fragments", wsframetest.EncodeMessage(wsframe.OpText, big, 10<<10, false), []msg{{wsframe.OpText, big, 4}}},
		{"sequence", cat(
			frame(true, wsframe.OpText, "one"),
			frame(true, wsframe.OpPing, strings.Repeat("p", 125)),
			frame(true, wsframe.OpPong, ""),
			frame(true, wsframe.OpBinary, "two"),
		), []msg{
			{wsframe.OpText, []byte("one"), 1},
			{wsframe.OpPing, []byte(strings.Repeat("p", 125)), 1},
			{wsframe.OpPong, nil, 1},
			{wsframe.OpBinary, []byte("two"), 1},
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			out, code, err := pump(identity, bytes.NewReader(tt.src))
			if !errors.Is(err, io.EOF) || code != 0 {
				t.Fatalf("Run = %d, %v; want io.EOF", code, err)
			}
			got := messages(t, out)
			if len(got) != len(tt.want) {
				t.Fatalf("%d messages, want %d", len(got), len(tt.want))
			}
			for i, w := range tt.want {
				if got[i].Op != w.op || !bytes.Equal(got[i].Payload, w.payload) || len(got[i].Frames) != w.frames {
					t.Errorf("message %d: op %v, %d bytes in %d frames; want op %v, %d bytes in %d frames",
						i, got[i].Op, len(got[i].Payload), len(got[i].Frames), w.op, len(w.payload), w.frames)
				}
			}
		})
	}
}

// TestScrub: a secret in one frame, split across continuations, split around
// a control frame, and in a control frame comes out replaced, and the output
// still parses.
func TestScrub(t *testing.T) {
	pad := strings.Repeat("a", wsframe.MaxPayload-1)
	for _, tt := range []struct {
		name string
		src  []byte
		want []string
	}{
		{"one frame", frame(true, wsframe.OpText, "token="+secret+" end"), []string{"token=" + marker + " end"}},
		{"two continuations", cat(frame(false, wsframe.OpText, "a "+secret[:10]), frame(true, wsframe.OpContinuation, secret[10:]+" b")), []string{"a " + marker + " b"}},
		{"around a ping", cat(
			frame(false, wsframe.OpText, "a "+secret[:5]),
			frame(true, wsframe.OpPing, "p"),
			frame(false, wsframe.OpContinuation, secret[5:15]),
			frame(true, wsframe.OpContinuation, secret[15:]+" b"),
		), []string{"p", "a " + marker + " b"}},
		{"ping", frame(true, wsframe.OpPing, "x"+secret), []string{"x" + marker}},
		{"pong", frame(true, wsframe.OpPong, secret+secret), []string{marker + marker}},
		{"across the output's frame boundary", frame(true, wsframe.OpBinary, pad+secret+"bb"), []string{pad + marker + "bb"}},
		{"each message is its own stream", cat(frame(true, wsframe.OpText, secret[:12]), frame(true, wsframe.OpText, secret[12:])), []string{secret[:12], secret[12:]}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			out, _, err := pump(scrubber(secret, marker), bytes.NewReader(tt.src))
			if !errors.Is(err, io.EOF) {
				t.Fatalf("Run: %v", err)
			}
			if len(tt.want) == 1 && bytes.Contains(out, []byte(secret)) {
				t.Fatal("the secret reached the client")
			}
			got := messages(t, out)
			if len(got) != len(tt.want) {
				t.Fatalf("%d messages, want %d", len(got), len(tt.want))
			}
			for i, w := range tt.want {
				if string(got[i].Payload) != w {
					t.Errorf("message %d = %.80q, want %.80q", i, got[i].Payload, w)
				}
			}
		})
	}
}

// TestScrubClose: a secret in the source's close reason comes out replaced,
// and Run returns the code.
func TestScrubClose(t *testing.T) {
	out, code, err := pump(scrubber(secret, marker), bytes.NewReader(closeFrame(4001, "bad key "+secret)))
	if err != nil || code != 4001 {
		t.Fatalf("Run = %d, %v", code, err)
	}
	got := messages(t, out)
	if len(got) != 1 || got[0].Op != wsframe.OpClose || string(got[0].Payload) != "\x0f\xa1bad key "+marker {
		t.Fatalf("got %+v", got)
	}
}

// TestControlCut: a control payload the scrub lengthens is cut to 125 bytes,
// a close frame's after its code on a UTF-8 boundary.
func TestControlCut(t *testing.T) {
	grow := scrubber("SECRET", "[scro:redacted]")
	out, _, err := pump(grow, bytes.NewReader(frame(true, wsframe.OpPing, strings.Repeat("SECRET.", 17))))
	if !errors.Is(err, io.EOF) {
		t.Fatalf("Run: %v", err)
	}
	got := messages(t, out)
	if len(got) != 1 || len(got[0].Payload) != 125 || strings.Contains(string(got[0].Payload), "SECRET") {
		t.Fatalf("ping = %q", got[0].Payload)
	}

	// 15 + 1 + 114 reason bytes after the scrub: byte 123 is the second of an "é".
	reason := "SECRET" + "x" + strings.Repeat("é", 57)
	out, code, err := pump(grow, bytes.NewReader(closeFrame(4001, reason)))
	if err != nil || code != 4001 {
		t.Fatalf("Run = %d, %v", code, err)
	}
	got = messages(t, out)
	p := got[0].Payload
	if len(got) != 1 || len(p) != 124 || binary.BigEndian.Uint16(p) != 4001 || !utf8.Valid(p[2:]) || strings.Contains(string(p), "SECRET") {
		t.Fatalf("close = %q", p)
	}
}

// TestScrubControl: with ScrubControl set, each control payload goes through
// it and never through Scrub, which still takes every data message; a payload
// it lengthens is cut to 125 bytes.
func TestScrubControl(t *testing.T) {
	var streams atomic.Int32
	p := &wsframe.Pump{
		Scrub: func(r io.Reader) io.Reader {
			streams.Add(1)
			return scrubber(secret, marker)(r)
		},
		ScrubControl: func(b []byte) []byte { return bytes.ReplaceAll(b, []byte(secret), []byte(strings.Repeat("#", 200))) },
	}
	src := cat(frame(true, wsframe.OpPing, "a"+secret), frame(true, wsframe.OpText, "t "+secret), closeFrame(4001, "k "+secret))
	var out bytes.Buffer
	code, err := p.Run(bytes.NewReader(src), wsframe.NewWriter(&out))
	if err != nil || code != 4001 {
		t.Fatalf("Run = %d, %v", code, err)
	}
	if streams.Load() != 1 {
		t.Fatalf("Scrub ran %d times, want once for the one data message", streams.Load())
	}
	got := messages(t, out.Bytes())
	if len(got) != 3 || string(got[0].Payload) != "a"+strings.Repeat("#", 124) || string(got[1].Payload) != "t "+marker ||
		len(got[2].Payload) != 125 || binary.BigEndian.Uint16(got[2].Payload) != 4001 || bytes.Contains(out.Bytes(), []byte(secret)) {
		t.Fatalf("got %+v", got)
	}
}

// TestSourceClose: Run returns the code of the close frame it carried, and
// a close inside a message drops what the message held.
func TestSourceClose(t *testing.T) {
	for _, tt := range []struct {
		name string
		src  []byte
		code uint16
		want []byte
	}{
		{"with a reason", cat(closeFrame(1000, "bye"), frame(true, wsframe.OpText, "after")), 1000, closeFrame(1000, "bye")},
		{"with no code", frame(true, wsframe.OpClose, ""), wsframe.CloseNoStatus, frame(true, wsframe.OpClose, "")},
		{"inside a message", cat(frame(false, wsframe.OpText, "abc "+secret[:6]), closeFrame(1001, ""), frame(true, wsframe.OpContinuation, "def")), 1001, closeFrame(1001, "")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			out, code, err := pump(scrubber(secret, marker), bytes.NewReader(tt.src))
			if err != nil || code != tt.code {
				t.Fatalf("Run = %d, %v; want %d", code, err, tt.code)
			}
			if !bytes.Equal(out, tt.want) {
				t.Fatalf("out = %q, want %q", out, tt.want)
			}
		})
	}
}

// TestPingBetweenFragments: a ping that arrives inside a message larger than
// MaxPayload goes out between the message's output frames, and the message
// is whole.
func TestPingBetweenFragments(t *testing.T) {
	data := pattern(50 << 10)
	src := cat(
		frame(false, wsframe.OpBinary, string(data[:40<<10])),
		frame(true, wsframe.OpPing, "p"),
		frame(true, wsframe.OpContinuation, string(data[40<<10:])),
	)
	out, _, err := pump(identity, bytes.NewReader(src))
	if !errors.Is(err, io.EOF) {
		t.Fatalf("Run: %v", err)
	}
	var ops []wsframe.Opcode
	for r := bytes.NewReader(out); r.Len() > 0; {
		f, err := wsframetest.ReadFrame(r)
		if err != nil {
			t.Fatal(err)
		}
		ops = append(ops, f.Op)
	}
	if want := []wsframe.Opcode{wsframe.OpBinary, wsframe.OpPing, wsframe.OpContinuation}; !slices.Equal(ops, want) {
		t.Fatalf("ops %v, want %v", ops, want)
	}
	got := messages(t, out)
	if len(got) != 2 || string(got[0].Payload) != "p" || !bytes.Equal(got[1].Payload, data) {
		t.Fatalf("got %d messages", len(got))
	}
}

// TestSlowSource: a source that returns one byte per read, or its last bytes
// with io.EOF, gives the same output as one that returns everything at once.
func TestSlowSource(t *testing.T) {
	src := cat(
		frame(false, wsframe.OpText, "a "+secret[:5]),
		frame(true, wsframe.OpPing, "x"+secret),
		frame(true, wsframe.OpContinuation, secret[5:]+" b"),
		wsframetest.EncodeMessage(wsframe.OpBinary, pattern(40<<10), 9000, false),
		closeFrame(1000, "done"),
	)
	fast, fastCode, fastErr := pump(scrubber(secret, marker), bytes.NewReader(src))
	slow, slowCode, slowErr := pump(scrubber(secret, marker), iotest.OneByteReader(bytes.NewReader(src)))
	if fastErr != nil || slowErr != nil || fastCode != 1000 || slowCode != 1000 {
		t.Fatalf("Run = %d, %v and %d, %v", fastCode, fastErr, slowCode, slowErr)
	}
	if !bytes.Equal(fast, slow) {
		t.Fatal("a slow source changed the output")
	}
	last := frame(true, wsframe.OpText, "a "+secret+" b")
	out, _, err := pump(scrubber(secret, marker), iotest.DataErrReader(iotest.HalfReader(bytes.NewReader(last))))
	if !errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("Run with the last bytes beside io.EOF: %v", err)
	}
	if got := messages(t, out); len(got) != 1 || string(got[0].Payload) != "a "+marker+" b" {
		t.Fatalf("got %q", out)
	}
	if bytes.Contains(slow, []byte(secret)) {
		t.Fatal("the secret reached the client")
	}
	if got := messages(t, slow); len(got) != 4 {
		t.Fatalf("%d messages", len(got))
	}
}

// TestTruncated: a source that ends inside a frame or a message ends the
// pump with io.ErrUnexpectedEOF, and nothing of the cut message is written,
// so the scrub's held tail never leaves.
func TestTruncated(t *testing.T) {
	whole := frame(true, wsframe.OpText, "hello")
	for _, tt := range []struct {
		name string
		src  []byte
	}{
		{"inside a header", []byte{0x81}},
		{"inside an extended length", []byte{0x82, 126, 0}},
		{"inside a payload", whole[:len(whole)-2]},
		{"inside a control payload", frame(true, wsframe.OpPing, "ping")[:4]},
		{"between fragments", frame(false, wsframe.OpText, "data "+secret[:10])},
		{"after a ping inside a message", cat(frame(false, wsframe.OpText, "data "+secret[:10]), frame(true, wsframe.OpPing, ""))},
	} {
		t.Run(tt.name, func(t *testing.T) {
			out, _, err := pump(scrubber(secret, marker), bytes.NewReader(tt.src))
			if !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("Run: %v", err)
			}
			for _, m := range messages(t, out) {
				if !m.Op.Control() {
					t.Fatalf("a cut message was written: %q", m.Payload)
				}
			}
		})
	}
	if _, _, err := pump(identity, bytes.NewReader(nil)); !errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("empty source: %v", err)
	}
}

// TestStreams: the first frame of a large message leaves before the source
// has sent the rest of it.
func TestStreams(t *testing.T) {
	payload := pattern(1 << 20)
	hdr := binary.BigEndian.AppendUint64([]byte{0x82, 127}, uint64(len(payload)))
	srcR, srcW := io.Pipe()
	outR, outW := io.Pipe()
	release := make(chan struct{})
	free := sync.OnceFunc(func() { close(release) })
	t.Cleanup(func() {
		free()
		srcR.Close()
		outR.Close()
	})
	go func() {
		srcW.Write(hdr)
		srcW.Write(payload[:40<<10])
		<-release
		srcW.Write(payload[40<<10:])
		srcW.Close()
	}()
	done := make(chan error, 1)
	go func() {
		_, err := (&wsframe.Pump{Scrub: identity}).Run(srcR, wsframe.NewWriter(outW))
		outW.Close()
		done <- err
	}()
	first, err := wsframetest.ReadFrame(outR)
	if err != nil || first.Fin || first.Op != wsframe.OpBinary || !bytes.Equal(first.Payload, payload[:wsframe.MaxPayload]) {
		t.Fatalf("first frame: fin %t op %v, %d bytes, %v", first.Fin, first.Op, len(first.Payload), err)
	}
	free()
	got := first.Payload
	for {
		f, err := wsframetest.ReadFrame(outR)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, f.Payload...)
		if f.Fin {
			break
		}
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("the message changed")
	}
	if err := <-done; !errors.Is(err, io.EOF) {
		t.Fatalf("Run: %v", err)
	}
}

// TestCounters: the counters report every byte read and written, and
// Activity runs on reads.
func TestCounters(t *testing.T) {
	src := cat(frame(true, wsframe.OpText, "hello"), frame(true, wsframe.OpPing, "p"), closeFrame(1000, ""))
	var calls atomic.Int64
	p := &wsframe.Pump{Scrub: identity, Activity: func() { calls.Add(1) }}
	var out bytes.Buffer
	w := wsframe.NewWriter(&out)
	if _, err := p.Run(bytes.NewReader(src), w); err != nil {
		t.Fatal(err)
	}
	if p.BytesRead() != int64(len(src)) || w.BytesWritten() != int64(out.Len()) || calls.Load() == 0 {
		t.Fatalf("read %d of %d, wrote %d of %d, %d activity calls", p.BytesRead(), len(src), w.BytesWritten(), out.Len(), calls.Load())
	}
}

func TestNilScrub(t *testing.T) {
	if _, err := (&wsframe.Pump{}).Run(bytes.NewReader(frame(true, wsframe.OpText, "x")), wsframe.NewWriter(io.Discard)); err == nil {
		t.Fatal("Run ran with no scrub")
	}
}

// TestScrubFails: a scrub's own error ends the pump, and a scrub that ends
// before its message does is refused.
func TestScrubFails(t *testing.T) {
	failed := errors.New("scrub failed")
	src := frame(true, wsframe.OpText, "hello")
	if out, _, err := pump(func(io.Reader) io.Reader { return iotest.ErrReader(failed) }, bytes.NewReader(src)); !errors.Is(err, failed) || len(out) != 0 {
		t.Fatalf("Run: %v, wrote %q", err, out)
	}
	short := func(r io.Reader) io.Reader { return io.LimitReader(r, 2) }
	if out, _, err := pump(short, bytes.NewReader(src)); err == nil || len(out) != 0 {
		t.Fatalf("Run: %v, wrote %q", err, out)
	}
}

// failOnce writes one byte of its first write and fails it, then accepts
// every later write.
type failOnce struct {
	err    error
	failed bool
	out    bytes.Buffer
}

func (f *failOnce) Write(b []byte) (int, error) {
	if !f.failed {
		f.failed = true
		f.out.Write(b[:1])
		return 1, f.err
	}
	return f.out.Write(b)
}

// TestWriteError: a failed write ends the pump with a *WriteError, and the
// Writer returns it to every later call and writes nothing more.
func TestWriteError(t *testing.T) {
	gone := errors.New("client gone")
	dst := &failOnce{err: gone}
	w := wsframe.NewWriter(dst)
	_, err := (&wsframe.Pump{Scrub: identity}).Run(bytes.NewReader(frame(true, wsframe.OpText, "x")), w)
	if _, ok := errors.AsType[*wsframe.WriteError](err); !ok || !errors.Is(err, gone) {
		t.Fatalf("Run: %v", err)
	}
	if err := w.WriteClose(wsframe.CloseGoingAway, ""); !errors.Is(err, gone) {
		t.Fatalf("WriteClose after a failed write: %v", err)
	}
	if dst.out.Len() != 1 || w.BytesWritten() != 1 {
		t.Fatalf("wrote %q after a failed write", dst.out.Bytes())
	}
}

func TestWriteFrameRefuses(t *testing.T) {
	var out bytes.Buffer
	w := wsframe.NewWriter(&out)
	for _, tt := range []struct {
		name    string
		fin     bool
		op      wsframe.Opcode
		payload []byte
	}{
		{"fragmented ping", false, wsframe.OpPing, nil},
		{"ping over 125", true, wsframe.OpPing, make([]byte, 126)},
		{"unknown opcode", true, 0x3, nil},
	} {
		if err := w.WriteFrame(tt.fin, tt.op, tt.payload); err == nil {
			t.Errorf("%s: written", tt.name)
		}
	}
	if out.Len() != 0 || w.BytesWritten() != 0 {
		t.Fatalf("wrote %q", out.Bytes())
	}
}

// TestWriteClose: the reason is cut to 123 bytes, on a UTF-8 boundary when one
// is within reach.
func TestWriteClose(t *testing.T) {
	for _, tt := range []struct {
		name, reason string
		want         int
	}{
		{"short", "scro: vault locked: its unlock window ended", 43},
		{"empty", "", 0},
		{"ascii", strings.Repeat("a", 200), 123},
		{"two-byte runes", strings.Repeat("é", 70), 122},
		{"four-byte runes", strings.Repeat("😀", 40), 120},
		{"not UTF-8", strings.Repeat("\x80", 200), 123},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			if err := wsframe.NewWriter(&out).WriteClose(wsframe.ClosePolicyViolation, tt.reason); err != nil {
				t.Fatal(err)
			}
			got := messages(t, out.Bytes())
			p := got[0].Payload
			if len(got) != 1 || got[0].Op != wsframe.OpClose || binary.BigEndian.Uint16(p) != 1008 {
				t.Fatalf("got %q", out.Bytes())
			}
			if reason := string(p[2:]); len(reason) != tt.want || !strings.HasPrefix(tt.reason, reason) {
				t.Fatalf("reason of %d bytes, want %d", len(reason), tt.want)
			}
		})
	}
}

// TestWriterConcurrent: frames from concurrent callers never interleave.
func TestWriterConcurrent(t *testing.T) {
	var out bytes.Buffer
	w := wsframe.NewWriter(&out)
	sizes := []int{0, 1, 125, 126, 65535, 65536, 70000}
	const callers, each = 8, 20
	var wg sync.WaitGroup
	for id := range callers {
		wg.Go(func() {
			for i := range each {
				payload := bytes.Repeat([]byte{byte(id)}, sizes[i%len(sizes)])
				if err := w.WriteFrame(true, wsframe.OpBinary, payload); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Go(func() {
		for range 100 {
			w.BytesWritten()
		}
	})
	wg.Wait()
	n := 0
	for r := bytes.NewReader(out.Bytes()); r.Len() > 0; n++ {
		f, err := wsframetest.ReadFrame(r)
		if err != nil {
			t.Fatal(err)
		}
		if len(f.Payload) > 0 && !bytes.Equal(f.Payload, bytes.Repeat(f.Payload[:1], len(f.Payload))) {
			t.Fatal("a frame holds bytes of two callers")
		}
	}
	if n != callers*each || w.BytesWritten() != int64(out.Len()) {
		t.Fatalf("%d frames, %d bytes counted of %d", n, w.BytesWritten(), out.Len())
	}
}

// TestOwnCloseDuringPump: the proxy process's own close frame, written while
// the pump carries a fragmented stream, lands between frames.
func TestOwnCloseDuringPump(t *testing.T) {
	var src []byte
	for range 50 {
		src = append(src, wsframetest.EncodeMessage(wsframe.OpBinary, pattern(70<<10), 5000, false)...)
	}
	var out bytes.Buffer
	w := wsframe.NewWriter(&out)
	third := make(chan struct{})
	reached := sync.OnceFunc(func() { close(third) })
	p := &wsframe.Pump{Scrub: identity}
	p.Activity = func() {
		if p.BytesRead() > int64(len(src)/3) {
			reached()
		}
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		defer reached()
		if _, err := p.Run(iotest.HalfReader(bytes.NewReader(src)), w); !errors.Is(err, io.EOF) {
			t.Errorf("Run: %v", err)
		}
	})
	wg.Go(func() {
		<-third
		if err := w.WriteClose(wsframe.CloseGoingAway, "scro: shutting down"); err != nil {
			t.Error(err)
		}
	})
	wg.Wait()
	closes, data := 0, 0
	for _, m := range messages(t, out.Bytes()) {
		switch {
		case m.Op == wsframe.OpClose:
			closes++
		case bytes.Equal(m.Payload, pattern(70<<10)):
			data++
		}
	}
	if closes != 1 || data != 50 {
		t.Fatalf("%d close frames and %d whole messages", closes, data)
	}
}
