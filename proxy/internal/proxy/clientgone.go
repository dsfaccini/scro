package proxy

import (
	"bufio"
	"context"
	"errors"
	"net"
	"os"
	"time"
)

// errClientGone is the cancel cause of a request whose client closed the
// connection before the response (D120).
var errClientGone = errors.New("client closed the connection")

// clientWatch notices a client that closes its terminated connection while the
// proxy process waits on the gate or upstream, and cancels that request (D120).
// It reads through the connection's bufio.Reader, so it starts only after the
// request body is read and stops before the next request head is read.
type clientWatch struct {
	conn   net.Conn
	br     *bufio.Reader
	done   chan struct{}
	cancel context.CancelCauseFunc
}

// start returns ctx, cancelled with errClientGone when the client closes the
// connection. A pipelined next request ends the watch without a cancel.
func (w *clientWatch) start(ctx context.Context) context.Context {
	ctx, w.cancel = context.WithCancelCause(ctx)
	w.done = make(chan struct{})
	go func() {
		defer close(w.done)
		if _, err := w.br.Peek(1); err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
			w.cancel(errClientGone)
		}
	}()
	return ctx
}

// stop ends a started watch. bufio.Reader does not keep the deadline error, so
// the next read sees the connection as it was.
func (w *clientWatch) stop() {
	if w.done == nil {
		return
	}
	w.conn.SetReadDeadline(time.Unix(1, 0))
	<-w.done
	w.conn.SetReadDeadline(time.Time{})
	w.cancel(nil)
	w.done = nil
}

// clientGone reports whether ctx was cancelled because the client left.
func clientGone(ctx context.Context) bool {
	return errors.Is(context.Cause(ctx), errClientGone)
}
