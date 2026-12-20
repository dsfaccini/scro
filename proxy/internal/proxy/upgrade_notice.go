package proxy

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"
)

const UpgradeAgentHost = "scro.agent"

var upgradeVersion = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}$`)

type upgradeNotice struct {
	agent   tls.Certificate
	message string
	body    []byte
}

func upgradeNoticeMessage(version string) string {
	return "scro is updating to " + version + ". It will answer again shortly. Run scro vault wait."
}

// ServeUpgradeNotice serves an update refusal with the supplied leaf credentials.
// A nil outer certificate means the installed proxy uses plaintext CONNECT.
func ServeUpgradeNotice(listener net.Listener, outer *tls.Certificate, agent tls.Certificate, version string) error {
	if !upgradeVersion.MatchString(version) {
		return errors.New("invalid update version")
	}
	if agent.Leaf == nil || agent.Leaf.VerifyHostname(UpgradeAgentHost) != nil {
		return errors.New("upgrade notice needs the scro.agent certificate")
	}
	message := upgradeNoticeMessage(version)
	body, err := json.Marshal(struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}{Error: "updating", Message: message})
	if err != nil {
		return err
	}
	if outer != nil {
		if outer.Leaf == nil {
			return errors.New("upgrade notice needs the installed proxy certificate")
		}
		listener = tls.NewListener(listener, noticeTLS(*outer, false))
	}
	server := &http.Server{
		ReadHeaderTimeout: handshakeTimeout,
		WriteTimeout:      handshakeTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          log.New(io.Discard, "", 0),
		Handler:           upgradeNotice{agent: agent, message: message, body: body},
	}
	return server.Serve(listener)
}

func noticeTLS(certificate tls.Certificate, requireSNI bool) *tls.Config {
	return &tls.Config{
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if requireSNI && !strings.EqualFold(hello.ServerName, UpgradeAgentHost) ||
				hello.ServerName != "" && certificate.Leaf.VerifyHostname(hello.ServerName) != nil {
				return nil, errors.New("SNI is outside the installed upgrade notice identities")
			}
			return &certificate, nil
		},
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
	}
}

func (n upgradeNotice) response(request *http.Request) *http.Response {
	return &http.Response{
		Status:        "503 " + n.message,
		StatusCode:    http.StatusServiceUnavailable,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Request:       request,
		Header:        http.Header{"Content-Type": {"application/json"}, "Cache-Control": {"no-store"}, "Retry-After": {"5"}},
		ContentLength: int64(len(n.body)),
		Body:          io.NopCloser(bytes.NewReader(n.body)),
		Close:         true,
	}
}

func (n upgradeNotice) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		for key, values := range n.response(r).Header {
			w.Header()[key] = values
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write(n.body)
		return
	}
	conn, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(handshakeTimeout))
	if !strings.EqualFold(r.URL.Host, UpgradeAgentHost+":443") {
		// Some clients only display the CONNECT status line and discard its body.
		_ = n.response(r).Write(conn)
		return
	}
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	client := &bufferedConn{Conn: conn, r: rw.Reader}
	tunnel := tls.Server(client, noticeTLS(n.agent, true))
	reader := bufio.NewReaderSize(tunnel, maxHeaderBytes)
	if _, err := peekHead(reader); err != nil {
		return
	}
	request, err := http.ReadRequest(reader)
	if err != nil {
		return
	}
	_ = n.response(request).Write(tunnel)
}
