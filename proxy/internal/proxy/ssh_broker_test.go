package proxy

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/keybox"
	"github.com/dsfaccini/scro/proxy/internal/sshbroker"
	"github.com/dsfaccini/scro/proxy/internal/sshkey"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
)

type fakeSSHBroker struct {
	caller sshbroker.Caller
	sign   sshbroker.SignRequest
	err    error
	during func(sshbroker.Caller)
	wait   func(context.Context) error
}

func (b *fakeSSHBroker) Identities(c sshbroker.Caller) ([]sshbroker.Identity, error) {
	b.caller = c
	return []sshbroker.Identity{{CredentialID: "deploy", PublicKeyBlob: []byte{1, 2}}}, b.err
}

func (b *fakeSSHBroker) Targets(sshbroker.Caller) ([]store.SSHTargetSummary, error) {
	return []store.SSHTargetSummary{{ID: "web"}}, b.err
}

func (b *fakeSSHBroker) DialCheck(context.Context, sshbroker.Caller, sshbroker.DialRequest) error {
	return b.err
}

func (b *fakeSSHBroker) Sign(ctx context.Context, c sshbroker.Caller, r sshbroker.SignRequest) ([]byte, error) {
	b.caller, b.sign = c, r
	if b.wait != nil {
		return nil, b.wait(ctx)
	}
	if b.during != nil {
		b.during(c)
	}
	return []byte("signature"), b.err
}

func (h *harness) sshDo(method, target, body string) result {
	h.t.Helper()
	conn, br := h.terminated(sshbroker.VirtualHost + ":443")
	return raw(h.t, conn, br, fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n%s", method, target, sshbroker.VirtualHost, len(body), body))
}

func sshCredential(t *testing.T, id string) store.Credential {
	t.Helper()
	k, err := sshkey.Generate(sshkey.TypeP384)
	if err != nil {
		t.Fatal(err)
	}
	meta, err := store.NewSSHKeyMeta(k.Public().AuthorizedKey(""), false, "")
	if err != nil {
		t.Fatal(err)
	}
	return store.Credential{ID: id, Gate: store.SSHGate, SSH: meta, Ciphertext: []byte("sealed")}
}

// holdSSHKey stores an SSH key that the harness's token may use, alone.
func (h *harness) holdSSHKey(id string) {
	h.t.Helper()
	h.setCredentials(sshCredential(h.t, id))
	h.setToken(func(tok *store.Token) { tok.Credentials = []string{id} })
}

func TestSSHRoutes(t *testing.T) {
	b := &fakeSSHBroker{}
	h := newHarness(t, func(c *Config) { c.SSHBroker, c.Blocks = b, &testBlocks{} })
	h.holdSSHKey("deploy")

	if r := h.sshDo("GET", "/v1/identities", ""); r.status != http.StatusOK || !strings.Contains(r.body, `"public_key_blob_b64":"AQI="`) {
		t.Errorf("identities = %d %s", r.status, r.body)
	}
	if b.caller.AgentID != agentID || b.caller.TokenID != h.tokenID || !slices.Contains(b.caller.AllowedCreds, "deploy") {
		t.Errorf("caller %+v", b.caller)
	}
	if r := h.sshDo("GET", "/v1/targets", ""); r.status != http.StatusOK || !strings.Contains(r.body, `"id":"web"`) {
		t.Errorf("targets = %d %s", r.status, r.body)
	}
	if r := h.sshDo("POST", "/v1/dial-check", `{"host":"web.example.com","port":22}`); r.status != http.StatusOK || strings.TrimSpace(r.body) != `{"ok":true,"lease_ttl_ms":15000}` {
		t.Errorf("dial-check = %d %s", r.status, r.body)
	}
	login := `{"public_key_blob_b64":"AQI=","data_b64":"AwQ=","flags":4,"session_binds":[{"host_key":"BQ==","session_id":"Bg==","signature":"Bw==","is_forwarding":true}]}`
	if r := h.sshDo("POST", "/v1/sign", login); r.status != http.StatusOK || strings.TrimSpace(r.body) != `{"signature_b64":"c2lnbmF0dXJl"}` {
		t.Errorf("sign = %d %s", r.status, r.body)
	}
	if s := b.sign; s.Flags != 4 || len(s.Binds) != 1 || !s.Binds[0].Forwarding || string(s.Data) != "\x03\x04" {
		t.Errorf("sign request %+v", s)
	}

	b.during = func(c sshbroker.Caller) {
		if err := c.CheckStillAllowed("deploy"); err != nil {
			t.Errorf("before the block: %v", err)
		}
		h.block()
		if c.CheckStillAllowed("deploy") == nil {
			t.Error("a machine blocked while its login waits may still sign")
		}
	}
	h.sshDo("POST", "/v1/sign", login)
	if r := h.sshDo("GET", "/v1/identities", ""); r.status != http.StatusForbidden || !strings.Contains(r.body, blockedText) {
		t.Errorf("a blocked machine reads %d %s", r.status, r.body)
	}
}

// TestSSHClientGoneEndsLogin: a client that closes its connection while the
// person decides ends the login, so its approval does not outlive it.
func TestSSHClientGoneEndsLogin(t *testing.T) {
	waiting, ended := make(chan struct{}), make(chan error, 1)
	b := &fakeSSHBroker{wait: func(ctx context.Context) error {
		close(waiting)
		select {
		case <-ctx.Done():
			ended <- context.Cause(ctx)
		case <-time.After(10 * time.Second):
			ended <- nil
		}
		return ctx.Err()
	}}
	h := newHarness(t, func(c *Config) { c.SSHBroker = b })
	conn, _ := h.terminated(sshbroker.VirtualHost + ":443")
	if _, err := fmt.Fprintf(conn, "POST /v1/sign HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n%s", sshbroker.VirtualHost, len(emptyLogin), emptyLogin); err != nil {
		t.Fatal(err)
	}
	<-waiting
	conn.Close()
	if err := <-ended; !errors.Is(err, errClientGone) {
		t.Fatalf("the login ended with %v, want errClientGone", err)
	}
}

// TestSSHLoginsShareAConnection: watching for the client to leave takes
// nothing from its next request.
func TestSSHLoginsShareAConnection(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.SSHBroker = &fakeSSHBroker{} })
	conn, br := h.terminated(sshbroker.VirtualHost + ":443")
	for range 3 {
		if r := raw(t, conn, br, fmt.Sprintf("POST /v1/sign HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n%s", sshbroker.VirtualHost, len(emptyLogin), emptyLogin)); r.status != http.StatusOK {
			t.Fatalf("sign = %d %s", r.status, r.body)
		}
	}
}

const emptyLogin = `{"public_key_blob_b64":"","data_b64":"","flags":0,"session_binds":[]}`

func TestSSHRefusals(t *testing.T) {
	b := &fakeSSHBroker{}
	h := newHarness(t, func(c *Config) { c.SSHBroker = b })
	for _, tc := range []struct {
		method, target, body string
		status               int
		code                 string
	}{
		{"GET", "/v1/other", "", 404, "not_found"},
		{"GET", "/v1/identities?x=1", "", 404, "not_found"},
		{"POST", "/v1/identities", "", 405, "method_not_allowed"},
		{"POST", "/v1/sign", "{", 400, "bad_request"},
		{"POST", "/v1/sign", `{"approved":true}`, 400, "bad_request"},
		{"POST", "/v1/dial-check", strings.Repeat(" ", maxSSHDialBody+1), 400, "bad_request"},
	} {
		if r := h.sshDo(tc.method, tc.target, tc.body); r.status != tc.status || !strings.Contains(r.body, `"error":"`+tc.code+`"`) {
			t.Errorf("%s %s: %d %s", tc.method, tc.target, r.status, r.body)
		}
	}
	b.err = &sshbroker.Refusal{Status: 403, Code: "hostkey_changed", Message: "another server", ApprovalID: "apr_1"}
	if r := h.sshDo("POST", "/v1/sign", emptyLogin); r.status != 403 || strings.TrimSpace(r.body) != `{"error":"hostkey_changed","message":"scro: another server","approval_id":"apr_1"}` {
		t.Errorf("refusal = %d %s", r.status, r.body)
	}
	b.err = errors.New("a detail for the log")
	if r := h.sshDo("POST", "/v1/sign", emptyLogin); r.status != 500 || strings.Contains(r.body, "detail") {
		t.Errorf("failure = %d %s", r.status, r.body)
	}
	conn, br := h.terminated(sshbroker.VirtualHost + ":443")
	h.lockVault()
	if r := raw(t, conn, br, "GET /v1/identities HTTP/1.1\r\nHost: "+sshbroker.VirtualHost+"\r\n\r\n"); r.status != 503 || !strings.Contains(r.body, `"error":"vault_`) || !strings.Contains(r.body, `"message":"scro: vault locked`) {
		t.Errorf("locked = %d %s", r.status, r.body)
	}
	h.state.mu.Lock()
	h.state.unlocked = true
	h.state.mu.Unlock()
	h.proxy.cfg.SSHBroker = nil
	if r := h.sshDo("GET", "/v1/identities", ""); r.status != 503 || !strings.Contains(r.body, "ssh_broker_disabled") {
		t.Errorf("off = %d %s", r.status, r.body)
	}
}

func TestTokenReplyNamesSSHHost(t *testing.T) {
	h := newHarness(t)
	h.holdSSHKey("deploy")
	tok := h.state.tokens[h.tokenID]
	if hosts := h.proxy.tokenReply(tok).Credentials[0].Hosts; len(hosts) != 0 {
		t.Errorf("hosts with the broker off: %v", hosts)
	}
	h.proxy.cfg.SSHBroker = &fakeSSHBroker{}
	if hosts := h.proxy.tokenReply(tok).Credentials[0].Hosts; !slices.Equal(hosts, []string{sshbroker.VirtualHost}) {
		t.Errorf("hosts %v", hosts)
	}
}

type fakeSSHOffers struct {
	err    error
	sender keybox.Sender
}

func (f *fakeSSHOffers) reply(sender keybox.Sender) (keybox.SSHOfferReply, error) {
	f.sender = sender
	return keybox.SSHOfferReply{OfferID: "abc", State: "waiting", Code: "1234 5678"}, f.err
}

func (f *fakeSSHOffers) OfferSSHKey(_ keybox.SSHKeyRequest, s keybox.Sender) (keybox.SSHOfferReply, error) {
	return f.reply(s)
}

func (f *fakeSSHOffers) OfferSSHTarget(_ store.SSHTarget, s keybox.Sender) (keybox.SSHOfferReply, error) {
	return f.reply(s)
}

func (f *fakeSSHOffers) SSHKeyOfferResult(_, tokenID string) (keybox.SSHOfferReply, error) {
	return f.reply(keybox.Sender{TokenID: tokenID})
}

func (f *fakeSSHOffers) SSHTargetOfferResult(_, tokenID string) (keybox.SSHOfferReply, error) {
	return f.reply(keybox.Sender{TokenID: tokenID})
}

func TestSSHOfferRoutes(t *testing.T) {
	h, _, _ := newKeysHarness(t)
	if r := h.intakePost("POST", "/v1/ssh-key-offers", `{"id":"a","type":"p384"}`); r.status != 503 || !strings.Contains(r.body, "ssh_broker_disabled") {
		t.Errorf("off = %d %s", r.status, r.body)
	}
	offers := &fakeSSHOffers{}
	h.proxy.cfg.SSHOffers, h.proxy.cfg.VaultOrigin = offers, "https://vault.example.com"
	for path, body := range map[string]string{
		"/v1/ssh-key-offers": `{"id":"a","type":"p384"}`, "/v1/ssh-target-offers": `{"schema":"ssh.target.v1","id":"web","label":"","env":"staging","port":0,"host_keys":[],"allowed_users":["root"],"approver_requirement":"","revision":0}`,
		"/v1/ssh-key-offers/result": `{"offer_id":"abc"}`, "/v1/ssh-target-offers/result": `{"offer_id":"abc"}`,
	} {
		offers.err = nil
		r := h.intakePost("POST", path, body)
		var reply keybox.SSHOfferReply
		if err := json.Unmarshal([]byte(r.body), &reply); err != nil || r.status != http.StatusOK || offers.sender.TokenID != h.tokenID {
			t.Errorf("%s: %d %s", path, r.status, r.body)
		}
		want := ""
		if base, isOffer := strings.CutSuffix(path, "-offers"); isOffer {
			want = "https://vault.example.com/#" + strings.TrimPrefix(base, "/v1/") + "=abc"
		}
		if reply.ReviewURL != want {
			t.Errorf("%s: review url %q, want %q", path, reply.ReviewURL, want)
		}
		if r := h.intakePost("POST", path, `{"surprise":1}`); r.status != http.StatusBadRequest {
			t.Errorf("%s with an unknown member: %d", path, r.status)
		}
		for err, status := range map[error]int{vault.ErrLocked: 503, keybox.ErrNoSSHOffer: 404, keybox.ErrSSHOffersFull: 409, errors.New("taken"): 409} {
			if offers.err = err; h.intakePost("POST", path, body).status != status {
				t.Errorf("%s: %v does not answer %d", path, err, status)
			}
		}
	}
}

func TestSSHKeyImportOffer(t *testing.T) {
	h, box, _ := newKeysHarness(t)
	key := sshCredential(t, "deploy").SSH.PublicKey
	send := func(id byte, edit func(map[string]any)) result {
		in := map[string]any{
			"offer_id": b64u([]byte(strings.Repeat(string(rune(id)), keybox.IDSize))), "preset": "ssh", "gate": "ssh", "label": "Deploy", "folder": "", "for": []string{}, "regions": []string{}, "allow": []string{}, "drop_deny": []string{},
			"ssh": map[string]any{"credential_id": "deploy", "public_key": key},
			"enc": b64u(p256(t)), "ciphertext": b64u(make([]byte, 400)),
		}
		if edit != nil {
			edit(in)
		}
		body, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		return h.intakePost("POST", offersPath, string(body))
	}
	if r := send('a', nil); r.status != http.StatusServiceUnavailable || !strings.Contains(r.body, "ssh_broker_disabled") {
		t.Fatalf("off = %d %s", r.status, r.body)
	}
	h.proxy.cfg.SSHOffers = &fakeSSHOffers{}
	if r := send('a', nil); r.status != http.StatusCreated {
		t.Fatalf("import offer = %d %s", r.status, r.body)
	}
	o, err := box.Result([]byte(strings.Repeat("a", keybox.IDSize)), h.tokenID)
	if err != nil || o.SSH == nil || o.SSH.CredentialID != "deploy" || o.Gate != store.SSHGate {
		t.Fatalf("held offer %+v %v", o, err)
	}
	for name, edit := range map[string]func(map[string]any){
		"no ssh member":  func(in map[string]any) { delete(in, "ssh") },
		"another gate":   func(in map[string]any) { in["gate"] = "" },
		"another preset": func(in map[string]any) { in["preset"] = "openai" },
		"a host":         func(in map[string]any) { in["hosts"] = []string{"api.example.com"} },
		"a name":         func(in map[string]any) { in["env"] = []string{"KEY"} },
		"no public key":  func(in map[string]any) { in["ssh"] = map[string]any{"credential_id": "deploy", "public_key": "x"} },
		"an invalid id":  func(in map[string]any) { in["ssh"] = map[string]any{"credential_id": "A b", "public_key": key} },
		"a private member": func(in map[string]any) {
			in["ssh"] = map[string]any{"credential_id": "deploy", "public_key": key, "private_key": "x"}
		},
	} {
		if r := send('b', edit); r.status != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
	}
}

// TestBlindSSH: a machine that holds an SSH key, or every machine with
// SCRO_PROXY_BLOCK_BLIND_SSH=on, opens no SSH connection through a blind
// tunnel, on port 22 or any other.
func TestBlindSSH(t *testing.T) {
	serverFirst := func(t *testing.T, banner string) string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					_, _ = io.WriteString(c, banner)
					_, _ = io.Copy(c, c)
				}()
			}
		}()
		return l.Addr().String()
	}
	quiet := serverFirst(t, "")
	sshd := serverFirst(t, "Welcome\r\nSSH-2.0-OpenSSH_10.0\r\n")
	smtp := serverFirst(t, "220 mail SSH-friendly\r\n")
	for name, tc := range map[string]struct {
		configure func(*Config)
		holdsKey  bool
		blocked   bool
	}{
		"default":                   {func(c *Config) { c.SSHBroker = &fakeSSHBroker{} }, false, false},
		"a machine with an SSH key": {func(c *Config) { c.SSHBroker = &fakeSSHBroker{} }, true, true},
		"the switch":                {func(c *Config) { c.BlockBlindSSH = true }, false, true},
		"the broker off":            {func(*Config) {}, true, false},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, publicLoopback, tc.configure)
			if tc.holdsKey {
				h.holdSSHKey("deploy")
			}
			exchange := func(addr, send string) string {
				conn, resp := h.connect(addr, basicAuth(agentID, h.token))
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("CONNECT = %d", resp.StatusCode)
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				_, _ = io.WriteString(conn, send)
				line, err := bufio.NewReader(conn).ReadString('\n')
				if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
					t.Error("the tunnel neither answers nor ends")
				}
				return line
			}
			if got := exchange(quiet, "SSH-2.0-client\n"); (got == "") != tc.blocked {
				t.Errorf("a client that speaks SSH reads %q", got)
			}
			if got := exchange(sshd, ""); tc.blocked && strings.Contains(got, "SSH-") {
				t.Errorf("an SSH server's banner passes: %q", got)
			}
			if got := exchange(smtp, "EHLO SSH-x\n"); !strings.HasPrefix(got, "220 ") {
				t.Errorf("another protocol reads %q", got)
			}
			_, resp := h.connect("public.test:22", basicAuth(agentID, h.token))
			if body, _ := io.ReadAll(resp.Body); tc.blocked != (resp.StatusCode == http.StatusForbidden && strings.Contains(string(body), "scro setup ssh")) {
				t.Errorf("port 22 = %d %s", resp.StatusCode, body)
			}
		})
	}
}

func TestSSHSniffer(t *testing.T) {
	for in, want := range map[string]bool{
		"SSH-2.0-x": true, "hello\nSSH-2.0": true, "xSSH-2.0": false, "": false, "SSH": false,
		strings.Repeat("x\n", maxSSHPrelude) + "SSH-": false,
	} {
		var whole, split sshSniffer
		if got := whole.sawSSH([]byte(in)); got != want {
			t.Errorf("%.20q: %t", in, got)
		}
		got := false
		for i := range len(in) {
			got = got || split.sawSSH([]byte{in[i]})
		}
		if got != want {
			t.Errorf("%.20q byte by byte: %t", in, got)
		}
	}
}
