package server

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/proxy"
	"github.com/dsfaccini/scro/proxy/internal/uds"
)

const (
	socketActivatedEnv = "SCRO_SOCKET_ACTIVATED"
	listenPIDEnv       = "LISTEN_PID"
	listenFDsEnv       = "LISTEN_FDS"
	listenFDNamesEnv   = "LISTEN_FDNAMES"
	sdListenFDsStart   = 3
	maxActivatedFds    = 32
)

// ActivatedListeners holds pre-bound listeners for the proxy, vault, and fetch
// roles. It is populated by systemd socket activation or passed via
// Options.ActivatedListeners in tests.
type ActivatedListeners struct {
	Proxy []net.Listener
	Vault []net.Listener
	Fetch net.Listener
}

func (a *ActivatedListeners) closeAll() {
	if a == nil {
		return
	}
	for _, l := range a.Proxy {
		if l != nil {
			_ = l.Close()
		}
	}
	for _, l := range a.Vault {
		if l != nil {
			_ = l.Close()
		}
	}
	if a.Fetch != nil {
		_ = a.Fetch.Close()
	}
}

// activatedUnixListener wraps an externally owned Unix domain socket listener
// so every accepted connection passes uds.VerifyPeerEUID without unlinking the
// socket file on Close.
type activatedUnixListener struct {
	net.Listener
}

func (l *activatedUnixListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if err := uds.VerifyPeerEUID(conn); err != nil {
			_ = conn.Close()
			continue
		}
		return conn, nil
	}
}

func clearActivationEnv() {
	for _, name := range []string{listenPIDEnv, listenFDsEnv, listenFDNamesEnv, socketActivatedEnv} {
		_ = os.Unsetenv(name)
	}
}

func parseStrictPositiveInt(raw string) (int, error) {
	if raw == "" {
		return 0, errors.New("empty integer")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, fmt.Errorf("invalid integer %q", raw)
		}
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 {
		return 0, fmt.Errorf("invalid positive integer %q", raw)
	}
	return n, nil
}

func validateTCPListener(l net.Listener, role string) error {
	if l == nil {
		return fmt.Errorf("socket activation: nil %s listener", role)
	}
	addr := l.Addr()
	ta, ok := addr.(*net.TCPAddr)
	if !ok || ta == nil {
		return fmt.Errorf("socket activation: %s listener must be TCP, got %T", role, addr)
	}
	if ta.Port <= 0 || ta.Port > 65535 {
		return fmt.Errorf("socket activation: %s listener has unbound or invalid port %d", role, ta.Port)
	}
	return nil
}

func validateActivatedListeners(a *ActivatedListeners, fetchUnixSocket string) (proxyLs, adminLs []net.Listener, fetchL net.Listener, err error) {
	if a == nil {
		return nil, nil, nil, errors.New("socket activation: missing listeners")
	}
	if len(a.Proxy) == 0 {
		return nil, nil, nil, errors.New("socket activation: at least one proxy listener is required")
	}
	proxyLs = make([]net.Listener, 0, len(a.Proxy))
	for _, l := range a.Proxy {
		if err := validateTCPListener(l, "proxy"); err != nil {
			return nil, nil, nil, err
		}
		proxyLs = append(proxyLs, l)
	}
	if len(a.Vault) == 0 {
		return nil, nil, nil, errors.New("socket activation: at least one vault listener is required")
	}
	adminLs = make([]net.Listener, 0, len(a.Vault))
	for _, l := range a.Vault {
		if err := validateTCPListener(l, "vault"); err != nil {
			return nil, nil, nil, err
		}
		adminLs = append(adminLs, l)
	}
	if a.Fetch == nil {
		return nil, nil, nil, errors.New("socket activation: exactly one fetch listener is required")
	}
	if fetchUnixSocket != "" {
		ua, ok := a.Fetch.Addr().(*net.UnixAddr)
		if !ok || ua == nil {
			return nil, nil, nil, fmt.Errorf("socket activation: fetch listener must be a Unix socket when SCRO_PROXY_FETCH_SOCKET is set, got %T", a.Fetch.Addr())
		}
		if ua.Name != fetchUnixSocket {
			return nil, nil, nil, fmt.Errorf("socket activation: fetch Unix socket %q does not match configured %q", ua.Name, fetchUnixSocket)
		}
		if err := uds.CheckParentDir(fetchUnixSocket); err != nil {
			return nil, nil, nil, fmt.Errorf("socket activation: fetch listener: %w", err)
		}
		if err := uds.CheckSocket(fetchUnixSocket); err != nil {
			return nil, nil, nil, fmt.Errorf("socket activation: fetch listener: %w", err)
		}
		if ul, ok := a.Fetch.(*net.UnixListener); ok {
			ul.SetUnlinkOnClose(false)
		}
		if _, already := a.Fetch.(*activatedUnixListener); already {
			fetchL = a.Fetch
		} else {
			fetchL = &activatedUnixListener{Listener: a.Fetch}
		}
	} else {
		if err := validateTCPListener(a.Fetch, "fetch"); err != nil {
			return nil, nil, nil, err
		}
		fetchL = a.Fetch
	}
	return proxyLs, adminLs, fetchL, nil
}

// resolveListeners returns the listeners for proxy, vault, and fetch.
// When activated is non-nil it is validated and used directly.
// When SCRO_SOCKET_ACTIVATED is set (other than empty or "0"), it adopts named
// systemd sockets and refuses to fall back to net.Listen on any error.
func resolveListeners(cfg config.Config, activated *ActivatedListeners) (proxyLs, adminLs []net.Listener, fetchL net.Listener, err error) {
	if activated != nil {
		return validateActivatedListeners(activated, cfg.FetchUnixSocket)
	}
	raw, ok := os.LookupEnv(socketActivatedEnv)
	if ok && raw != "" && raw != "0" {
		if raw != "1" {
			clearActivationEnv()
			return nil, nil, nil, fmt.Errorf("socket activation: invalid %s=%q (want 1)", socketActivatedEnv, raw)
		}
		adopted, err := adoptSystemdListeners(os.Getpid(), cfg.FetchUnixSocket)
		if err != nil {
			return nil, nil, nil, err
		}
		return adopted.Proxy, adopted.Vault, adopted.Fetch, nil
	}
	proxyL, adminL, fetchL, err := listenAll(cfg.ProxyAddr, cfg.AdminAddr, cfg.FetchAddr, cfg.FetchUnixSocket)
	if err != nil {
		return nil, nil, nil, err
	}
	return []net.Listener{proxyL}, []net.Listener{adminL}, fetchL, nil
}

// adoptSystemdListeners reads systemd LISTEN_PID / LISTEN_FDS / LISTEN_FDNAMES,
// sets close-on-exec on inherited fds starting at sdListenFDsStart (3), adopts
// them with net.FileListener, closes the duplicate *os.File handles, and clears
// the activation environment variables before returning.
func adoptSystemdListeners(pid int, fetchUnixSocket string) (*ActivatedListeners, error) {
	return adoptSystemdListenersFrom(os.LookupEnv, clearActivationEnv, pid, sdListenFDsStart, fetchUnixSocket)
}

func adoptSystemdListenersFrom(
	lookupEnv func(string) (string, bool),
	clearEnv func(),
	pid int,
	startFD int,
	fetchUnixSocket string,
) (*ActivatedListeners, error) {
	if clearEnv != nil {
		defer clearEnv()
	}
	rawPID, ok := lookupEnv(listenPIDEnv)
	if !ok {
		return nil, fmt.Errorf("socket activation: %s is required when %s=1", listenPIDEnv, socketActivatedEnv)
	}
	listenPID, err := parseStrictPositiveInt(rawPID)
	if err != nil || listenPID != pid {
		return nil, fmt.Errorf("socket activation: %s=%q does not match pid %d", listenPIDEnv, rawPID, pid)
	}
	rawFDs, ok := lookupEnv(listenFDsEnv)
	if !ok {
		return nil, fmt.Errorf("socket activation: %s is required when %s=1", listenFDsEnv, socketActivatedEnv)
	}
	count, err := parseStrictPositiveInt(rawFDs)
	if err != nil || count > maxActivatedFds {
		return nil, fmt.Errorf("socket activation: invalid %s=%q (want 1..%d)", listenFDsEnv, rawFDs, maxActivatedFds)
	}
	// Mark every inherited descriptor close-on-exec before clearing env or spawning children.
	for i := 0; i < count; i++ {
		syscall.CloseOnExec(startFD + i)
	}
	closeRemaining := func(from int) {
		for i := from; i < count; i++ {
			_ = syscall.Close(startFD + i)
		}
	}
	rawNames, ok := lookupEnv(listenFDNamesEnv)
	if !ok || rawNames == "" {
		closeRemaining(0)
		return nil, fmt.Errorf("socket activation: %s is required when %s=1", listenFDNamesEnv, socketActivatedEnv)
	}
	names := strings.Split(rawNames, ":")
	if len(names) != count {
		closeRemaining(0)
		return nil, fmt.Errorf("socket activation: %s has %d names, want %d to match %s", listenFDNamesEnv, len(names), count, listenFDsEnv)
	}

	out := &ActivatedListeners{}
	for i, name := range names {
		fd := startFD + i
		f := os.NewFile(uintptr(fd), name)
		if f == nil {
			out.closeAll()
			closeRemaining(i)
			return nil, fmt.Errorf("socket activation: invalid fd %d for %q", fd, name)
		}
		l, err := net.FileListener(f)
		// net.FileListener dups the fd, so close our *os.File immediately.
		_ = f.Close()
		if err != nil {
			out.closeAll()
			closeRemaining(i + 1)
			return nil, fmt.Errorf("socket activation: adopt fd %d (%q): %w", fd, name, err)
		}
		if ul, ok := l.(*net.UnixListener); ok {
			ul.SetUnlinkOnClose(false)
		}
		switch name {
		case "proxy":
			out.Proxy = append(out.Proxy, l)
		case "vault":
			out.Vault = append(out.Vault, l)
		case "fetch":
			if out.Fetch != nil {
				_ = l.Close()
				out.closeAll()
				closeRemaining(i + 1)
				return nil, errors.New("socket activation: duplicate fetch listener; exactly one is required")
			}
			out.Fetch = l
		default:
			_ = l.Close()
			out.closeAll()
			closeRemaining(i + 1)
			return nil, fmt.Errorf("socket activation: unknown listener name %q", name)
		}
	}
	proxyLs, adminLs, fetchL, err := validateActivatedListeners(out, fetchUnixSocket)
	if err != nil {
		out.closeAll()
		return nil, err
	}
	return &ActivatedListeners{Proxy: proxyLs, Vault: adminLs, Fetch: fetchL}, nil
}

func validateAdminListenersTransport(adminLs []net.Listener, adminTLS, allowPlaintextPrivateNetwork bool) error {
	if adminTLS || allowPlaintextPrivateNetwork {
		return nil
	}
	for _, l := range adminLs {
		if l == nil {
			return errors.New("socket activation: nil vault listener")
		}
		ta, ok := l.Addr().(*net.TCPAddr)
		if !ok || ta == nil {
			return fmt.Errorf("vault listener: plain-HTTP vault listener must bind a loopback TCP address, got %T", l.Addr())
		}
		ip, ok := netip.AddrFromSlice(ta.IP)
		if !ok || !ip.Unmap().IsLoopback() {
			return fmt.Errorf("vault listener %s: a plain-HTTP vault listener must bind a loopback address; set SCRO_PROXY_VAULT_TLS_CERT and SCRO_PROXY_VAULT_TLS_KEY, or SCRO_PROXY_VAULT_PLAINTEXT=private-network behind a reverse proxy on a private network", l.Addr())
		}
	}
	return nil
}

func registerListenerAddrs(blocked *proxy.EndpointBlocker, proxyLs, adminLs []net.Listener, fetchL net.Listener, fetchIsUnix bool) {
	for _, l := range proxyLs {
		blocked.AddListenerAddr(l.Addr())
	}
	for _, l := range adminLs {
		blocked.AddListenerAddr(l.Addr())
	}
	if !fetchIsUnix && fetchL != nil {
		blocked.AddListenerAddr(fetchL.Addr())
	}
}
