package server

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/proxy"
	"github.com/dsfaccini/scro/proxy/internal/uds"
)

type stubListener struct {
	addr net.Addr
}

func (s stubListener) Accept() (net.Conn, error) { return nil, net.ErrClosed }
func (s stubListener) Close() error              { return nil }
func (s stubListener) Addr() net.Addr            { return s.addr }

func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "scro-sa-*")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func mustListenTCP(t *testing.T) *net.TCPListener {
	t.Helper()
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func mustListenUnix(t *testing.T, sockPath string) *net.UnixListener {
	t.Helper()
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = l.Close()
		t.Fatal(err)
	}
	l.SetUnlinkOnClose(false)
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func listenerFile(t *testing.T, l interface{ File() (*os.File, error) }) *os.File {
	t.Helper()
	f, err := l.File()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func sendConnect(t *testing.T, addr string) string {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := fmt.Fprintf(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"); err != nil {
		t.Fatalf("write CONNECT to %s: %v", addr, err)
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatalf("read CONNECT response from %s: %v", addr, err)
	}
	return strings.TrimSpace(line)
}

func TestResolveListenersFailClosedEnv(t *testing.T) {
	// Not parallel: mutates process environment via t.Setenv.
	cases := []struct {
		name string
		env  map[string]string
		want string
	}{
		{
			name: "invalid SCRO_SOCKET_ACTIVATED",
			env:  map[string]string{socketActivatedEnv: "yes"},
			want: "invalid SCRO_SOCKET_ACTIVATED",
		},
		{
			name: "missing LISTEN_PID",
			env:  map[string]string{socketActivatedEnv: "1"},
			want: "LISTEN_PID is required",
		},
		{
			name: "wrong LISTEN_PID",
			env: map[string]string{
				socketActivatedEnv: "1",
				listenPIDEnv:       strconv.Itoa(os.Getpid() + 100000),
				listenFDsEnv:       "3",
				listenFDNamesEnv:   "proxy:vault:fetch",
			},
			want: "does not match pid",
		},
		{
			name: "non-numeric LISTEN_PID",
			env: map[string]string{
				socketActivatedEnv: "1",
				listenPIDEnv:       "+123",
				listenFDsEnv:       "3",
				listenFDNamesEnv:   "proxy:vault:fetch",
			},
			want: "does not match pid",
		},
		{
			name: "missing LISTEN_FDS",
			env: map[string]string{
				socketActivatedEnv: "1",
				listenPIDEnv:       strconv.Itoa(os.Getpid()),
			},
			want: "LISTEN_FDS is required",
		},
		{
			name: "zero LISTEN_FDS",
			env: map[string]string{
				socketActivatedEnv: "1",
				listenPIDEnv:       strconv.Itoa(os.Getpid()),
				listenFDsEnv:       "0",
				listenFDNamesEnv:   "proxy",
			},
			want: "invalid LISTEN_FDS",
		},
		{
			name: "overflow LISTEN_FDS",
			env: map[string]string{
				socketActivatedEnv: "1",
				listenPIDEnv:       strconv.Itoa(os.Getpid()),
				listenFDsEnv:       strconv.Itoa(maxActivatedFds + 1),
				listenFDNamesEnv:   "proxy",
			},
			want: "invalid LISTEN_FDS",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, k := range []string{socketActivatedEnv, listenPIDEnv, listenFDsEnv, listenFDNamesEnv} {
				_ = os.Unsetenv(k)
			}
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			cfg := testConfig(t)
			// Leave normal TCP addresses valid to prove resolveListeners never falls back to net.Listen.
			cfg.ProxyAddr, cfg.AdminAddr, cfg.FetchAddr = "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0"

			proxyLs, adminLs, fetchL, err := resolveListeners(cfg, nil)
			if err == nil {
				for _, l := range proxyLs {
					_ = l.Close()
				}
				for _, l := range adminLs {
					_ = l.Close()
				}
				if fetchL != nil {
					_ = fetchL.Close()
				}
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got error %q, want substring %q", err.Error(), tc.want)
			}
			for _, k := range []string{socketActivatedEnv, listenPIDEnv, listenFDsEnv, listenFDNamesEnv} {
				if v, ok := os.LookupEnv(k); ok {
					t.Errorf("env %s=%q was not cleared", k, v)
				}
			}
		})
	}
}

func TestRunRefusesSocketActivationFailureWithoutFallback(t *testing.T) {
	t.Setenv(socketActivatedEnv, "1")
	t.Setenv(listenPIDEnv, strconv.Itoa(os.Getpid()+1))
	t.Setenv(listenFDsEnv, "3")
	t.Setenv(listenFDNamesEnv, "proxy:vault:fetch")

	cfg := testConfig(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	err := Run(ctx, cfg, Options{Log: io.Discard, Ready: func(Addrs) {
		cancel()
		t.Error("Run fell back to net.Listen under SCRO_SOCKET_ACTIVATED=1")
	}})
	if err == nil || !strings.Contains(err.Error(), "does not match pid") {
		t.Fatalf("Run error = %v, want LISTEN_PID mismatch", err)
	}
}

func TestValidateActivatedListenersFailClosed(t *testing.T) {
	goodProxy := mustListenTCP(t)
	goodVault := mustListenTCP(t)
	goodFetch := mustListenTCP(t)
	dir := shortTempDir(t)
	sockPath := filepath.Join(dir, "fetch.sock")
	otherSockPath := filepath.Join(dir, "other.sock")
	goodUnix := mustListenUnix(t, sockPath)

	cases := []struct {
		name     string
		in       *ActivatedListeners
		unixPath string
		want     string
	}{
		{
			name: "missing proxy",
			in:   &ActivatedListeners{Vault: []net.Listener{goodVault}, Fetch: goodFetch},
			want: "at least one proxy listener",
		},
		{
			name: "missing vault",
			in:   &ActivatedListeners{Proxy: []net.Listener{goodProxy}, Fetch: goodFetch},
			want: "at least one vault listener",
		},
		{
			name: "missing fetch",
			in:   &ActivatedListeners{Proxy: []net.Listener{goodProxy}, Vault: []net.Listener{goodVault}},
			want: "exactly one fetch listener",
		},
		{
			name: "unbound port 0 proxy listener",
			in: &ActivatedListeners{
				Proxy: []net.Listener{stubListener{addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}}},
				Vault: []net.Listener{goodVault},
				Fetch: goodFetch,
			},
			want: "unbound or invalid port 0",
		},
		{
			name: "unbound port 0 vault listener",
			in: &ActivatedListeners{
				Proxy: []net.Listener{goodProxy},
				Vault: []net.Listener{stubListener{addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}}},
				Fetch: goodFetch,
			},
			want: "unbound or invalid port 0",
		},
		{
			name: "unbound port 0 fetch listener",
			in: &ActivatedListeners{
				Proxy: []net.Listener{goodProxy},
				Vault: []net.Listener{goodVault},
				Fetch: stubListener{addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}},
			},
			want: "unbound or invalid port 0",
		},
		{
			name: "unix listener for proxy role",
			in: &ActivatedListeners{
				Proxy: []net.Listener{goodUnix},
				Vault: []net.Listener{goodVault},
				Fetch: goodFetch,
			},
			want: "must be TCP",
		},
		{
			name: "tcp fetch when unix configured",
			in: &ActivatedListeners{
				Proxy: []net.Listener{goodProxy},
				Vault: []net.Listener{goodVault},
				Fetch: goodFetch,
			},
			unixPath: sockPath,
			want:     "must be a Unix socket",
		},
		{
			name: "unix fetch when tcp configured",
			in: &ActivatedListeners{
				Proxy: []net.Listener{goodProxy},
				Vault: []net.Listener{goodVault},
				Fetch: goodUnix,
			},
			want: "must be TCP",
		},
		{
			name: "mismatched unix fetch path",
			in: &ActivatedListeners{
				Proxy: []net.Listener{goodProxy},
				Vault: []net.Listener{goodVault},
				Fetch: goodUnix,
			},
			unixPath: otherSockPath,
			want:     "does not match configured",
		},
		{
			name: "unnamed unix fetch socket rejected",
			in: &ActivatedListeners{
				Proxy: []net.Listener{goodProxy},
				Vault: []net.Listener{goodVault},
				Fetch: stubListener{addr: &net.UnixAddr{Name: "", Net: "unix"}},
			},
			unixPath: sockPath,
			want:     "does not match configured",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, _, err := validateActivatedListeners(tc.in, tc.unixPath)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got err=%v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestActivatedFetchSocketPermissions(t *testing.T) {
	for _, tc := range []struct {
		name string
		// unsafe changes the socket at path after it is bound.
		unsafe func(path string) error
		want   string
	}{
		{"safe", func(string) error { return nil }, ""},
		{"group-readable directory", func(p string) error { return os.Chmod(filepath.Dir(p), 0o750) }, "parent directory has mode"},
		{"world-writable socket", func(p string) error { return os.Chmod(p, 0o666) }, "unix socket has mode"},
		{"socket removed", func(p string) error { return os.Remove(p) }, "no such file"},
		{"regular file in its place", func(p string) error {
			return errors.Join(os.Remove(p), os.WriteFile(p, nil, 0o600))
		}, "is not a socket"},
		{"symlink in its place", func(p string) error {
			return errors.Join(os.Rename(p, p+".real"), os.Symlink(p+".real", p))
		}, "is not a socket"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sock := filepath.Join(shortTempDir(t), "fetch.sock")
			in := &ActivatedListeners{
				Proxy: []net.Listener{mustListenTCP(t)},
				Vault: []net.Listener{mustListenTCP(t)},
				Fetch: mustListenUnix(t, sock),
			}
			if err := tc.unsafe(sock); err != nil {
				t.Fatal(err)
			}
			_, _, fetchL, err := validateActivatedListeners(in, sock)
			if tc.want == "" {
				if err != nil || fetchL == nil {
					t.Fatalf("safe socket refused: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) || fetchL != nil {
				t.Fatalf("got listener %v, err %v; want error with %q", fetchL, err, tc.want)
			}
		})
	}
}

func TestRunActivatedMultiListenersAndPreserveUnixSocket(t *testing.T) {
	dir := shortTempDir(t)
	fetchSock := filepath.Join(dir, "fetch.sock")
	proxy1 := mustListenTCP(t)
	proxy2 := mustListenTCP(t)
	vault1 := mustListenTCP(t)
	vault2 := mustListenTCP(t)
	// Deliberately use net.Listen (default unlink-on-close=true) to verify
	// validateActivatedListeners disables unlinking for externally owned sockets.
	rawUnix, err := net.Listen("unix", fetchSock)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(fetchSock, 0o600); err != nil {
		_ = rawUnix.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = rawUnix.Close()
		_ = os.Remove(fetchSock)
	})

	cfg := testConfig(t)
	cfg.ProxyTLS = false
	cfg.ProxyAddr = "invalid::addr"
	cfg.AdminAddr = "127.0.0.1:0"
	cfg.FetchAddr = ""
	cfg.FetchUnixSocket = fetchSock

	blocked := proxy.NewEndpointBlocker(nil, nil)
	registerListenerAddrs(blocked, []net.Listener{proxy1, proxy2}, []net.Listener{vault1, vault2}, rawUnix, true)
	for _, l := range []net.Listener{proxy1, proxy2, vault1, vault2} {
		ap, err := netip.ParseAddrPort(l.Addr().String())
		if err != nil {
			t.Fatalf("parse %s: %v", l.Addr(), err)
		}
		if !blocked.IsBlocked(ap) {
			t.Errorf("expected EndpointBlocker to block listener %s", ap)
		}
	}

	ready := make(chan Addrs, 1)
	done := make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		done <- Run(ctx, cfg, Options{
			Log: io.Discard,
			ActivatedListeners: &ActivatedListeners{
				Proxy: []net.Listener{proxy1, proxy2},
				Vault: []net.Listener{vault1, vault2},
				Fetch: rawUnix,
			},
			Ready: func(a Addrs) { ready <- a },
		})
	}()

	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("Run failed before ready: %v", err)
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("timed out waiting for server ready")
	}

	for _, l := range []net.Listener{proxy1, proxy2} {
		line := sendConnect(t, l.Addr().String())
		if !strings.Contains(line, "407") {
			t.Errorf("proxy %s answered %q, want 407", l.Addr(), line)
		}
	}
	for _, l := range []net.Listener{vault1, vault2} {
		resp, err := http.Get("http://" + l.Addr().String() + "/v1/status")
		if err != nil {
			t.Fatalf("GET /v1/status on %s: %v", l.Addr(), err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("vault %s status = %d, want 200", l.Addr(), resp.StatusCode)
		}
	}
	udsClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return uds.DialContext(ctx, fetchSock)
			},
		},
	}
	resp, err := udsClient.Get("http://fetch.invalid/v1/vault-state")
	if err != nil {
		t.Fatalf("GET /v1/vault-state over UDS: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("fetch UDS status = %d, want 401 (no seam secret)", resp.StatusCode)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run after cancel = %v", err)
	}
	if _, err := os.Lstat(fetchSock); err != nil {
		t.Fatalf("externally owned Unix socket should NOT be unlinked on shutdown: %v", err)
	}
}

func TestAdoptSystemdListenersSubprocess(t *testing.T) {
	if os.Getenv("SCRO_SA_HELPER") == "1" {
		mode := os.Getenv("SCRO_SA_MODE")
		fetchSock := os.Getenv("SCRO_SA_FETCH_SOCK")
		if err := os.Setenv(listenPIDEnv, strconv.Itoa(os.Getpid())); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		switch mode {
		case "valid":
			adopted, err := adoptSystemdListeners(os.Getpid(), fetchSock)
			if err != nil {
				fmt.Fprintf(os.Stderr, "adoptSystemdListeners failed: %v\n", err)
				os.Exit(3)
			}
			for _, k := range []string{socketActivatedEnv, listenPIDEnv, listenFDsEnv, listenFDNamesEnv} {
				if v, ok := os.LookupEnv(k); ok {
					fmt.Fprintf(os.Stderr, "env %s=%q not cleared\n", k, v)
					os.Exit(4)
				}
			}
			if len(adopted.Proxy) != 2 || len(adopted.Vault) != 2 || adopted.Fetch == nil {
				fmt.Fprintf(os.Stderr, "unexpected listener counts: proxy=%d vault=%d fetch=%v\n", len(adopted.Proxy), len(adopted.Vault), adopted.Fetch != nil)
				os.Exit(5)
			}
			cfg, err := config.Parse([]string{
				"SCRO_PROXY_DATA_DIR=" + os.Getenv("SCRO_SA_DATA_DIR"),
				"SCRO_PROXY_VAULT_ORIGIN=https://vault.example.com",
				"SCRO_PROXY_VAULT_ADDR=127.0.0.1:8081",
				"SCRO_PROXY_FETCH_SOCKET=" + fetchSock,
			})
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(6)
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			ready := make(chan Addrs, 1)
			go func() {
				done <- Run(ctx, cfg, Options{
					Log:                io.Discard,
					ActivatedListeners: adopted,
					Ready:              func(a Addrs) { ready <- a },
				})
			}()
			select {
			case <-ready:
			case err := <-done:
				fmt.Fprintf(os.Stderr, "Run failed: %v\n", err)
				os.Exit(7)
			}
			for _, l := range adopted.Vault {
				resp, err := http.Get("http://" + l.Addr().String() + "/v1/status")
				if err != nil {
					fmt.Fprintf(os.Stderr, "vault GET %s: %v\n", l.Addr(), err)
					os.Exit(8)
				}
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					fmt.Fprintf(os.Stderr, "vault %s status %d\n", l.Addr(), resp.StatusCode)
					os.Exit(9)
				}
			}
			cancel()
			if err := <-done; err != nil {
				fmt.Fprintf(os.Stderr, "Run shutdown err: %v\n", err)
				os.Exit(10)
			}
			os.Exit(0)
		case "expect_err":
			want := os.Getenv("SCRO_SA_WANT_ERR")
			_, err := adoptSystemdListeners(os.Getpid(), fetchSock)
			if err == nil {
				fmt.Fprintf(os.Stderr, "expected error %q, got nil\n", want)
				os.Exit(11)
			}
			if !strings.Contains(err.Error(), want) {
				matched := false
				for _, alt := range strings.Split(want, "|") {
					if strings.Contains(err.Error(), alt) {
						matched = true
						break
					}
				}
				if !matched {
					fmt.Fprintf(os.Stderr, "got error %q, want %q\n", err.Error(), want)
					os.Exit(12)
				}
			}
			for _, k := range []string{socketActivatedEnv, listenPIDEnv, listenFDsEnv, listenFDNamesEnv} {
				if v, ok := os.LookupEnv(k); ok {
					fmt.Fprintf(os.Stderr, "env %s=%q not cleared on error\n", k, v)
					os.Exit(13)
				}
			}
			os.Exit(0)
		default:
			os.Exit(14)
		}
	}

	runSubprocess := func(t *testing.T, mode, fdNames, fetchSock, wantErr string, files ...*os.File) {
		t.Helper()
		dataDir := t.TempDir()
		cmd := exec.Command(os.Args[0], "-test.run=^TestAdoptSystemdListenersSubprocess$")
		cmd.ExtraFiles = files
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"SCRO_SA_HELPER=1",
			"SCRO_SA_MODE=" + mode,
			"SCRO_SA_FETCH_SOCK=" + fetchSock,
			"SCRO_SA_DATA_DIR=" + dataDir,
			"SCRO_SA_WANT_ERR=" + wantErr,
			socketActivatedEnv + "=1",
			listenFDsEnv + "=" + strconv.Itoa(len(files)),
			listenFDNamesEnv + "=" + fdNames,
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("subprocess %s failed: %v\n%s", mode, err, out)
		}
	}

	t.Run("valid multi-listener adoption via fd 3..", func(t *testing.T) {
		dir := shortTempDir(t)
		fetchSock := filepath.Join(dir, "fetch.sock")
		p1 := mustListenTCP(t)
		p2 := mustListenTCP(t)
		v1 := mustListenTCP(t)
		v2 := mustListenTCP(t)
		u := mustListenUnix(t, fetchSock)
		t.Cleanup(func() { _ = os.Remove(fetchSock) })

		runSubprocess(t, "valid", "proxy:proxy:vault:vault:fetch", fetchSock, "",
			listenerFile(t, p1),
			listenerFile(t, p2),
			listenerFile(t, v1),
			listenerFile(t, v2),
			listenerFile(t, u),
		)
		if _, err := os.Lstat(fetchSock); err != nil {
			t.Fatalf("externally owned Unix socket removed after shutdown: %v", err)
		}
	})

	t.Run("mismatched LISTEN_FDNAMES count", func(t *testing.T) {
		p1 := mustListenTCP(t)
		v1 := mustListenTCP(t)
		runSubprocess(t, "expect_err", "proxy", "", "has 1 names, want 2",
			listenerFile(t, p1),
			listenerFile(t, v1),
		)
	})

	t.Run("unknown fd name", func(t *testing.T) {
		p1 := mustListenTCP(t)
		v1 := mustListenTCP(t)
		f1 := mustListenTCP(t)
		runSubprocess(t, "expect_err", "proxy:vault:bogus", "", `unknown listener name "bogus"`,
			listenerFile(t, p1),
			listenerFile(t, v1),
			listenerFile(t, f1),
		)
	})

	t.Run("duplicate fetch fd name", func(t *testing.T) {
		p1 := mustListenTCP(t)
		v1 := mustListenTCP(t)
		f1 := mustListenTCP(t)
		f2 := mustListenTCP(t)
		runSubprocess(t, "expect_err", "proxy:vault:fetch:fetch", "", "duplicate fetch listener",
			listenerFile(t, p1),
			listenerFile(t, v1),
			listenerFile(t, f1),
			listenerFile(t, f2),
		)
	})

	t.Run("unbound port 0 raw TCP socket rejected", func(t *testing.T) {
		rawFD, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		rawF := os.NewFile(uintptr(rawFD), "unbound")
		t.Cleanup(func() { _ = rawF.Close() })
		v1 := mustListenTCP(t)
		f1 := mustListenTCP(t)
		runSubprocess(t, "expect_err", "proxy:vault:fetch", "", "unbound or invalid port 0|adopt fd 3",
			rawF,
			listenerFile(t, v1),
			listenerFile(t, f1),
		)
	})
}

func TestRunRefusesNonLoopbackPlainHTTPAdoptedVault(t *testing.T) {
	proxyL := mustListenTCP(t)
	loopbackVault := mustListenTCP(t)
	nonLoopbackVault := stubListener{addr: &net.TCPAddr{IP: net.IPv4(10, 0, 0, 5), Port: 8081}}
	fetchL := mustListenTCP(t)

	cfg := testConfig(t)
	cfg.AdminAddr = "127.0.0.1:8081"
	cfg.AdminTLSCert = ""
	cfg.AdminTLSKey = ""
	cfg.AdminPlaintextPrivateNetwork = false

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	err := Run(ctx, cfg, Options{
		Log: io.Discard,
		ActivatedListeners: &ActivatedListeners{
			Proxy: []net.Listener{proxyL},
			Vault: []net.Listener{loopbackVault, nonLoopbackVault},
			Fetch: fetchL,
		},
		Ready: func(Addrs) {
			cancel()
			t.Error("Run started with non-loopback plain-HTTP adopted vault listener")
		},
	})
	if err == nil || !strings.Contains(err.Error(), "plain-HTTP vault listener must bind a loopback address") {
		t.Fatalf("Run error = %v, want plain-HTTP loopback refusal", err)
	}

	// Verify TLS and private-network opt-in allow non-loopback addresses in the transport helper.
	if err := validateAdminListenersTransport([]net.Listener{nonLoopbackVault}, true, false); err != nil {
		t.Errorf("TLS vault listener should be allowed on non-loopback addr: %v", err)
	}
	if err := validateAdminListenersTransport([]net.Listener{nonLoopbackVault}, false, true); err != nil {
		t.Errorf("private-network plaintext opt-in should be allowed on non-loopback addr: %v", err)
	}
	if err := validateAdminListenersTransport([]net.Listener{stubListener{addr: &net.TCPAddr{IP: net.IPv4zero, Port: 8081}}}, false, false); err == nil {
		t.Error("0.0.0.0 plain-HTTP vault listener should be rejected")
	}
	if err := validateAdminListenersTransport([]net.Listener{stubListener{addr: &net.TCPAddr{IP: net.IPv6unspecified, Port: 8081}}}, false, false); err == nil {
		t.Error(":: plain-HTTP vault listener should be rejected")
	}
}

func TestCheckServeDarwin(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("darwin-only checkServe test")
	}
	err := checkServe(os.Getpid())
	if err == nil {
		t.Fatal("checkServe accepted test process")
	}
	if strings.Contains(err.Error(), "/proc") || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("checkServe returned unexpected /proc or ENOENT error: %v", err)
	}
	if !strings.Contains(err.Error(), "not scro-proxy serve") {
		t.Fatalf("checkServe error = %v, want 'not scro-proxy serve'", err)
	}

	// Build a tiny helper binary placed under a directory containing a space
	// ("Application Support/scro-proxy") that blocks on stdin until closed.
	srcDir := t.TempDir()
	srcPath := filepath.Join(srcDir, "main.go")
	src := `package main
import (
	"io"
	"os"
)
func main() {
	_, _ = io.Copy(io.Discard, os.Stdin)
}
`
	if err := os.WriteFile(srcPath, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	binDir := filepath.Join(t.TempDir(), "Application Support")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(binDir, "scro-proxy")
	goBin := filepath.Join(runtime.GOROOT(), "bin", "go")
	build := exec.Command(goBin, "build", "-o", binPath, srcPath)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build helper binary: %v\n%s", err, out)
	}

	spawn := func(args ...string) *exec.Cmd {
		t.Helper()
		cmd := exec.Command(binPath, args...)
		stdin, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			_ = stdin.Close()
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = stdin.Close()
			_ = cmd.Wait()
		})
		return cmd
	}

	t.Run("accepts serve under path with space", func(t *testing.T) {
		cmd := spawn("serve")
		if err := checkServe(cmd.Process.Pid); err != nil {
			t.Fatalf("checkServe rejected valid scro-proxy serve with space in path: %v", err)
		}
	})

	t.Run("accepts serve with long trailing argument", func(t *testing.T) {
		cmd := spawn("serve", "--data-dir", strings.Repeat("x", 1024))
		if err := checkServe(cmd.Process.Pid); err != nil {
			t.Fatalf("checkServe rejected valid scro-proxy serve with long argv: %v", err)
		}
	})

	t.Run("rejects non-serve invocation", func(t *testing.T) {
		cmd := spawn("lock")
		if err := checkServe(cmd.Process.Pid); err == nil {
			t.Fatal("checkServe accepted scro-proxy lock")
		} else if !strings.Contains(err.Error(), "not scro-proxy serve") {
			t.Fatalf("checkServe error = %v, want 'not scro-proxy serve'", err)
		}
	})

	t.Run("rejects missing subcommand", func(t *testing.T) {
		cmd := spawn()
		if err := checkServe(cmd.Process.Pid); err == nil {
			t.Fatal("checkServe accepted scro-proxy with no subcommand")
		}
	})
}
