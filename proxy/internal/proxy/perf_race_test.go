package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/ca"
	"github.com/dsfaccini/scro/proxy/internal/redact"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

func TestRedactorCacheEvictionAndZeroingOnLockAndRotate(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.mu.Lock()
	h.upstream = func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("echo:" + r.Header.Get("Authorization")))
	}
	h.mu.Unlock()

	// 1. Static credential populates the cache and reuses the compiled Redactor.
	r := h.get("/repos/o/r", nil)
	if r.status != http.StatusOK || strings.Contains(r.body, string(h.secretMain)) {
		t.Fatalf("first request: %d %q", r.status, r.body)
	}
	if got := h.proxy.redactorCache.len(); got != 1 {
		t.Fatalf("cache len = %d, want 1 after static request", got)
	}
	cred := h.state.Credentials()[0]
	inj, err := InjectionFor(cred, h.ghHost)
	if err != nil {
		t.Fatal(err)
	}
	gen, credGen := h.proxy.redactorCache.generation(cred.ID)
	redOld, relOld, ok := h.proxy.redactorCache.get(h.proxy.redactors, redactorKeyFor(cred, inj), gen, credGen)
	if !ok {
		t.Fatal("expected cached redactor hit")
	}

	// 2. Evicting while a reference is held marks it evicted immediately,
	//    defers zeroing until the holder releases, then clears it.
	h.proxy.EvictRedactor(cred.ID)
	if got := h.proxy.redactorCache.len(); got != 0 {
		t.Fatalf("cache len = %d, want 0 after EvictRedactor", got)
	}
	if redOld.Empty() {
		t.Fatal("in-flight referenced redactor must stay usable until released")
	}
	relOld()
	if !redOld.Empty() {
		t.Fatal("evicted redactor must be zeroed once last reference releases")
	}

	// 3. Rotating a credential's stamp immediately evicts and zeroes the old entry.
	r = h.get("/repos/o/r", nil)
	if r.status != http.StatusOK {
		t.Fatalf("re-populate request: %d %q", r.status, r.body)
	}
	gen, credGen = h.proxy.redactorCache.generation(cred.ID)
	redBeforeRotate, relBeforeRotate, ok := h.proxy.redactorCache.get(h.proxy.redactors, redactorKeyFor(cred, inj), gen, credGen)
	if !ok {
		t.Fatal("expected cached redactor before rotate")
	}
	relBeforeRotate()

	h.state.mu.Lock()
	h.state.creds[0].Ciphertext = []byte("rotated-ciphertext-v2")
	h.state.secrets[cred.ID] = []byte("ghp_rotated_secret_9876543210")
	h.state.mu.Unlock()

	r = h.get("/repos/o/r", nil)
	if r.status != http.StatusOK || strings.Contains(r.body, "ghp_rotated_secret") {
		t.Fatalf("post-rotate request: %d %q", r.status, r.body)
	}
	if !redBeforeRotate.Empty() {
		t.Fatal("previous stamp redactor must be evicted and zeroed on stamp mismatch")
	}

	// 4. Vault lock (WindowClosed) clears and zeroes all cached entries.
	cred2 := h.state.Credentials()[0]
	gen, credGen = h.proxy.redactorCache.generation(cred2.ID)
	redLock, relLock, ok := h.proxy.redactorCache.get(h.proxy.redactors, redactorKeyFor(cred2, inj), gen, credGen)
	if !ok {
		t.Fatal("expected cached redactor before lock")
	}
	relLock()
	h.proxy.WindowClosed()
	if got := h.proxy.redactorCache.len(); got != 0 {
		t.Fatalf("cache len = %d, want 0 after WindowClosed", got)
	}
	if !redLock.Empty() {
		t.Fatal("cached redactor must be zeroed on WindowClosed")
	}

	// 5. Post-lock/post-evict in-flight compile cannot re-insert into the cache.
	staleRed, staleRel, err := h.proxy.redactors.Compile(t.Context(), redact.Spec{Seeds: [][]byte{[]byte("stale-secret-012345")}}, []byte(Redacted))
	if err != nil {
		t.Fatal(err)
	}
	_, outRel := h.proxy.redactorCache.store(h.proxy.redactors, redactorKeyFor(cred2, inj), gen, credGen, staleRed, staleRel)
	if got := h.proxy.redactorCache.len(); got != 0 {
		t.Fatalf("stale compile inserted into cache after lock: len=%d", got)
	}
	outRel()
	if !staleRed.Empty() {
		t.Fatal("stale uncached redactor must be zeroed on release")
	}
}

func TestRedactorCacheBudgetPressureEvictsIdle(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.mu.Lock()
	h.upstream = func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}
	h.mu.Unlock()
	if r := h.get("/repos/o/r", nil); r.status != http.StatusOK {
		t.Fatalf("warmup: %d %q", r.status, r.body)
	}
	if h.proxy.redactorCache.len() != 1 {
		t.Fatalf("cache len = %d, want 1", h.proxy.redactorCache.len())
	}
	// Reserving the entire budget must evict the idle cached redactor instead of deadlocking.
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	rel, err := h.proxy.redactors.Reserve(ctx, h.proxy.redactors.Size())
	if err != nil {
		t.Fatalf("Reserve(full budget) failed: %v", err)
	}
	defer rel()
	if h.proxy.redactorCache.len() != 0 {
		t.Fatalf("cache len = %d, want 0 after budget pressure", h.proxy.redactorCache.len())
	}
}

func TestRedactorCacheExcludesEphemeralSigV4(t *testing.T) {
	t.Parallel()
	if isCacheableRedactorScheme(store.SchemeSigV4) {
		t.Fatal("SchemeSigV4 must not be cacheable")
	}
	if isCacheableRedactorScheme(store.SchemeGoogleOAuth) {
		t.Fatal("SchemeGoogleOAuth must not be cacheable")
	}
	if isCacheableRedactorScheme(store.SchemeAzureOAuth) {
		t.Fatal("SchemeAzureOAuth must not be cacheable")
	}
	if isCacheableRedactorScheme(store.SchemeMCPOAuth) {
		t.Fatal("SchemeMCPOAuth must not be cacheable")
	}
	h, up := newAWSHarness(t)
	addAWS(h)
	r := h.awsDo(awsRuntime, "POST "+awsARNPath+" HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\n"+
		"Authorization: AWS4-HMAC-SHA256 Credential=scro/x\r\nContent-Length: 2\r\n\r\n{}")
	if r.status != http.StatusOK {
		t.Fatalf("sigv4 request: %d %q", r.status, r.body)
	}
	hits := up.received()
	if len(hits) != 1 {
		t.Fatalf("aws upstream hits = %d, want 1", len(hits))
	}
	seenSig := hits[0].signature()
	if seenSig == "" || strings.Contains(r.body, seenSig) {
		t.Fatalf("ephemeral sigv4 signature leaked: sig=%q body=%q", seenSig, r.body)
	}
	if got := h.proxy.redactorCache.len(); got != 0 {
		t.Fatalf("cache len = %d, want 0 after ephemeral SigV4 request", got)
	}
}

func TestBodyBudgetFreeOSMemoryCooldown(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	var calls atomic.Int32
	started := make(chan struct{}, 4)
	release := make(chan struct{})

	b := newBodyBudget(10 << 20)
	b.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	b.freeOS = func() {
		calls.Add(1)
		started <- struct{}{}
		<-release
	}

	// First drain triggers freeOS.
	if !b.take(t.Context(), 2<<20, 0) {
		t.Fatal("take 1 failed")
	}
	b.give(2 << 20)
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("expected first FreeOSMemory call")
	}

	// Drain again while first call is still running and within cooldown -> suppressed.
	if !b.take(t.Context(), 2<<20, 0) {
		t.Fatal("take 2 failed")
	}
	b.give(2 << 20)
	close(release)
	for {
		b.mu.Lock()
		busy := b.scavenging
		b.mu.Unlock()
		if !busy {
			break
		}
		time.Sleep(time.Millisecond)
	}

	// Drain again within 10s cooldown -> suppressed.
	mu.Lock()
	now = now.Add(5 * time.Second)
	mu.Unlock()
	if !b.take(t.Context(), 2<<20, 0) {
		t.Fatal("take 3 failed")
	}
	b.give(2 << 20)
	if got := calls.Load(); got != 1 {
		t.Fatalf("FreeOSMemory calls within cooldown = %d, want 1", got)
	}

	// After cooldown expires, drain triggers a second call.
	mu.Lock()
	now = now.Add(bodyFreeOSMemoryCooldown)
	mu.Unlock()
	if !b.take(t.Context(), 2<<20, 0) {
		t.Fatal("take 4 failed")
	}
	b.give(2 << 20)
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("expected second FreeOSMemory call after cooldown")
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("FreeOSMemory calls after cooldown = %d, want 2", got)
	}
}

func TestUpstreamHTTP2AndWebSocketHTTP11(t *testing.T) {
	t.Parallel()
	const host = "h2.example.test"
	upCA, err := ca.LoadOrCreate(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := upCA.Leaf(host)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(upCA.PEM())

	var seenProto atomic.Value
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenProto.Store(r.Proto)
		w.Write([]byte("proto:" + r.Proto))
	}))
	up.EnableHTTP2 = true
	up.TLS = &tls.Config{
		Certificates: []tls.Certificate{*leaf},
		NextProtos:   []string{"h2", "http/1.1"},
		MinVersion:   tls.VersionTLS12,
	}
	up.StartTLS()
	defer up.Close()
	upURL, _ := url.Parse(up.URL)

	cred := store.Credential{
		ID:         "h2-cred",
		Ciphertext: []byte("ct-h2"),
		Allow:      []allowlist.Rule{{Host: host, Methods: []string{"GET"}, Path: "/**"}},
		Deny:       []allowlist.Rule{},
		Inject:     []store.Injection{{Host: host, Scheme: store.SchemeBearer}},
		MAC:        make([]byte, 32),
	}
	st := &fakeState{
		tokens:   map[string]store.Token{},
		creds:    []store.Credential{cred},
		secrets:  map[string][]byte{cred.ID: []byte("sk-h2-secret-0123456789")},
		unlocked: true,
	}
	px, err := New(Config{
		CA:            upCA,
		Tokens:        st,
		Credentials:   st,
		Vault:         st,
		GateTimeout:   5 * time.Second,
		UpstreamRoots: roots,
		Resolver:      fakeResolver{host: netip.MustParseAddr("127.0.0.1")},
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, upURL.Host)
		},
		IsPublic: func(netip.Addr) bool { return true },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer px.Close()

	// Normal request uses HTTP/2.
	req, _ := http.NewRequest(http.MethodGet, "https://"+host+"/hello", nil)
	resp, err := px.upstream.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if got, _ := seenProto.Load().(string); got != "HTTP/2.0" {
		t.Fatalf("upstream negotiated %q (body=%q), want HTTP/2.0", got, string(body))
	}

	// WebSocket transport stays on HTTP/1.1 even when the server prefers h2.
	wsReq, _ := http.NewRequest(http.MethodGet, "https://"+host+"/ws", nil)
	wsResp, err := px.wsUpstream.Do(wsReq)
	if err != nil {
		t.Fatal(err)
	}
	wsBody, _ := io.ReadAll(wsResp.Body)
	wsResp.Body.Close()
	if got, _ := seenProto.Load().(string); got != "HTTP/1.1" {
		t.Fatalf("wsUpstream negotiated %q (body=%q), want HTTP/1.1", got, string(wsBody))
	}
}

func TestRedactorCacheClearedOnProxyClose(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.mu.Lock()
	h.upstream = func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("echo:" + r.Header.Get("Authorization")))
	}
	h.mu.Unlock()

	if r := h.get("/repos/o/r", nil); r.status != http.StatusOK {
		t.Fatalf("warmup request: %d %q", r.status, r.body)
	}
	cred := h.state.Credentials()[0]
	inj, err := InjectionFor(cred, h.ghHost)
	if err != nil {
		t.Fatal(err)
	}
	gen, credGen := h.proxy.redactorCache.generation(cred.ID)
	red, rel, ok := h.proxy.redactorCache.get(h.proxy.redactors, redactorKeyFor(cred, inj), gen, credGen)
	if !ok {
		t.Fatal("expected cached redactor before Proxy.Close")
	}
	rel()
	if h.proxy.redactors.Free() == h.proxy.redactors.Size() {
		t.Fatal("expected cached redactor to hold budget bytes before Proxy.Close")
	}
	if err := h.proxy.Close(); err != nil {
		t.Fatalf("Proxy.Close: %v", err)
	}
	if got := h.proxy.redactorCache.len(); got != 0 {
		t.Fatalf("cache len = %d, want 0 after Proxy.Close", got)
	}
	if !red.Empty() {
		t.Fatal("cached redactor must be zeroed on Proxy.Close")
	}
	if free, size := h.proxy.redactors.Free(), h.proxy.redactors.Size(); free != size {
		t.Fatalf("budget free = %d, want %d after Proxy.Close", free, size)
	}
}

func TestRedactorCacheConcurrentRace(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.mu.Lock()
	h.upstream = func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("leaked:" + r.Header.Get("Authorization")))
	}
	h.mu.Unlock()
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 15 {
				r := h.get("/repos/o/r", nil)
				if r.status == http.StatusOK && strings.Contains(r.body, string(h.secretMain)) {
					t.Errorf("secret leaked under concurrency: %q", r.body)
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 10 {
			h.proxy.EvictRedactor("github-main")
			h.proxy.WindowClosed()
		}
	}()
	wg.Wait()
}
