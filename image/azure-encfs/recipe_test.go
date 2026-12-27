package azureencfs_test

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"
)

var (
	sha256HexRe    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	commitHexRe    = regexp.MustCompile(`^[0-9a-f]{40}$`)
	digestPinnedRe = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)
	seamHexRe      = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func parseEnvFile(t *testing.T, path string) map[string]string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer f.Close()

	env := make(map[string]string)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("%s: malformed line %q", path, line)
		}
		env[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan %s: %v", path, err)
	}
	return env
}

func parseDockerfileArgs(t *testing.T, content string) map[string]string {
	t.Helper()
	args := make(map[string]string)
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "ARG ") {
			continue
		}
		k, v, ok := strings.Cut(strings.TrimPrefix(line, "ARG "), "=")
		if !ok {
			continue
		}
		args[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return args
}

func fileSHA256(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func patchTouchedFiles(content string) []string {
	seen := make(map[string]bool)
	var files []string
	for _, line := range strings.Split(content, "\n") {
		if !strings.HasPrefix(line, "diff --git ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		p := strings.TrimPrefix(fields[3], "b/")
		if !seen[p] {
			seen[p] = true
			files = append(files, p)
		}
	}
	sort.Strings(files)
	return files
}

func TestUpstreamPinsAndDockerfile(t *testing.T) {
	env := parseEnvFile(t, "upstream.conf")
	for _, key := range []string{
		"CSC_REPO",
		"CSC_TAG",
		"CSC_COMMIT",
		"CSC_TARBALL_URL",
		"CSC_TARBALL_SHA256",
		"PATCH_SHA256",
		"BUILDER_IMAGE",
		"RUNTIME_IMAGE",
	} {
		if env[key] == "" {
			t.Fatalf("upstream.conf missing %s", key)
		}
	}

	if !commitHexRe.MatchString(env["CSC_COMMIT"]) {
		t.Fatalf("CSC_COMMIT %q is not a 40-char hex SHA", env["CSC_COMMIT"])
	}
	if !sha256HexRe.MatchString(env["CSC_TARBALL_SHA256"]) {
		t.Fatalf("CSC_TARBALL_SHA256 %q is not a 64-char hex digest", env["CSC_TARBALL_SHA256"])
	}
	if !sha256HexRe.MatchString(env["PATCH_SHA256"]) {
		t.Fatalf("PATCH_SHA256 %q is not a 64-char hex digest", env["PATCH_SHA256"])
	}
	if !strings.Contains(env["CSC_TARBALL_URL"], env["CSC_COMMIT"]) {
		t.Fatalf("CSC_TARBALL_URL %q does not pin commit %s", env["CSC_TARBALL_URL"], env["CSC_COMMIT"])
	}
	for _, imgKey := range []string{"BUILDER_IMAGE", "RUNTIME_IMAGE"} {
		if !digestPinnedRe.MatchString(env[imgKey]) {
			t.Fatalf("%s (%q) must be pinned by @sha256 digest", imgKey, env[imgKey])
		}
	}

	gotPatchSum := fileSHA256(t, "encfs-v2.16.patch")
	if gotPatchSum != env["PATCH_SHA256"] {
		t.Fatalf("encfs-v2.16.patch sha256 = %s, upstream.conf has %s", gotPatchSum, env["PATCH_SHA256"])
	}

	rawDF, err := os.ReadFile("Dockerfile")
	if err != nil {
		t.Fatalf("read Dockerfile: %v", err)
	}
	df := string(rawDF)
	dfArgs := parseDockerfileArgs(t, df)

	for _, key := range []string{
		"BUILDER_IMAGE",
		"RUNTIME_IMAGE",
		"CSC_TARBALL_URL",
		"CSC_TARBALL_SHA256",
		"PATCH_SHA256",
	} {
		if dfArgs[key] != env[key] {
			t.Errorf("Dockerfile ARG %s = %q, want %q", key, dfArgs[key], env[key])
		}
	}

	for _, line := range strings.Split(df, "\n") {
		trim := strings.TrimSpace(line)
		if !strings.HasPrefix(trim, "FROM ") {
			continue
		}
		ref := strings.Fields(trim)[1]
		if strings.HasPrefix(ref, "${") && strings.HasSuffix(ref, "}") {
			argName := strings.TrimSuffix(strings.TrimPrefix(ref, "${"), "}")
			if !digestPinnedRe.MatchString(dfArgs[argName]) {
				t.Errorf("FROM %s resolves to unpinned image %q", ref, dfArgs[argName])
			}
		} else if !digestPinnedRe.MatchString(ref) {
			t.Errorf("FROM %s must be pinned by @sha256 digest", ref)
		}
	}

	for _, required := range []string{
		"SOURCE_DATE_EPOCH=0",
		"sha256sum -c -",
		"patch -p1 --batch --forward --fuzz=0",
		"-mod=vendor",
		"-trimpath",
		`-ldflags="-s -w"`,
		`CMD ["/encfs-init.sh"]`,
	} {
		if !strings.Contains(df, required) {
			t.Errorf("Dockerfile missing %q", required)
		}
	}
	if strings.Contains(df, "--build-context") {
		t.Errorf("Dockerfile must not require --build-context")
	}
	for _, line := range strings.Split(df, "\n") {
		trim := strings.TrimSpace(line)
		if !strings.HasPrefix(trim, "COPY --from=") {
			continue
		}
		stage := strings.SplitN(strings.TrimPrefix(trim, "COPY --from="), " ", 2)[0]
		if stage != "build" {
			t.Errorf("COPY --from=%s must only copy from the build stage", stage)
		}
	}
}

func TestPatchAllowlistAndHygiene(t *testing.T) {
	rawPatch, err := os.ReadFile("encfs-v2.16.patch")
	if err != nil {
		t.Fatalf("read encfs-v2.16.patch: %v", err)
	}
	got := patchTouchedFiles(string(rawPatch))
	want := []string{
		"cmd/azmount/filemanager/cache.go",
		"cmd/azmount/filemanager/cache_test.go",
		"cmd/remotefs/azurefs.go",
		"cmd/remotefs/format.go",
		"cmd/remotefs/format_test.go",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("patch touches %v, want %v", got, want)
	}

	if src := os.Getenv("SCRO_CSC_SRC"); src != "" {
		absPatch, err := filepath.Abs("encfs-v2.16.patch")
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("git", "-C", src, "apply", "--check", absPatch)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git apply --check failed: %v\n%s", err, out)
		}
	}

	for _, name := range []string{
		"Dockerfile",
		"README.md",
		"build.sh",
		"encfs-init.sh",
		"encfs-v2.16.patch",
		"test.sh",
		"upstream.conf",
	} {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		lower := strings.ToLower(string(raw))
		for _, term := range []string{"scro spike", "the spike", "prototype"} {
			if strings.Contains(lower, term) {
				t.Errorf("%s contains forbidden framing term %q", name, term)
			}
		}
	}
}

type initTestEnv struct {
	root        string
	share       string
	mount       string
	binDir      string
	chownLog    string
	shutdownLog string
}

func newInitTestEnv(t *testing.T, remotefsExit string) initTestEnv {
	t.Helper()
	root := t.TempDir()
	share := filepath.Join(root, "share")
	mount := filepath.Join(root, "mount")
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(share, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}

	chownLog := filepath.Join(root, "chown.log")
	shutdownLog := filepath.Join(root, "shutdown.log")

	writeStub := func(name, body string) {
		p := filepath.Join(binDir, name)
		if err := os.WriteFile(p, []byte("#!/bin/bash\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeStub("remotefs", `echo "remotefs $*" >> "`+filepath.Join(root, "remotefs.log")+`"; exit `+remotefsExit)
	writeStub("chown", `echo "$*" >> "`+chownLog+`"; exit 0`)
	writeStub("sync", `echo "sync" >> "`+shutdownLog+`"; exit 0`)
	writeStub("umount", `echo "umount $*" >> "`+shutdownLog+`"; exit 0`)
	writeStub("cryptsetup", `echo "cryptsetup $*" >> "`+shutdownLog+`"; exit 0`)

	return initTestEnv{
		root:        root,
		share:       share,
		mount:       mount,
		binDir:      binDir,
		chownLog:    chownLog,
		shutdownLog: shutdownLog,
	}
}

func (e initTestEnv) env(extra ...string) []string {
	base := []string{
		"PATH=" + e.binDir + ":" + os.Getenv("PATH"),
		"ENCFS_SHARE=" + e.share,
		"ENCFS_MOUNT=" + e.mount,
		"REMOTEFS_BIN=" + filepath.Join(e.binDir, "remotefs"),
	}
	return append(base, extra...)
}

func runInitUntilReady(t *testing.T, e initTestEnv, extraEnv ...string) string {
	t.Helper()
	cmd := exec.Command("bash", "./encfs-init.sh")
	cmd.Env = e.env(extraEnv...)

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		t.Fatalf("start encfs-init.sh: %v", err)
	}

	ready := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			line := scanner.Text()
			buf.WriteString(line + "\n")
			if strings.HasPrefix(line, "sealed disk ready:") {
				ready <- buf.String()
				_, _ = io.Copy(io.Discard, stdout)
				return
			}
		}
		ready <- buf.String()
	}()

	var out string
	select {
	case out = <-ready:
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("timed out waiting for sealed disk ready; stderr:\n%s", stderr.String())
	}

	if !strings.Contains(out, "sealed disk ready:") {
		_ = cmd.Wait()
		t.Fatalf("encfs-init.sh exited before ready; stdout:\n%s\nstderr:\n%s", out, stderr.String())
	}

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("SIGTERM: %v", err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("encfs-init.sh did not exit cleanly on SIGTERM: %v\nstderr:\n%s", err, stderr.String())
	}
	return out
}

func TestEncfsInit_MissingArgsFails(t *testing.T) {
	e := newInitTestEnv(t, "0")
	cmd := exec.Command("bash", "./encfs-init.sh")
	cmd.Env = e.env()
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected failure when EncfsSideCarArgs is empty, output:\n%s", out)
	}
	if _, statErr := os.Stat(filepath.Join(e.share, ".scro-init")); statErr == nil {
		t.Fatalf(".scro-init must not be created when EncfsSideCarArgs is missing")
	}
}

func TestEncfsInit_RemotefsFailureStopsInit(t *testing.T) {
	e := newInitTestEnv(t, "1")
	cmd := exec.Command("bash", "./encfs-init.sh")
	cmd.Env = e.env("EncfsSideCarArgs=dGVzdA==")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected failure when remotefs exits non-zero, output:\n%s", out)
	}
	if !strings.Contains(string(out), "remotefs failed") {
		t.Fatalf("expected 'remotefs failed' message, got:\n%s", out)
	}
	if _, statErr := os.Stat(filepath.Join(e.share, ".scro-init")); statErr == nil {
		t.Fatalf(".scro-init must not be created when remotefs fails")
	}
	if _, statErr := os.Stat(filepath.Join(e.share, "seam")); statErr == nil {
		t.Fatalf("seam dir must not be created when remotefs fails")
	}
}

func TestEncfsInit_FirstBootAndIdempotency(t *testing.T) {
	e := newInitTestEnv(t, "0")
	out := runInitUntilReady(t, e, "EncfsSideCarArgs=dGVzdA==")
	if !strings.Contains(out, "seam secret written to the sealed disk") {
		t.Fatalf("expected seam secret log on first boot, got:\n%s", out)
	}

	// Verify directory layout and modes.
	wantModes := map[string]os.FileMode{
		"proxy":        0o700,
		"gate":         0o700,
		"caddy":        0o700,
		"caddy/data":   0o700,
		"caddy/config": 0o700,
		"seam":         0o755,
		"seam/proxy":   0o600,
		"seam/gate":    0o600,
	}
	for rel, want := range wantModes {
		info, err := os.Stat(filepath.Join(e.share, rel))
		if err != nil {
			t.Fatalf("stat %s: %v", rel, err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s mode = %04o, want %04o", rel, got, want)
		}
	}

	proxySeam, err := os.ReadFile(filepath.Join(e.share, "seam/proxy"))
	if err != nil {
		t.Fatal(err)
	}
	gateSeam, err := os.ReadFile(filepath.Join(e.share, "seam/gate"))
	if err != nil {
		t.Fatal(err)
	}
	if !seamHexRe.Match(proxySeam) {
		t.Fatalf("seam/proxy is not 64 hex chars (len=%d)", len(proxySeam))
	}
	if !bytes.Equal(proxySeam, gateSeam) {
		t.Fatalf("seam/proxy and seam/gate differ")
	}
	if _, err := os.Stat(filepath.Join(e.share, ".scro-init")); err != nil {
		t.Fatalf(".scro-init missing after first boot: %v", err)
	}

	chownRaw, err := os.ReadFile(e.chownLog)
	if err != nil {
		t.Fatal(err)
	}
	chownLog := string(chownRaw)
	for _, want := range []string{
		"65532:65532 " + filepath.Join(e.share, "proxy"),
		"1000:1000 " + filepath.Join(e.share, "gate"),
		"65532:65532 " + filepath.Join(e.share, "seam/.proxy.tmp."),
		"1000:1000 " + filepath.Join(e.share, "seam/.gate.tmp."),
	} {
		if !strings.Contains(chownLog, want) {
			t.Errorf("chown log missing %q:\n%s", want, chownLog)
		}
	}

	shutdownRaw, err := os.ReadFile(e.shutdownLog)
	if err != nil {
		t.Fatal(err)
	}
	wantShutdown := "sync\nsync\nsync\numount " + e.mount + "\ncryptsetup close remote-crypt-0"
	if got := strings.TrimSpace(string(shutdownRaw)); got != wantShutdown {
		t.Fatalf("sync/shutdown sequence = %q, want %q", got, wantShutdown)
	}

	// Second boot preserves existing seam secret and skips chown.
	_ = os.Remove(e.chownLog)
	out2 := runInitUntilReady(t, e, "EncfsSideCarArgs=dGVzdA==")
	if strings.Contains(out2, "seam secret written") {
		t.Fatalf("second boot must not rewrite seam secret:\n%s", out2)
	}
	proxySeam2, err := os.ReadFile(filepath.Join(e.share, "seam/proxy"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(proxySeam2, proxySeam) {
		t.Fatalf("second boot modified existing seam secret")
	}
	if _, err := os.Stat(e.chownLog); err == nil {
		t.Fatalf("second boot should not invoke chown when .scro-init exists")
	}
}

func TestEncfsInit_PartialSeamRegeneratesMatchingPair(t *testing.T) {
	e := newInitTestEnv(t, "0")
	if err := os.MkdirAll(filepath.Join(e.share, "seam"), 0o755); err != nil {
		t.Fatal(err)
	}
	oldProxy := strings.Repeat("00", 32)
	if err := os.WriteFile(filepath.Join(e.share, "seam/proxy"), []byte(oldProxy), 0o600); err != nil {
		t.Fatal(err)
	}

	runInitUntilReady(t, e, "EncfsSideCarArgs=dGVzdA==")

	proxySeam, err := os.ReadFile(filepath.Join(e.share, "seam/proxy"))
	if err != nil {
		t.Fatal(err)
	}
	gateSeam, err := os.ReadFile(filepath.Join(e.share, "seam/gate"))
	if err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"seam/proxy", "seam/gate"} {
		info, err := os.Stat(filepath.Join(e.share, rel))
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Errorf("%s mode = %04o, want 0600", rel, got)
		}
	}
	if !seamHexRe.Match(proxySeam) || !bytes.Equal(proxySeam, gateSeam) {
		t.Fatalf("expected matching regenerated seam pair")
	}
	if string(proxySeam) == oldProxy {
		t.Fatalf("expected partial seam state to regenerate a new matching secret")
	}
}
