package azureencfs_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"io"
	"math/big"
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
		fields := strings.Fields(trim)
		if len(fields) < 3 || fields[1] != "--platform=linux/amd64" {
			t.Errorf("%s must name --platform=linux/amd64", trim)
			continue
		}
		ref := fields[2]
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
		"COPY cmd/scro-config ./cmd/scro-config",
		`RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOPROXY=off GOTOOLCHAIN=local go build -trimpath -ldflags="-s -w" -o /scro-config ./cmd/scro-config`,
		"COPY --from=build /scro-config /usr/local/bin/scro-config",
	} {
		if !strings.Contains(df, required) {
			t.Errorf("Dockerfile missing %q", required)
		}
	}
	// The build context is image/, so every COPY source must exist there.
	for _, line := range strings.Split(df, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] != "COPY" || strings.HasPrefix(fields[1], "--from=") {
			continue
		}
		for _, src := range fields[1 : len(fields)-1] {
			if _, err := os.Stat(filepath.Join("..", src)); err != nil {
				t.Errorf("COPY source %s is missing from the image/ build context: %v", src, err)
			}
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
	root         string
	share        string
	mount        string
	binDir       string
	azmountBin   string
	azmountCmd   *exec.Cmd
	chownLog     string
	shutdownLog  string
	umountCount  string
	mountpointRC string
}

func writeStubAzmountBinary(t *testing.T, dst string) {
	t.Helper()
	srcDir := t.TempDir()
	src := filepath.Join(srcDir, "main.go")
	if err := os.WriteFile(src, []byte("package main\nimport \"time\"\nfunc main() { time.Sleep(time.Hour) }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "build", "-o", dst, src)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build stub azmount: %v\n%s", err, out)
	}
}

func newInitTestEnv(t *testing.T, remotefsExit string) initTestEnv {
	t.Helper()
	root := t.TempDir()
	mount := filepath.Join(root, ".filesystem-0")
	share := filepath.Join(root, "share")
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(mount, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(mount, share); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}

	chownLog := filepath.Join(root, "chown.log")
	shutdownLog := filepath.Join(root, "shutdown.log")
	umountCount := filepath.Join(root, "umount.count")
	mountpointRC := filepath.Join(root, "mountpoint.rc")
	if err := os.WriteFile(mountpointRC, []byte("0\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Build a tiny real binary named azmount so /proc/<pid>/comm is "azmount" and
	// /proc/<pid>/exe matches AZMOUNT_BIN (multicall sleep binaries reject renaming).
	azmountBin := filepath.Join(binDir, "azmount")
	writeStubAzmountBinary(t, azmountBin)
	azmountCmd := exec.Command(azmountBin)
	if err := azmountCmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if azmountCmd.Process != nil && azmountCmd.ProcessState == nil {
			_ = azmountCmd.Process.Kill()
			_ = azmountCmd.Wait()
		}
	})

	writeStub := func(name, body string) {
		p := filepath.Join(binDir, name)
		if err := os.WriteFile(p, []byte("#!/bin/bash\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeStub("remotefs", `echo "remotefs $*" >> "`+filepath.Join(root, "remotefs.log")+`"; exit `+remotefsExit)
	writeStub("chown", `echo "$*" >> "`+chownLog+`"; exit 0`)
	writeStub("sync", `echo "sync" >> "`+shutdownLog+`"; exit 0`)
	writeStub("mountpoint", `rc=$(cat "`+mountpointRC+`" 2>/dev/null || echo 1); exit "$rc"`)
	writeStub("umount", `
count=0
if [ -f "`+umountCount+`" ]; then count=$(cat "`+umountCount+`"); fi
count=$((count + 1))
echo "$count" > "`+umountCount+`"
fail_n="${STUB_UMOUNT_FAIL_N:-0}"
if (( count <= fail_n )); then
  echo "umount-busy $count $*" >> "`+shutdownLog+`"
  exit 32
fi
echo "umount $*" >> "`+shutdownLog+`"
exit 0
`)
	writeStub("cryptsetup", `echo "cryptsetup $*" >> "`+shutdownLog+`"; exit 0`)

	return initTestEnv{
		root:         root,
		share:        share,
		mount:        mount,
		binDir:       binDir,
		azmountBin:   azmountBin,
		azmountCmd:   azmountCmd,
		chownLog:     chownLog,
		shutdownLog:  shutdownLog,
		umountCount:  umountCount,
		mountpointRC: mountpointRC,
	}
}

func (e initTestEnv) env(extra ...string) []string {
	base := []string{
		"PATH=" + e.binDir + ":" + os.Getenv("PATH"),
		"ENCFS_SHARE=" + e.share,
		"ENCFS_MOUNT=" + e.mount,
		"REMOTEFS_BIN=" + filepath.Join(e.binDir, "remotefs"),
		"AZMOUNT_BIN=" + e.azmountBin,
		"ENCFS_UMOUNT_INTERVAL=0",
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
		"tls-public":   0o750,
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
		"-hPR 65533:65533 " + filepath.Join(e.share, "caddy"),
		"0:65532 " + filepath.Join(e.share, "tls-public"),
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
	wantShutdown := "sync\nsync\nsync\numount " + e.mount + "\nsync\ncryptsetup close remote-crypt-0"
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

func TestEncfsInit_UnmountedMountDirFailsClosed(t *testing.T) {
	e := newInitTestEnv(t, "0")
	if err := os.WriteFile(e.mountpointRC, []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "./encfs-init.sh")
	cmd.Env = e.env("EncfsSideCarArgs=dGVzdA==")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected failure when mount_dir is not a mountpoint, output:\n%s", out)
	}
	if !strings.Contains(string(out), "not an active mountpoint") {
		t.Fatalf("expected mountpoint error message, got:\n%s", out)
	}
	if _, statErr := os.Stat(filepath.Join(e.share, ".scro-init")); statErr == nil {
		t.Fatalf(".scro-init must not be created when mount_dir is unmounted")
	}
	if _, statErr := os.Stat(filepath.Join(e.share, "seam")); statErr == nil {
		t.Fatalf("seam dir must not be created when mount_dir is unmounted")
	}
}

func TestEncfsInit_ShareMismatchFailsClosed(t *testing.T) {
	e := newInitTestEnv(t, "0")
	if err := os.Remove(e.share); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(e.share, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "./encfs-init.sh")
	cmd.Env = e.env("EncfsSideCarArgs=dGVzdA==")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected failure when share does not resolve to mount_dir, output:\n%s", out)
	}
	if !strings.Contains(string(out), "does not resolve to") {
		t.Fatalf("expected resolve mismatch error, got:\n%s", out)
	}
	if _, statErr := os.Stat(filepath.Join(e.share, ".scro-init")); statErr == nil {
		t.Fatalf(".scro-init must not be created when share does not resolve to mount_dir")
	}
	if _, statErr := os.Stat(filepath.Join(e.share, "seam")); statErr == nil {
		t.Fatalf("seam dir must not be created when share does not resolve to mount_dir")
	}
}

func TestEncfsInit_CleanupRetriesBusyUmount(t *testing.T) {
	e := newInitTestEnv(t, "0")
	runInitUntilReady(t, e, "EncfsSideCarArgs=dGVzdA==", "STUB_UMOUNT_FAIL_N=2")

	raw, err := os.ReadFile(e.shutdownLog)
	if err != nil {
		t.Fatal(err)
	}
	log := string(raw)
	for _, want := range []string{
		"umount-busy 1 " + e.mount,
		"umount-busy 2 " + e.mount,
		"umount " + e.mount,
		"cryptsetup close remote-crypt-0",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("shutdown log missing %q:\n%s", want, log)
		}
	}
	if strings.Index(log, "umount "+e.mount) > strings.Index(log, "cryptsetup close remote-crypt-0") {
		t.Fatalf("cryptsetup close ran before umount succeeded:\n%s", log)
	}
}

func TestEncfsInit_CleanupDeadlineLogsAndSkipsClose(t *testing.T) {
	e := newInitTestEnv(t, "0")
	cmd := exec.Command("bash", "./encfs-init.sh")
	cmd.Env = e.env("EncfsSideCarArgs=dGVzdA==", "STUB_UMOUNT_FAIL_N=99")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}

	ready := make(chan struct{}, 1)
	go func() {
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			if strings.HasPrefix(scanner.Text(), "sealed disk ready:") {
				ready <- struct{}{}
				_, _ = io.Copy(io.Discard, stdout)
				return
			}
		}
	}()
	select {
	case <-ready:
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("timed out waiting for ready; stderr:\n%s", stderr.String())
	}

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("expected clean exit at deadline, got %v\nstderr:\n%s", err, stderr.String())
	}
	if !strings.Contains(stderr.String(), "remained busy") {
		t.Fatalf("expected busy warning on stderr, got:\n%s", stderr.String())
	}
	raw, err := os.ReadFile(e.shutdownLog)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "cryptsetup close") {
		t.Fatalf("must not run cryptsetup close while mount remained busy:\n%s", raw)
	}
	countRaw, err := os.ReadFile(e.umountCount)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(countRaw)) != "40" {
		t.Fatalf("expected 40 umount attempts, got %q", strings.TrimSpace(string(countRaw)))
	}
}

func TestEncfsInit_EmptySeamRegeneratesMatchingPair(t *testing.T) {
	e := newInitTestEnv(t, "0")
	if err := os.MkdirAll(filepath.Join(e.share, "seam"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.share, "seam/proxy"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.share, "seam/gate"), nil, 0o600); err != nil {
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
	if !seamHexRe.Match(proxySeam) || !bytes.Equal(proxySeam, gateSeam) {
		t.Fatalf("expected 0-byte seam files to regenerate a matching 64-hex pair")
	}
}

func TestEncfsInit_KeepaliveExitsWhenAzmountDies(t *testing.T) {
	e := newInitTestEnv(t, "0")
	cmd := exec.Command("bash", "./encfs-init.sh")
	cmd.Env = e.env("EncfsSideCarArgs=dGVzdA==")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}

	ready := make(chan struct{}, 1)
	go func() {
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			if strings.HasPrefix(scanner.Text(), "sealed disk ready:") {
				ready <- struct{}{}
				_, _ = io.Copy(io.Discard, stdout)
				return
			}
		}
	}()
	select {
	case <-ready:
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("timed out waiting for ready; stderr:\n%s", stderr.String())
	}

	if err := e.azmountCmd.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("expected stub azmount to still be running before kill: %v", err)
	}
	if err := e.azmountCmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = e.azmountCmd.Wait()

	if err := cmd.Wait(); err == nil {
		t.Fatalf("expected non-zero exit when azmount dies")
	}
	if !strings.Contains(stderr.String(), "azmount is no longer running") {
		t.Fatalf("expected azmount liveness error, got:\n%s", stderr.String())
	}
}

func TestEncfsInit_AzmountAliveThroughSymlinkedBin(t *testing.T) {
	e := newInitTestEnv(t, "0")
	// Simulate a usr-merged layout where /bin is a symlink to usr/bin so
	// /proc/<pid>/exe resolves to usr/bin/azmount while AZMOUNT_BIN uses bin/azmount.
	usrBin := filepath.Join(e.root, "usr", "bin")
	if err := os.MkdirAll(usrBin, 0o755); err != nil {
		t.Fatal(err)
	}
	realAzmount := filepath.Join(usrBin, "azmount")
	writeStubAzmountBinary(t, realAzmount)
	binLink := filepath.Join(e.root, "bin-link")
	if err := os.Symlink(usrBin, binLink); err != nil {
		t.Fatal(err)
	}
	symlinkedAzmount := filepath.Join(binLink, "azmount")

	azCmd := exec.Command(realAzmount)
	if err := azCmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if azCmd.Process != nil && azCmd.ProcessState == nil {
			_ = azCmd.Process.Kill()
			_ = azCmd.Wait()
		}
	})

	// Replace sleep with a deterministic stub that counts keepalive ticks and
	// signals encfs-init.sh once azmount_alive() has succeeded across multiple ticks.
	tickFile := filepath.Join(e.root, "ticks")
	sleepStub := filepath.Join(e.binDir, "sleep")
	stubSrc := "#!/bin/bash\n" +
		"n=0\n" +
		"if [ -f " + `"` + tickFile + `"` + " ]; then n=$(cat " + `"` + tickFile + `"` + "); fi\n" +
		"n=$((n + 1))\n" +
		"echo \"$n\" > " + `"` + tickFile + `"` + "\n" +
		"if (( n >= 2 )); then kill -TERM \"$PPID\" 2>/dev/null || true; fi\n" +
		"exit 0\n"
	if err := os.WriteFile(sleepStub, []byte(stubSrc), 0o755); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("bash", "./encfs-init.sh")
	cmd.Env = e.env("EncfsSideCarArgs=dGVzdA==", "AZMOUNT_BIN="+symlinkedAzmount)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("encfs-init.sh failed with symlinked AZMOUNT_BIN=%s: %v\noutput:\n%s", symlinkedAzmount, err, out)
	}
	if strings.Contains(string(out), "azmount is no longer running") {
		t.Fatalf("false azmount death via symlinked bin:\n%s", out)
	}
	rawTicks, err := os.ReadFile(tickFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(rawTicks)) != "2" {
		t.Fatalf("expected 2 keepalive ticks through symlinked bin, got %q", strings.TrimSpace(string(rawTicks)))
	}
}

const (
	testVaultHost = "vault.scro.example"
	testUIHost    = "ui.scro.example"
)

// writeCaddyCert stores a certificate as Caddy does, beside a key file that
// nobody can read, and returns the leaf PEM.
func writeCaddyCert(t *testing.T, certDir, host string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	crt := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	dir := filepath.Join(certDir, "test-ca", host)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, host+".key"), []byte("private"), 0o000); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, host+".crt"), crt, 0o600); err != nil {
		t.Fatal(err)
	}
	return crt
}

type exportRun struct {
	cmd    *exec.Cmd
	exits  *bufio.Reader
	stderr *bytes.Buffer
}

// startExport runs encfs-init.sh with the real scro-config behind a wrapper that
// reports each exit code on file descriptor 3.
func startExport(t *testing.T, e initTestEnv, vaultHost string) exportRun {
	t.Helper()
	realBin := filepath.Join(e.binDir, "scro-config-real")
	if out, err := exec.Command("go", "build", "-o", realBin, "../cmd/scro-config").CombinedOutput(); err != nil {
		t.Fatalf("build scro-config: %v\n%s", err, out)
	}
	wrapper := filepath.Join(e.binDir, "scro-config")
	script := "#!/bin/bash\nrc=0\n'" + realBin + "' \"$@\" || rc=$?\necho \"$rc\" >&3\nexit \"$rc\"\n"
	if err := os.WriteFile(wrapper, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	if err := r.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}

	var stderr bytes.Buffer
	cmd := exec.Command("bash", "./encfs-init.sh")
	cmd.Env = e.env(
		"EncfsSideCarArgs=dGVzdA==",
		"ENCFS_VAULT_HOST="+vaultHost,
		"ENCFS_UI_HOST="+testUIHost,
		"ENCFS_SCRO_CONFIG_BIN="+wrapper,
		"ENCFS_CERT_SYNC_INTERVAL=1",
		"ENCFS_CERT_RETRY_INTERVAL=1",
	)
	cmd.Stderr = &stderr
	cmd.ExtraFiles = []*os.File{w}
	// The keepalive's last "sleep 1" outlives the script and holds stderr open.
	cmd.WaitDelay = 5 * time.Second
	err = cmd.Start()
	w.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	return exportRun{cmd: cmd, exits: bufio.NewReader(r), stderr: &stderr}
}

func (r exportRun) nextExit(t *testing.T) string {
	t.Helper()
	line, err := r.exits.ReadString('\n')
	if err != nil {
		t.Fatalf("waiting for a certificate export: %v", err)
	}
	return strings.TrimSpace(line)
}

func (r exportRun) terminate(t *testing.T) {
	t.Helper()
	if err := r.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := r.cmd.Wait(); err != nil {
		t.Fatalf("encfs-init.sh did not exit cleanly on SIGTERM: %v\nstderr:\n%s", err, r.stderr.String())
	}
}

func TestEncfsInit_InvalidCertExportConfigFailsClosed(t *testing.T) {
	for name, tc := range map[string]struct {
		env  []string
		want string
	}{
		"vault host only":  {[]string{"ENCFS_VAULT_HOST=" + testVaultHost}, "must be set together"},
		"ui host only":     {[]string{"ENCFS_UI_HOST=" + testUIHost}, "must be set together"},
		"missing exporter": {[]string{"ENCFS_VAULT_HOST=" + testVaultHost, "ENCFS_UI_HOST=" + testUIHost, "ENCFS_SCRO_CONFIG_BIN=/nonexistent"}, "not executable"},
		"zero interval":    {[]string{"ENCFS_VAULT_HOST=" + testVaultHost, "ENCFS_UI_HOST=" + testUIHost, "ENCFS_SCRO_CONFIG_BIN=/bin/true", "ENCFS_CERT_SYNC_INTERVAL=0"}, "whole seconds"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newInitTestEnv(t, "0")
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "bash", "./encfs-init.sh")
			cmd.WaitDelay = 5 * time.Second
			cmd.Env = e.env(append(tc.env, "EncfsSideCarArgs=dGVzdA==")...)
			out, err := cmd.CombinedOutput()
			if err == nil || !strings.Contains(string(out), tc.want) {
				t.Fatalf("err = %v, want a failure naming %q; output:\n%s", err, tc.want, out)
			}
			if _, err := os.Stat(filepath.Join(e.root, "remotefs.log")); err == nil {
				t.Fatalf("remotefs must not run with an invalid certificate export configuration")
			}
		})
	}
}

func TestEncfsInit_ExportsPublicCertsOnceIssued(t *testing.T) {
	e := newInitTestEnv(t, "0")
	run := startExport(t, e, testVaultHost)

	if got := run.nextExit(t); got != "3" {
		t.Fatalf("export before issuance exited with %s, want 3", got)
	}
	certDir := filepath.Join(e.share, "caddy/data/caddy/certificates")
	want := map[string][]byte{
		"vault.crt": writeCaddyCert(t, certDir, testVaultHost),
		"ui.crt":    writeCaddyCert(t, certDir, testUIHost),
	}
	for got := run.nextExit(t); got != "0"; got = run.nextExit(t) {
		if got != "3" {
			t.Fatalf("export exited with %s, want 3 or 0", got)
		}
	}
	run.terminate(t)

	public := filepath.Join(e.share, "tls-public")
	entries, err := os.ReadDir(public)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(want) {
		t.Errorf("tls-public holds %v, want only vault.crt and ui.crt", entries)
	}
	for name, crt := range want {
		got, err := os.ReadFile(filepath.Join(public, name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, crt) {
			t.Errorf("%s is not Caddy's leaf certificate", name)
		}
		info, err := os.Stat(filepath.Join(public, name))
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0o640 {
			t.Errorf("%s mode = %04o, want 0640", name, got)
		}
	}
	for rel, mode := range map[string]os.FileMode{"tls-public": 0o750, "caddy": 0o700} {
		info, err := os.Stat(filepath.Join(e.share, rel))
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != mode {
			t.Errorf("%s mode = %04o, want %04o", rel, got, mode)
		}
	}
	if strings.Contains(run.stderr.String(), "export-public-certs") {
		t.Errorf("a certificate not issued yet must not be logged as an error:\n%s", run.stderr.String())
	}
	raw, err := os.ReadFile(e.shutdownLog)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "cryptsetup close remote-crypt-0") {
		t.Errorf("SIGTERM did not close the sealed disk:\n%s", raw)
	}
}

func TestEncfsInit_CertExportErrorKeepsDiskMounted(t *testing.T) {
	e := newInitTestEnv(t, "0")
	run := startExport(t, e, "not a hostname")
	for range 2 {
		if got := run.nextExit(t); got != "1" {
			t.Fatalf("export with an invalid host exited with %s, want 1", got)
		}
	}
	run.terminate(t)
	if !strings.Contains(run.stderr.String(), "export-public-certs exited with 1") {
		t.Fatalf("expected the export failure on stderr, got:\n%s", run.stderr.String())
	}
}

func TestEncfsInit_PublishesCCEPolicyBeforeMount(t *testing.T) {
	e := newInitTestEnv(t, "0")
	contextDir := filepath.Join(e.root, "security-context-123")
	if err := os.Mkdir(contextDir, 0o755); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(contextDir, "security-policy-base64")
	dst := filepath.Join(e.root, "attest-public/security-policy-base64")
	// remotefs records the policy the proxy would find when the disk appears.
	atMount := filepath.Join(e.root, "policy-at-mount")
	stub := "#!/bin/bash\ncat '" + dst + "' > '" + atMount + "'\n"
	if err := os.WriteFile(filepath.Join(e.binDir, "remotefs"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}

	// The second boot opens a disk that already holds the seam secret.
	for _, policy := range []string{"Zmlyc3Q=", "c2Vjb25k"} {
		if err := os.WriteFile(src, []byte(policy), 0o644); err != nil {
			t.Fatal(err)
		}
		runInitUntilReady(t, e, "EncfsSideCarArgs=dGVzdA==", "UVM_SECURITY_CONTEXT_DIR="+contextDir)
		got, err := os.ReadFile(atMount)
		if err != nil || string(got) != policy {
			t.Fatalf("policy at mount = %q, err = %v, want %q", got, err, policy)
		}
	}
	for path, mode := range map[string]os.FileMode{dst: 0o640, filepath.Dir(dst): 0o750} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != mode {
			t.Errorf("%s mode = %04o, want %04o", path, got, mode)
		}
	}
	chownLog, err := os.ReadFile(e.chownLog)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Dir(dst), filepath.Join(filepath.Dir(dst), ".security-policy-base64.tmp")} {
		if !strings.Contains(string(chownLog), "0:65532 "+path+"\n") {
			t.Errorf("chown log missing %s:\n%s", path, chownLog)
		}
	}
}

func TestEncfsInit_MissingCCEPolicyRemovesOldCopy(t *testing.T) {
	for name, contextDir := range map[string]string{"unset": "", "no policy": t.TempDir()} {
		t.Run(name, func(t *testing.T) {
			e := newInitTestEnv(t, "0")
			dst := filepath.Join(e.root, "attest-public/security-policy-base64")
			if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(dst, []byte("b2xk"), 0o640); err != nil {
				t.Fatal(err)
			}
			runInitUntilReady(t, e, "EncfsSideCarArgs=dGVzdA==", "UVM_SECURITY_CONTEXT_DIR="+contextDir)
			if _, err := os.Stat(dst); !os.IsNotExist(err) {
				t.Fatalf("old policy still published: %v", err)
			}
		})
	}
}

func TestEncfsInit_RejectsSymlinkAndNonAbsoluteCCEPolicy(t *testing.T) {
	t.Run("symlink policy file", func(t *testing.T) {
		e := newInitTestEnv(t, "0")
		secret := filepath.Join(e.root, "root-secret")
		if err := os.WriteFile(secret, []byte("c2VjcmV0"), 0o600); err != nil {
			t.Fatal(err)
		}
		contextDir := filepath.Join(e.root, "security-context-sym")
		if err := os.Mkdir(contextDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(secret, filepath.Join(contextDir, "security-policy-base64")); err != nil {
			t.Fatal(err)
		}
		dst := filepath.Join(e.root, "attest-public/security-policy-base64")
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, []byte("b2xk"), 0o640); err != nil {
			t.Fatal(err)
		}
		runInitUntilReady(t, e, "EncfsSideCarArgs=dGVzdA==", "UVM_SECURITY_CONTEXT_DIR="+contextDir)
		if _, err := os.Stat(dst); !os.IsNotExist(err) {
			t.Fatalf("symlink policy was published or stale copy remained: %v", err)
		}
	})

	t.Run("symlink context dir", func(t *testing.T) {
		e := newInitTestEnv(t, "0")
		realDir := filepath.Join(e.root, "real-ctx")
		if err := os.Mkdir(realDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(realDir, "security-policy-base64"), []byte("cG9saWN5"), 0o644); err != nil {
			t.Fatal(err)
		}
		linkDir := filepath.Join(e.root, "link-ctx")
		if err := os.Symlink(realDir, linkDir); err != nil {
			t.Fatal(err)
		}
		dst := filepath.Join(e.root, "attest-public/security-policy-base64")
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, []byte("b2xk"), 0o640); err != nil {
			t.Fatal(err)
		}
		runInitUntilReady(t, e, "EncfsSideCarArgs=dGVzdA==", "UVM_SECURITY_CONTEXT_DIR="+linkDir+"/")
		if _, err := os.Stat(dst); !os.IsNotExist(err) {
			t.Fatalf("symlink context dir (with trailing slash) was published or kept stale copy: %v", err)
		}
	})

	t.Run("symlink policy dir", func(t *testing.T) {
		e := newInitTestEnv(t, "0")
		targetDir := filepath.Join(e.root, "real-attest-target")
		if err := os.Mkdir(targetDir, 0o755); err != nil {
			t.Fatal(err)
		}
		sentinel := filepath.Join(targetDir, "security-policy-base64")
		if err := os.WriteFile(sentinel, []byte("a2VlcA=="), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(targetDir, filepath.Join(e.root, "attest-public")); err != nil {
			t.Fatal(err)
		}
		contextDir := filepath.Join(e.root, "security-context-ok")
		if err := os.Mkdir(contextDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(contextDir, "security-policy-base64"), []byte("bmV3"), 0o644); err != nil {
			t.Fatal(err)
		}
		runInitUntilReady(t, e, "EncfsSideCarArgs=dGVzdA==", "UVM_SECURITY_CONTEXT_DIR="+contextDir)
		got, err := os.ReadFile(sentinel)
		if err != nil || string(got) != "a2VlcA==" {
			t.Fatalf("symlink policy dir target was modified: got %q err=%v", got, err)
		}
	})

	t.Run("relative context dir", func(t *testing.T) {
		e := newInitTestEnv(t, "0")
		dst := filepath.Join(e.root, "attest-public/security-policy-base64")
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, []byte("b2xk"), 0o640); err != nil {
			t.Fatal(err)
		}
		runInitUntilReady(t, e, "EncfsSideCarArgs=dGVzdA==", "UVM_SECURITY_CONTEXT_DIR=relative/ctx")
		if _, err := os.Stat(dst); !os.IsNotExist(err) {
			t.Fatalf("relative context dir kept stale policy: %v", err)
		}
	})
}

func TestEncfsInit_RejectsOversizedCCEPolicy(t *testing.T) {
	e := newInitTestEnv(t, "0")
	contextDir := filepath.Join(e.root, "security-context-big")
	if err := os.Mkdir(contextDir, 0o755); err != nil {
		t.Fatal(err)
	}
	big := make([]byte, 174769)
	for i := range big {
		big[i] = 'A'
	}
	if err := os.WriteFile(filepath.Join(contextDir, "security-policy-base64"), big, 0o644); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(e.root, "attest-public/security-policy-base64")
	if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("b2xk"), 0o640); err != nil {
		t.Fatal(err)
	}
	runInitUntilReady(t, e, "EncfsSideCarArgs=dGVzdA==", "UVM_SECURITY_CONTEXT_DIR="+contextDir)
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Fatalf("oversized policy was published or stale copy remained: %v", err)
	}
}

func TestEncfsInit_RefusesSymlinkedCertDir(t *testing.T) {
	e := newInitTestEnv(t, "0")
	outside := filepath.Join(e.root, "outside")
	if err := os.Mkdir(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(e.share, "tls-public")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	runInitUntilReady(t, e, "EncfsSideCarArgs=dGVzdA==")
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("tls-public is no longer the planted symlink: %v, %v", info, err)
	}
	raw, err := os.ReadFile(e.chownLog)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), link) {
		t.Errorf("chown followed the symlink:\n%s", raw)
	}
}

func TestEncfsInit_GivesRootOwnedCaddyTreeToCaddy(t *testing.T) {
	e := newInitTestEnv(t, "0")
	runInitUntilReady(t, e, "EncfsSideCarArgs=dGVzdA==")
	if err := os.Remove(e.chownLog); err != nil {
		t.Fatal(err)
	}
	stub := "#!/bin/bash\necho 0\n"
	if err := os.WriteFile(filepath.Join(e.binDir, "stat"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	runInitUntilReady(t, e, "EncfsSideCarArgs=dGVzdA==")
	raw, err := os.ReadFile(e.chownLog)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.TrimSpace(string(raw)), "-hPR 65533:65533 "+filepath.Join(e.share, "caddy"); got != want {
		t.Fatalf("chown log = %q, want %q", got, want)
	}
}

func TestEncfsInit_RefusesSymlinkOrMissingCaddyDir(t *testing.T) {
	t.Run("symlink", func(t *testing.T) {
		e := newInitTestEnv(t, "0")
		runInitUntilReady(t, e, "EncfsSideCarArgs=dGVzdA==")
		outside := filepath.Join(e.root, "outside-caddy")
		if err := os.Mkdir(outside, 0o700); err != nil {
			t.Fatal(err)
		}
		caddyDir := filepath.Join(e.share, "caddy")
		if err := os.RemoveAll(caddyDir); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, caddyDir); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(e.chownLog)
		cmd := exec.Command("bash", "./encfs-init.sh")
		cmd.Env = e.env("EncfsSideCarArgs=dGVzdA==")
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "is missing or a symlink") {
			t.Fatalf("expected symlink refusal, err=%v out:\n%s", err, out)
		}
		if _, statErr := os.Stat(e.chownLog); statErr == nil {
			t.Fatalf("chown should not run on symlinked caddy dir")
		}
	})

	t.Run("missing", func(t *testing.T) {
		e := newInitTestEnv(t, "0")
		runInitUntilReady(t, e, "EncfsSideCarArgs=dGVzdA==")
		if err := os.RemoveAll(filepath.Join(e.share, "caddy")); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("bash", "./encfs-init.sh")
		cmd.Env = e.env("EncfsSideCarArgs=dGVzdA==")
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "is missing or a symlink") {
			t.Fatalf("expected missing caddy dir refusal, err=%v out:\n%s", err, out)
		}
	})
}

func TestBuildScriptRefusesOtherPlatforms(t *testing.T) {
	out, err := exec.Command("bash", "./build.sh", "--tag", "x:y", "--platform", "linux/arm64").CombinedOutput()
	if err == nil || !strings.Contains(string(out), "linux/amd64 only") {
		t.Fatalf("build.sh accepted linux/arm64: %v\n%s", err, out)
	}
}
