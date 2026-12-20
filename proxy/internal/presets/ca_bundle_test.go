package presets

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestCABundle(t *testing.T) {
	for name, script := range map[string]string{
		"concurrent loads": `
printf 'system roots\n' > "$roots"
await() {
  tries=0
  until [ -f "$1" ]; do
    tries=$((tries + 1))
    [ "$tries" -lt 300 ] || return 1
    sleep 0.02
  done
}
cat() {
  if [ "$#" = 1 ] && [ "$1" = "$roots" ]; then
    command cat "$@"
    return
  fi
  if [ "$writer" = first ]; then
    touch "$HOME/first-open"
    await "$HOME/second-open" || return 1
    command cat "$@"
  else
    touch "$HOME/second-open"
    await "$HOME/first-done" || return 1
    printf 'partial second CA\n'
    touch "$HOME/second-partial"
    await "$HOME/reader-done" || return 1
    printf 'rest of second CA\n'
  fi
}
# Both subshells expand $$ to the same parent PID. The second writer opens
# its output before the first publishes and then pauses mid-write.
(writer=first; . "$1") &
first=$!
await "$HOME/first-open"
(writer=second; . "$1") &
second=$!
wait "$first"
touch "$HOME/first-done"
await "$HOME/second-partial"
observed=$(command cat "$bundle")
touch "$HOME/reader-done"
wait "$second" || :
expected=$(printf 'system roots\nproxy CA\n')
[ "$observed" = "$expected" ] || {
  printf 'reader saw an incomplete bundle: %s\n' "$observed" >&2
  exit 1
}
[ "$(command cat "$bundle")" = "$(printf 'system roots\npartial second CA\nrest of second CA\n')" ]
`,
		"no system roots": `
. "$1"
[ "$(cat "$bundle")" = 'proxy CA' ]
`,
		"missing proxy CA": `
printf 'system roots\n' > "$roots"
rm "$ca"
. "$1"
[ "$(cat "$bundle")" = 'previous bundle' ]
`,
		"empty proxy CA": `
printf 'system roots\n' > "$roots"
: > "$ca"
. "$1"
[ "$(cat "$bundle")" = 'previous bundle' ]
`,
		"failed output": `
cat() { printf 'partial CA\n'; return 1; }
. "$1"
[ "$(command cat "$bundle")" = 'previous bundle' ]
`,
		"failed rename": `
mv() { return 1; }
. "$1"
[ "$(cat "$bundle")" = 'previous bundle' ]
`,
	} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			dir := filepath.Join(home, ".config", "scro")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			bundle := filepath.Join(dir, "ca-bundle.pem")
			for path, text := range map[string]string{
				filepath.Join(dir, "ca.pem"):    "proxy CA\n",
				bundle:                          "previous bundle\n",
				filepath.Join(home, "write.sh"): CALines("")[1] + "\n",
			} {
				if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Chmod(bundle, 0o644); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("sh", "-ec", `
umask 077
roots="$HOME/roots.pem"
ca="$HOME/.config/scro/ca.pem"
bundle="$HOME/.config/scro/ca-bundle.pem"
`+script, "test-ca-bundle", filepath.Join(home, "write.sh"))
			cmd.Env = append(os.Environ(), "HOME="+home)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			info, err := os.Stat(bundle)
			if err != nil {
				t.Fatal(err)
			}
			if mode := info.Mode().Perm(); mode != 0o644 {
				t.Errorf("bundle mode = %04o, want 0644", mode)
			}
			if temps, err := filepath.Glob(bundle + ".*"); err != nil || len(temps) != 0 {
				t.Errorf("temporary files: %v, error: %v", temps, err)
			}
		})
	}
}
