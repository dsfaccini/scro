package proxy

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	oldAliasPattern   = regexp.MustCompile(`\bscro (?:mint-request|request-names|request-key|add-key|release-key|request-unfreeze|import|wait|approvals|withdraw|actions|propose|proposals)\b`)
	oldCanPattern     = regexp.MustCompile(`\bscro can (?:--|[a-z]+\.[a-z]+)`)
	barePolicyPattern = regexp.MustCompile(`\bscro policy\b(?: ([a-z]+))?`)
)

func hasBarePolicy(line string) bool {
	for _, m := range barePolicyPattern.FindAllStringSubmatch(line, -1) {
		switch m[1] {
		case "show", "actions", "check", "propose", "proposals", "page":
			continue
		default:
			return true
		}
	}
	return false
}

func stripCodeComments(src string, html bool) string {
	var b strings.Builder
	b.Grow(len(src))
	if html {
		for i := 0; i < len(src); {
			if strings.HasPrefix(src[i:], "<!--") {
				end := strings.Index(src[i+4:], "-->")
				if end < 0 {
					break
				}
				for _, c := range src[i : i+4+end+3] {
					if c == '\n' {
						b.WriteByte('\n')
					}
				}
				i += 4 + end + 3
				continue
			}
			b.WriteByte(src[i])
			i++
		}
		return b.String()
	}
	inSingle, inDouble, inBacktick, inLine, inBlock := false, false, false, false, false
	for i := 0; i < len(src); i++ {
		ch := src[i]
		next := byte(0)
		if i+1 < len(src) {
			next = src[i+1]
		}
		if inLine {
			if ch == '\n' {
				inLine = false
				b.WriteByte('\n')
			}
			continue
		}
		if inBlock {
			if ch == '*' && next == '/' {
				inBlock = false
				i++
				continue
			}
			if ch == '\n' {
				b.WriteByte('\n')
			}
			continue
		}
		if inSingle || inDouble || inBacktick {
			b.WriteByte(ch)
			if ch == '\\' && !inBacktick && i+1 < len(src) {
				b.WriteByte(next)
				i++
				continue
			}
			if inSingle && ch == '\'' {
				inSingle = false
			} else if inDouble && ch == '"' {
				inDouble = false
			} else if inBacktick && ch == '`' {
				inBacktick = false
			}
			continue
		}
		if ch == '/' && next == '/' {
			inLine = true
			i++
			continue
		}
		if ch == '/' && next == '*' {
			inBlock = true
			i++
			continue
		}
		if ch == '\'' {
			inSingle = true
		} else if ch == '"' {
			inDouble = true
		} else if ch == '`' {
			inBacktick = true
		}
		b.WriteByte(ch)
	}
	return b.String()
}

// TestNoOldCommandAliases guards against printing pre-C505 top-level CLI
// aliases in non-comment proxy product strings.
func TestNoOldCommandAliases(t *testing.T) {
	t.Parallel()
	proxyRoot := filepath.Join("..", "..")
	var hits []string
	for _, sub := range []string{"internal", "cmd"} {
		root := filepath.Join(proxyRoot, sub)
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			name := d.Name()
			if strings.HasSuffix(name, "_test.go") || strings.Contains(name, ".test.") {
				return nil
			}
			ext := filepath.Ext(name)
			if ext != ".go" && ext != ".js" && ext != ".html" && ext != ".css" {
				return nil
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			clean := stripCodeComments(string(raw), ext == ".html")
			rel, _ := filepath.Rel(proxyRoot, path)
			for i, line := range strings.Split(clean, "\n") {
				if oldAliasPattern.MatchString(line) || oldCanPattern.MatchString(line) || hasBarePolicy(line) {
					hits = append(hits, fmt.Sprintf("%s:%d: %s", rel, i+1, strings.TrimSpace(line)))
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(hits) > 0 {
		t.Fatalf("found pre-C505 CLI command aliases in proxy product strings:\n%s", strings.Join(hits, "\n"))
	}
}
