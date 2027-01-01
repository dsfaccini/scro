package pureimports

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const modulePrefix = "github.com/dsfaccini/scro/proxy/"

type packageSpec struct {
	relDir         string
	optional       bool
	allowedNetHTTP map[string]bool
	allowedUnsafe  map[string]bool
}

var purePackages = []packageSpec{
	{relDir: "internal/allowlist"},
	{
		relDir: "internal/sigv4",
		allowedNetHTTP: map[string]bool{
			"Header":             true,
			"CanonicalHeaderKey": true,
			"MethodPut":          true,
		},
	},
	{relDir: "internal/bodyfield"},
	{relDir: "internal/hetzner"},
	{relDir: "internal/route"},
	{relDir: "internal/claim"},
	{relDir: "internal/wsframe"},
	{relDir: "internal/counters"},
	{relDir: "internal/sshkey"},
	{
		relDir:   "internal/redact",
		optional: true,
		allowedUnsafe: map[string]bool{
			"Sizeof": true,
		},
	},
}

var purePackageSet = func() map[string]bool {
	set := make(map[string]bool, len(purePackages))
	for _, spec := range purePackages {
		set[spec.relDir] = true
	}
	return set
}()

var forbiddenImports = map[string]bool{
	// Filesystem, OS, subprocess, plugins, and cgo.
	"os":            true,
	"io/fs":         true,
	"io/ioutil":     true,
	"path/filepath": true,
	"syscall":       true,
	"plugin":        true,
	"runtime/cgo":   true,
	"C":             true,
	"embed":         true,
	// Network, TLS, and RPC.
	"crypto/tls":    true,
	"net":           true,
	"net/netip":     true,
	"net/rpc":       true,
	"net/smtp":      true,
	"net/textproto": true,
	"database/sql":  true,
	"log/syslog":    true,
}

var forbiddenImportPrefixes = []string{
	"os/",
	"net/http/",
	"net/rpc/",
}

func isForbiddenImport(importPath string) bool {
	if forbiddenImports[importPath] {
		return true
	}
	for _, prefix := range forbiddenImportPrefixes {
		if strings.HasPrefix(importPath, prefix) {
			return true
		}
	}
	return false
}

type violation struct {
	file   string
	line   int
	detail string
}

func (v violation) String() string {
	return fmt.Sprintf("%s:%d: %s", v.file, v.line, v.detail)
}

func checkFileSource(spec packageSpec, fileName string, src []byte) ([]violation, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, fileName, src, parser.ParseComments)
	if err != nil {
		return nil, err
	}

	var violations []violation
	add := func(pos token.Pos, detail string) {
		violations = append(violations, violation{
			file:   fileName,
			line:   fset.Position(pos).Line,
			detail: detail,
		})
	}

	for _, cg := range file.Comments {
		for _, c := range cg.List {
			if strings.HasPrefix(c.Text, "//go:linkname") {
				add(c.Pos(), fmt.Sprintf(`//go:linkname directive is forbidden in pure package %s`, spec.relDir))
			}
		}
	}

	restrictedAliases := make(map[string]struct {
		importPath string
		allowed    map[string]bool
	})

	for _, imp := range file.Imports {
		importPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			add(imp.Pos(), fmt.Sprintf("unparseable import path %s", imp.Path.Value))
			continue
		}

		localName := path.Base(importPath)
		if imp.Name != nil {
			localName = imp.Name.Name
		}

		switch importPath {
		case "net/http":
			if len(spec.allowedNetHTTP) == 0 {
				add(imp.Pos(), `import "net/http" is forbidden in `+spec.relDir)
				continue
			}
			if localName == "." || localName == "_" {
				add(imp.Pos(), fmt.Sprintf(`%s import of "net/http" is forbidden in %s`, localName, spec.relDir))
				continue
			}
			restrictedAliases[localName] = struct {
				importPath string
				allowed    map[string]bool
			}{importPath: importPath, allowed: spec.allowedNetHTTP}
			continue

		case "unsafe":
			if len(spec.allowedUnsafe) == 0 {
				add(imp.Pos(), `import "unsafe" is forbidden in `+spec.relDir)
				continue
			}
			if localName == "." || localName == "_" {
				add(imp.Pos(), fmt.Sprintf(`%s import of "unsafe" is forbidden in %s`, localName, spec.relDir))
				continue
			}
			restrictedAliases[localName] = struct {
				importPath string
				allowed    map[string]bool
			}{importPath: importPath, allowed: spec.allowedUnsafe}
			continue
		}

		if isForbiddenImport(importPath) {
			add(imp.Pos(), fmt.Sprintf(`import %q is forbidden in pure package %s`, importPath, spec.relDir))
			continue
		}

		if strings.HasPrefix(importPath, modulePrefix) {
			rel := strings.TrimPrefix(importPath, modulePrefix)
			if !purePackageSet[rel] {
				add(imp.Pos(), fmt.Sprintf(`import %q is forbidden in pure package %s (non-pure internal package)`, importPath, spec.relDir))
			}
			continue
		}

		// Disallow third-party imports (first segment contains a dot).
		firstSeg := strings.SplitN(importPath, "/", 2)[0]
		if strings.Contains(firstSeg, ".") {
			add(imp.Pos(), fmt.Sprintf(`external import %q is forbidden in pure package %s`, importPath, spec.relDir))
		}
	}

	if len(restrictedAliases) > 0 {
		ast.Inspect(file, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			ident, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			rule, restricted := restrictedAliases[ident.Name]
			if !restricted {
				return true
			}
			if !rule.allowed[sel.Sel.Name] {
				add(sel.Pos(), fmt.Sprintf(`symbol %s.%s (from %q) is forbidden in %s`, ident.Name, sel.Sel.Name, rule.importPath, spec.relDir))
			}
			return true
		})
	}

	return violations, nil
}

func checkPackageDir(proxyRoot string, spec packageSpec) ([]violation, bool, error) {
	dir := filepath.Join(proxyRoot, filepath.FromSlash(spec.relDir))
	info, err := os.Stat(dir)
	if err != nil {
		if os.IsNotExist(err) && spec.optional {
			return nil, false, nil
		}
		return nil, false, err
	}
	if !info.IsDir() {
		return nil, false, fmt.Errorf("%s is not a directory", dir)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, false, err
	}

	var violations []violation
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		fullPath := filepath.Join(dir, name)
		src, err := os.ReadFile(fullPath)
		if err != nil {
			return nil, false, err
		}
		relFile := path.Join(spec.relDir, name)
		fileViolations, err := checkFileSource(spec, relFile, src)
		if err != nil {
			return nil, false, fmt.Errorf("parse %s: %w", relFile, err)
		}
		violations = append(violations, fileViolations...)
	}

	return violations, true, nil
}

func findSpec(t *testing.T, relDir string) packageSpec {
	t.Helper()
	for _, spec := range purePackages {
		if spec.relDir == relDir {
			return spec
		}
	}
	t.Fatalf("spec %q not found", relDir)
	return packageSpec{}
}

func TestPurePackageImports(t *testing.T) {
	proxyRoot := filepath.Join("..", "..")
	var allViolations []violation
	var checked []string

	for _, spec := range purePackages {
		violations, ran, err := checkPackageDir(proxyRoot, spec)
		if err != nil {
			t.Fatalf("check %s: %v", spec.relDir, err)
		}
		if ran {
			checked = append(checked, spec.relDir)
		}
		allViolations = append(allViolations, violations...)
	}

	if len(checked) == 0 {
		t.Fatal("expected at least one pure package to be checked")
	}

	sort.Slice(allViolations, func(i, j int) bool {
		return allViolations[i].String() < allViolations[j].String()
	})
	if len(allViolations) > 0 {
		var b strings.Builder
		b.WriteString("pure-package import boundary violations:\n")
		for _, v := range allViolations {
			b.WriteString("  ")
			b.WriteString(v.String())
			b.WriteByte('\n')
		}
		t.Fatal(b.String())
	}
}

func TestCheckFileSourceRejectsViolations(t *testing.T) {
	allowlist := findSpec(t, "internal/allowlist")
	sigv4 := findSpec(t, "internal/sigv4")
	redact := findSpec(t, "internal/redact")

	tests := []struct {
		name string
		spec packageSpec
		src  string
		want string
	}{
		{
			name: "os import in allowlist",
			spec: allowlist,
			src:  `package allowlist; import "os"; func f() { _ = os.Getenv("X") }`,
			want: `import "os" is forbidden`,
		},
		{
			name: "os/exec import in allowlist",
			spec: allowlist,
			src:  `package allowlist; import "os/exec"; func f() { _ = exec.Command("x") }`,
			want: `import "os/exec" is forbidden`,
		},
		{
			name: "os subpackage prefix in allowlist",
			spec: allowlist,
			src:  `package allowlist; import "os/signal"; func f() {}`,
			want: `import "os/signal" is forbidden`,
		},
		{
			name: "net/http subpackage prefix in sigv4",
			spec: sigv4,
			src:  `package sigv4; import "net/http/httputil"; func f() {}`,
			want: `import "net/http/httputil" is forbidden`,
		},
		{
			name: "net/rpc subpackage prefix in allowlist",
			spec: allowlist,
			src:  `package allowlist; import "net/rpc/jsonrpc"; func f() {}`,
			want: `import "net/rpc/jsonrpc" is forbidden`,
		},
		{
			name: "crypto/tls import in allowlist",
			spec: allowlist,
			src:  `package allowlist; import "crypto/tls"; func f() {}`,
			want: `import "crypto/tls" is forbidden`,
		},
		{
			name: "go:linkname directive in allowlist",
			spec: allowlist,
			src:  "package allowlist\n\n//go:linkname secret os.Exit\nfunc secret(int)\n",
			want: `//go:linkname directive is forbidden`,
		},
		{
			name: "net import in allowlist",
			spec: allowlist,
			src:  `package allowlist; import "net"; func f() { _, _ = net.Dial("tcp", "x:1") }`,
			want: `import "net" is forbidden`,
		},
		{
			name: "net/http import in allowlist",
			spec: allowlist,
			src:  `package allowlist; import "net/http"; func f() { var _ http.Header }`,
			want: `import "net/http" is forbidden`,
		},
		{
			name: "unsafe Sizeof in allowlist",
			spec: allowlist,
			src:  `package allowlist; import "unsafe"; func f() int { return int(unsafe.Sizeof(0)) }`,
			want: `import "unsafe" is forbidden`,
		},
		{
			name: "non-pure internal package in allowlist",
			spec: allowlist,
			src:  `package allowlist; import "github.com/dsfaccini/scro/proxy/internal/store"; func f() { _ = store.New }`,
			want: `non-pure internal package`,
		},
		{
			name: "external import in allowlist",
			spec: allowlist,
			src:  `package allowlist; import "example.com/pkg"; func f() { _ = pkg.Do }`,
			want: `external import`,
		},
		{
			name: "http.Get in sigv4",
			spec: sigv4,
			src:  `package sigv4; import "net/http"; func f() { _, _ = http.Get("https://x") }`,
			want: `symbol http.Get`,
		},
		{
			name: "aliased net/http transport call in sigv4",
			spec: sigv4,
			src:  `package sigv4; import h "net/http"; func f() { _, _ = h.Get("https://x") }`,
			want: `symbol h.Get`,
		},
		{
			name: "dot import net/http in sigv4",
			spec: sigv4,
			src:  `package sigv4; import . "net/http"; func f() { var _ Header }`,
			want: `. import of "net/http" is forbidden`,
		},
		{
			name: "blank import net/http in sigv4",
			spec: sigv4,
			src:  `package sigv4; import _ "net/http"`,
			want: `_ import of "net/http" is forbidden`,
		},
		{
			name: "unsafe.Pointer in redact",
			spec: redact,
			src:  `package redact; import "unsafe"; func f(p *int) unsafe.Pointer { return unsafe.Pointer(p) }`,
			want: `symbol unsafe.Pointer`,
		},
		{
			name: "aliased unsafe.Slice in redact",
			spec: redact,
			src:  `package redact; import u "unsafe"; func f(b *byte) []byte { return u.Slice(b, 1) }`,
			want: `symbol u.Slice`,
		},
		{
			name: "dot import unsafe in redact",
			spec: redact,
			src:  `package redact; import . "unsafe"; func f() uintptr { return Sizeof(0) }`,
			want: `. import of "unsafe" is forbidden`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			violations, err := checkFileSource(tc.spec, "synthetic.go", []byte(tc.src))
			if err != nil {
				t.Fatalf("unexpected parse error: %v", err)
			}
			if len(violations) == 0 {
				t.Fatalf("expected violation containing %q, got none", tc.want)
			}
			matched := false
			for _, v := range violations {
				if strings.Contains(v.detail, tc.want) {
					matched = true
					break
				}
			}
			if !matched {
				t.Fatalf("expected violation containing %q, got %v", tc.want, violations)
			}
		})
	}
}

func TestCheckFileSourceAllowsPureUsage(t *testing.T) {
	sigv4 := findSpec(t, "internal/sigv4")
	redact := findSpec(t, "internal/redact")
	allowlist := findSpec(t, "internal/allowlist")

	tests := []struct {
		name string
		spec packageSpec
		src  string
	}{
		{
			name: "sigv4 allows Header CanonicalHeaderKey MethodPut",
			spec: sigv4,
			src:  `package sigv4; import "net/http"; func f(h http.Header) (string, string) { return http.CanonicalHeaderKey("x"), http.MethodPut }`,
		},
		{
			name: "redact allows unsafe.Sizeof",
			spec: redact,
			src:  `package redact; import "unsafe"; func f() uintptr { return unsafe.Sizeof(uint64(0)) }`,
		},
		{
			name: "allowlist allows pure stdlib and pure internal import",
			spec: allowlist,
			src:  `package allowlist; import ("strings"; "github.com/dsfaccini/scro/proxy/internal/route"); func f() string { return strings.Join(route.DefaultFetchPaths, ",") }`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			violations, err := checkFileSource(tc.spec, "synthetic.go", []byte(tc.src))
			if err != nil {
				t.Fatalf("unexpected parse error: %v", err)
			}
			if len(violations) != 0 {
				t.Fatalf("expected no violations, got %v", violations)
			}
		})
	}
}
