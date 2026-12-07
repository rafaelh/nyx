package egress_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Enforce network imports only in egress, narrowly allow unix signals/locks elsewhere and
// allow os/exec only in internal/ghauth, which runs gh.
func TestPassiveBoundaryImports(t *testing.T) {
	t.Parallel()
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(root, "go.mod")); err == nil {
			break
		}
		parent := filepath.Dir(root)
		if parent == root {
			t.Fatal("go.mod not found")
		}
		root = parent
	}
	// Check each supported build target so platform-specific files cannot evade the import
	// boundary. Keep targets aligned with Makefile.
	for _, target := range []string{"darwin/amd64", "darwin/arm64", "linux/amd64", "linux/arm64"} {
		t.Run(strings.ReplaceAll(target, "/", "-"), func(t *testing.T) {
			t.Parallel()
			goos, goarch, _ := strings.Cut(target, "/")
			checkBoundary(t, root, goos, goarch)
		})
	}
}

// forbidden are the network and raw system-call imports that only internal/egress may use.
var forbidden = map[string]bool{
	"net": true, "net/http": true, "crypto/tls": true, "syscall": true,
	"github.com/miekg/dns": true,
}

// execAllowed is the one first-party package allowed os/exec: internal/ghauth runs gh to read the
// token it holds. Every other package, internal/egress included, runs no other program.
const execAllowed = "/internal/ghauth"

func isEgress(importPath string) bool {
	return strings.HasSuffix(importPath, "/internal/egress") || strings.Contains(importPath, "/internal/egress/")
}

// importViolations lists what is wrong with a first-party package's imports, leaving the
// golang.org/x/sys/unix identifiers to checkUnixUse.
func importViolations(importPath string, imports []string) []string {
	var msgs []string
	runsGH := strings.HasSuffix(importPath, execAllowed)
	for _, imp := range imports {
		switch {
		case imp == "os/exec":
			if !runsGH { // forbidden even in internal/egress
				msgs = append(msgs, fmt.Sprintf("%s imports %s; only internal/ghauth runs another program (gh)", importPath, imp))
			}
		case runsGH && (imp == "net" || strings.HasPrefix(imp, "net/") || imp == "crypto/tls" || imp == "syscall"):
			msgs = append(msgs, fmt.Sprintf("%s imports %s; internal/ghauth runs gh and does no network or system-call I/O", importPath, imp))
		case isEgress(importPath):
		case forbidden[imp]:
			msgs = append(msgs, fmt.Sprintf("%s imports %s directly; route it through internal/egress", importPath, imp))
		}
	}
	return msgs
}

// unixAllowed limits non-egress use to signals and file locks, excluding raw socket APIs.
const unixPkg = "golang.org/x/sys/unix"

var unixAllowed = map[string]map[string]bool{
	"/internal/cli": {"SIGTERM": true, "SIGHUP": true},
	"/internal/flock": {"Flock": true, "LOCK_EX": true, "LOCK_NB": true, "LOCK_UN": true, "EWOULDBLOCK": true,
		// Record locks on the run file: take one, and test one without taking it.
		"FcntlFlock": true, "Flock_t": true, "F_SETLK": true, "F_GETLK": true, "F_WRLCK": true,
		"F_UNLCK": true, "EAGAIN": true, "EACCES": true},
}

func checkBoundary(t *testing.T, root, goos, goarch string) {
	t.Helper()
	cmd := exec.Command("go", "list", "-json=ImportPath,Dir,GoFiles,Imports", "./...")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0")
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("go list: %v\n%s", err, errb.String())
	}
	dec := json.NewDecoder(&out)
	checked := 0
	for dec.More() {
		var p struct {
			ImportPath string   `json:"ImportPath"`
			Dir        string   `json:"Dir"`
			GoFiles    []string `json:"GoFiles"`
			Imports    []string `json:"Imports"`
		}
		if err := dec.Decode(&p); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(p.ImportPath, "/internal/") && !strings.Contains(p.ImportPath, "/cmd/") {
			continue
		}
		checked++
		for _, msg := range importViolations(p.ImportPath, p.Imports) {
			t.Error(msg)
		}
		if !isEgress(p.ImportPath) && slices.Contains(p.Imports, unixPkg) {
			checkUnixUse(t, p.ImportPath, p.Dir, p.GoFiles)
		}
	}
	if checked < 5 {
		t.Errorf("boundary test only saw %d packages", checked)
	}
}

// checkUnixUse fails for any golang.org/x/sys/unix identifier the package is
// not allowed, including a dot or blank import that would hide its uses.
func checkUnixUse(t *testing.T, importPath, dir string, files []string) {
	t.Helper()
	var allowed map[string]bool
	for suffix, names := range unixAllowed {
		if strings.HasSuffix(importPath, suffix) {
			allowed = names
		}
	}
	if allowed == nil {
		t.Errorf("%s imports golang.org/x/sys/unix; route network access through internal/egress", importPath)
		return
	}
	fset := token.NewFileSet()
	for _, name := range files {
		f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		local := ""
		for _, spec := range f.Imports {
			if path, _ := strconv.Unquote(spec.Path.Value); path != unixPkg {
				continue
			}
			local = "unix"
			if spec.Name != nil {
				local = spec.Name.Name
			}
		}
		switch local {
		case "":
			continue
		case ".", "_":
			t.Errorf("%s: %s imports golang.org/x/sys/unix as %q", importPath, name, local)
			continue
		}
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == local && !allowed[sel.Sel.Name] {
				t.Errorf("%s: %s uses unix.%s; only %v are allowed outside internal/egress",
					importPath, fset.Position(sel.Pos()), sel.Sel.Name, slices.Sorted(maps.Keys(allowed)))
			}
			return true
		})
	}
}

// TestImportViolations pins the rules TestPassiveBoundaryImports applies to each package: only
// internal/ghauth may run another program, and it may not reach the network itself.
func TestImportViolations(t *testing.T) {
	t.Parallel()
	const mod = "github.com/rafaelh/nyx"
	cases := []struct {
		pkg     string
		imports []string
		bad     []string // the imports that must be reported, in order
	}{
		{mod + "/internal/ghauth", []string{"context", "os", "os/exec", "strings"}, nil},
		{mod + "/internal/cli", []string{"context", "os/exec"}, []string{"os/exec"}},
		{mod + "/internal/recon/run", []string{"os/exec"}, []string{"os/exec"}},
		{mod + "/cmd/nyx", []string{"os/exec"}, []string{"os/exec"}},
		{mod + "/internal/egress", []string{"net", "net/http", "crypto/tls", "os/exec"}, []string{"os/exec"}},
		{mod + "/internal/egress/egresstest", []string{"os/exec"}, []string{"os/exec"}},
		{mod + "/internal/ghauthx", []string{"os/exec"}, []string{"os/exec"}},
		{mod + "/internal/ghauth", []string{"net"}, []string{"net"}},
		{mod + "/internal/ghauth", []string{"net/http"}, []string{"net/http"}},
		{mod + "/internal/ghauth", []string{"net/url"}, []string{"net/url"}},
		{mod + "/internal/ghauth", []string{"net/netip"}, []string{"net/netip"}},
		{mod + "/internal/ghauth", []string{"crypto/tls"}, []string{"crypto/tls"}},
		{mod + "/internal/ghauth", []string{"syscall"}, []string{"syscall"}},
		{mod + "/internal/ghauth", []string{"github.com/miekg/dns"}, []string{"github.com/miekg/dns"}},
		{mod + "/internal/cli", []string{"net/http", "crypto/tls", "syscall"}, []string{"net/http", "crypto/tls", "syscall"}},
		{mod + "/internal/cli", []string{"net/url", "os", "context"}, nil},
	}
	for _, c := range cases {
		got := importViolations(c.pkg, c.imports)
		if len(got) != len(c.bad) {
			t.Errorf("%s importing %v: got %d violations %q, want %d (%v)", c.pkg, c.imports, len(got), got, len(c.bad), c.bad)
			continue
		}
		for i, imp := range c.bad {
			if !strings.Contains(got[i], c.pkg+" imports "+imp) {
				t.Errorf("%s importing %v: violation %d = %q, want one naming %s", c.pkg, c.imports, i, got[i], imp)
			}
		}
	}
	// The os/exec message names the one exception, so a reader knows where programs are run.
	for _, msg := range importViolations(mod+"/internal/cli", []string{"os/exec"}) {
		if !strings.Contains(msg, "internal/ghauth") {
			t.Errorf("os/exec violation %q does not name internal/ghauth", msg)
		}
	}
}
