package egress_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// dialFiles are the only files of internal/egress that open connections themselves: dial.go,
// which every client's connection goes through (directly or through the relay), and local.go,
// this machine's resolver.
var dialFiles = map[string]bool{"dial.go": true, "local.go": true}

// No other egress file opens a connection of its own, so a relay can't be bypassed by a dial
// that doesn't go through dial.go.
func TestOnlyTheDialFilesOpenConnections(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	scanned := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") || dialFiles[name] {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		scanned++
		for _, v := range dialViolations(name, src) {
			t.Error(v)
		}
	}
	if scanned < 5 {
		t.Errorf("the scan saw only %d files", scanned)
	}
}

// dialViolations lists each place in a Go source file that opens a connection itself: a
// net.Dialer literal, net.Dial, a DialUDP, a crypto/tls dial, or one of miekg/dns's
// self-dialling exchanges (a Client's Exchange or ExchangeContext, or dns.Exchange).
func dialViolations(name string, src []byte) []string {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
	if err != nil {
		return []string{err.Error()}
	}
	imports := map[string]string{} // the local name of each import -> its path
	for _, spec := range f.Imports {
		path, _ := strconv.Unquote(spec.Path.Value)
		local := path[strings.LastIndex(path, "/")+1:]
		if spec.Name != nil {
			local = spec.Name.Name
		}
		imports[local] = path
	}
	usesDNS := false
	for _, path := range imports {
		usesDNS = usesDNS || path == "github.com/miekg/dns"
	}
	pkgOf := func(e ast.Expr) string {
		if id, ok := e.(*ast.Ident); ok {
			return imports[id.Name]
		}
		return ""
	}
	var out []string
	report := func(n ast.Node, what string) {
		out = append(out, fmt.Sprintf("%s: %s opens a connection outside dial.go; dial through Egress.dialTCP", fset.Position(n.Pos()), what))
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CompositeLit:
			if sel, ok := x.Type.(*ast.SelectorExpr); ok && pkgOf(sel.X) == "net" && sel.Sel.Name == "Dialer" {
				report(x, "a net.Dialer literal")
			}
		case *ast.SelectorExpr:
			switch name := x.Sel.Name; {
			case pkgOf(x.X) == "net" && name == "Dial":
				report(x, "net.Dial")
			case strings.Contains(name, "DialUDP"):
				report(x, name)
			case pkgOf(x.X) == "crypto/tls" && strings.HasPrefix(name, "Dial"):
				report(x, "tls."+name)
			case usesDNS && (name == "Exchange" || name == "ExchangeContext"):
				report(x, "miekg/dns "+name)
			}
		}
		return true
	})
	return out
}

// The scan finds each way of opening a connection, whatever the import is named, and nothing
// else.
func TestDialViolations(t *testing.T) {
	t.Parallel()
	const head = "package egress\n\nimport (\n\t\"context\"\n\t\"crypto/tls\"\n\tstdnet \"net\"\n\t\"net/netip\"\n\n\t\"github.com/miekg/dns\"\n)\n\n"
	for _, c := range []struct {
		body string
		want int
	}{
		{"func f() { d := stdnet.Dialer{}; _ = d }", 1},
		{"func f() { _ = &stdnet.Dialer{Timeout: 1} }", 1},
		{`func f() { _, _ = stdnet.Dial("tcp", "x") }`, 1},
		{`func f() { _, _ = stdnet.DialUDP("udp", nil, nil) }`, 1},
		{`func f() { _, _ = tls.Dial("tcp", "x", nil) }`, 1},
		{`func f() { _, _ = tls.DialWithDialer(nil, "tcp", "x", nil) }`, 1},
		{`func f(m *dns.Msg) { _, _ = dns.Exchange(m, "x") }`, 1},
		{`func f(m *dns.Msg) { c := &dns.Client{}; _, _, _ = c.Exchange(m, "x") }`, 1},
		{`func f(ctx context.Context, m *dns.Msg) { c := &dns.Client{}; _, _, _ = c.ExchangeContext(ctx, m, "x") }`, 1},
		{`func f(ctx context.Context, m *dns.Msg, conn *dns.Conn) { c := &dns.Client{}; _, _, _ = c.ExchangeWithConnContext(ctx, m, conn) }`, 0},
		{`func f() { _ = stdnet.JoinHostPort("a", "1"); _ = netip.Addr{} }`, 0},
		{`func f(ctx context.Context) { _, _ = dialTCP(ctx, "x") }`, 0},
	} {
		if got := dialViolations("x.go", []byte(head+c.body+"\n")); len(got) != c.want {
			t.Errorf("%s: %d violations %q, want %d", c.body, len(got), got, c.want)
		}
	}
}
