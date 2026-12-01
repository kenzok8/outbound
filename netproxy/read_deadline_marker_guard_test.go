package netproxy

import (
	"os"
	"path/filepath"
	"sort"
	"testing"
)

const readMarkerMethod = "ReadDeadlineClosesSession"

// TestReadDeadlineMarkerCoversDelegatingWrappers is the read-side counterpart of
// TestWriteDeadlineMarkerCoversDelegatingWrappers: every concrete type that
// exposes SetReadDeadline must also make the optional ReadDeadlineBehavior
// declaration reachable. Interface embedding promotes SetReadDeadline but not an
// unknown optional method, so a wrapper that loses the forward silently turns a
// session-closing read deadline into one callers believe is ordinary.
//
// Structural rather than reflective, so it also covers types whose constructors
// need a live connection.
func TestReadDeadlineMarkerCoversDelegatingWrappers(t *testing.T) {
	root := moduleRoot(t)
	checked := 0
	for _, dir := range delegatingWrapperPackages {
		pkgDir := filepath.Join(root, dir)
		decls := collectPackageDecls(t, pkgDir)

		var candidates []string
		for name := range decls.types {
			if decls.methods[name+".SetReadDeadline"] || decls.embedsDeadlineConn[name] {
				candidates = append(candidates, name)
			}
		}
		sort.Strings(candidates)

		for _, name := range candidates {
			checked++
			if decls.declaresMarkerFor(name, readMarkerMethod) {
				continue
			}
			t.Errorf("%s: type %s exposes SetReadDeadline (declared, or promoted from an "+
				"embedded conn) but neither it nor an embedded struct declares %s, so the "+
				"wrapped conn's read-deadline declaration is erased here",
				dir, name, readMarkerMethod)
		}
	}
	if checked < 10 {
		t.Fatalf("only %d conn-shaped types inspected; the scanner is not seeing the wrapper "+
			"types it is supposed to guard", checked)
	}
}

// TestReadDeadlineMarkerGuardSeesKnownTypes pins that the scanner still finds the
// types this guard exists for: a rename or a move would otherwise turn the guard
// into a silent no-op.
func TestReadDeadlineMarkerGuardSeesKnownTypes(t *testing.T) {
	root := moduleRoot(t)
	decls := collectPackageDecls(t, filepath.Join(root, "transport/simpleobfs"))
	for _, name := range []string{"TLSObfs", "HTTPObfs"} {
		if !decls.types[name] {
			t.Fatalf("transport/simpleobfs: type %s not found; the guard is scanning the wrong thing", name)
		}
		if !decls.declaresMarkerFor(name, readMarkerMethod) {
			t.Fatalf("transport/simpleobfs: %s.%s not detected", name, readMarkerMethod)
		}
	}
}

// TestReadDeadlineMarkerGuardDetectsErasure is the negative control: an
// embedded-interface wrapper WITHOUT the forward must be reported.
func TestReadDeadlineMarkerGuardDetectsErasure(t *testing.T) {
	dir := t.TempDir()
	src := `package synthetic

import (
	"net"
	"time"
)

type erasedConn struct {
	net.Conn
}

func (c *erasedConn) SetReadDeadline(t time.Time) error { return c.Conn.SetReadDeadline(t) }
`
	if err := os.WriteFile(filepath.Join(dir, "conn.go"), []byte(src), 0o600); err != nil {
		t.Fatalf("write synthetic package: %v", err)
	}
	decls := collectPackageDecls(t, dir)
	if !decls.methods["erasedConn.SetReadDeadline"] {
		t.Fatal("scanner missed the synthetic SetReadDeadline definer")
	}
	if !decls.embedsDeadlineConn["erasedConn"] {
		t.Fatal("scanner missed the embedded deadline-bearing conn")
	}
	if decls.declaresMarkerFor("erasedConn", readMarkerMethod) {
		t.Fatal("scanner reported a marker the synthetic package does not declare")
	}
}
