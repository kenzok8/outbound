package nettest

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"
)

// scriptedConn is a netproxy-shaped conn whose read-deadline behaviour is
// scripted, so the probe verdict can be checked against a known answer. The
// probe is the instrument the transport conformance tests trust; an instrument
// that misreads a conforming conn, or a broken one, makes those tests
// meaningless, so it carries its own negative controls here.
type scriptedConn struct {
	mu        sync.Mutex
	deadline  time.Time
	dead      bool
	closed    chan struct{}
	closeOnce sync.Once

	// Script. Set before probing; read from the probe goroutine afterwards.
	ignoreDeadline bool  // a read never returns once the deadline has passed
	expiryErr      error // returned for an expired read; nil means os.ErrDeadlineExceeded
	destructive    bool  // the first expiry ends the session
}

func newScriptedConn() *scriptedConn {
	return &scriptedConn{closed: make(chan struct{})}
}

// ReadFrom fails an expired read the way the script asks. A session that stays
// alive keeps failing with a deadline expiry; a destroyed one reports closure.
func (c *scriptedConn) ReadFrom([]byte) (int, netip.AddrPort, error) {
	c.mu.Lock()
	deadline, dead := c.deadline, c.dead
	c.mu.Unlock()

	if dead {
		return 0, netip.AddrPort{}, io.EOF
	}
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		if c.ignoreDeadline {
			<-c.closed
			return 0, netip.AddrPort{}, io.EOF
		}
		if c.destructive {
			c.mu.Lock()
			c.dead = true
			c.mu.Unlock()
		}
		if c.expiryErr != nil {
			return 0, netip.AddrPort{}, c.expiryErr
		}
		return 0, netip.AddrPort{}, os.ErrDeadlineExceeded
	}
	<-c.closed
	return 0, netip.AddrPort{}, io.EOF
}

func (c *scriptedConn) Read([]byte) (int, error)                { return 0, io.EOF }
func (c *scriptedConn) Write(b []byte) (int, error)             { return len(b), nil }
func (c *scriptedConn) WriteTo(b []byte, _ string) (int, error) { return len(b), nil }
func (c *scriptedConn) SetDeadline(t time.Time) error           { return c.SetReadDeadline(t) }
func (c *scriptedConn) SetWriteDeadline(time.Time) error        { return nil }

func (c *scriptedConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
	return nil
}

func (c *scriptedConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

// netPacketConnAdapter exposes the same conn through net.PacketConn, the shape
// ProbeNetPacketConn takes.
type netPacketConnAdapter struct{ *scriptedConn }

func (a netPacketConnAdapter) ReadFrom(p []byte) (int, net.Addr, error) {
	n, _, err := a.scriptedConn.ReadFrom(p)
	return n, nil, err
}

func (a netPacketConnAdapter) WriteTo(p []byte, _ net.Addr) (int, error) {
	return len(p), nil
}

func (a netPacketConnAdapter) LocalAddr() net.Addr { return &net.UDPAddr{} }

func TestProbeReportsConformingConn(t *testing.T) {
	conn := newScriptedConn()
	defer conn.Close()

	p := ProbeNetproxyPacketConn(conn)
	if !p.Honoured || !p.DeadlineError || !p.Alive {
		t.Fatalf("conforming conn probed as honoured=%v deadlineErr=%v alive=%v err=%v; want all true",
			p.Honoured, p.DeadlineError, p.Alive, p.Err)
	}
}

func TestProbeDetectsIgnoredDeadline(t *testing.T) {
	conn := newScriptedConn()
	conn.ignoreDeadline = true // probe closes the conn it gave up on

	p := ProbeNetproxyPacketConn(conn)
	if p.Honoured {
		t.Fatalf("probe reported an ignored read deadline as honoured (err=%v)", p.Err)
	}
	if p.Alive {
		t.Fatal("probe reported a conn that ignored its deadline as alive")
	}
}

func TestProbeDetectsDestructiveDeadline(t *testing.T) {
	conn := newScriptedConn()
	conn.destructive = true
	defer conn.Close()

	p := ProbeNetproxyPacketConn(conn)
	if !p.Honoured || !p.DeadlineError {
		t.Fatalf("destructive conn probed as honoured=%v deadlineErr=%v; want both true",
			p.Honoured, p.DeadlineError)
	}
	if p.Alive {
		t.Fatal("probe reported a session destroyed by its own read deadline as alive")
	}
}

func TestProbeDetectsWrongError(t *testing.T) {
	conn := newScriptedConn()
	conn.expiryErr = io.EOF
	defer conn.Close()

	p := ProbeNetproxyPacketConn(conn)
	if !p.Honoured {
		t.Fatal("probe reported a conn that returned on expiry as ignoring the deadline")
	}
	if p.DeadlineError {
		t.Fatalf("probe accepted %v as a deadline expiry, so a caller cannot tell "+
			"a slow read from a closed session", p.Err)
	}
}

// TestProbeShapesAgree guards the two entry points against drifting apart: a
// transport must not pass conformance merely because it exposes one shape.
func TestProbeShapesAgree(t *testing.T) {
	cases := []struct {
		name string
		tune func(*scriptedConn)
	}{
		{"conforming", func(*scriptedConn) {}},
		{"destructive", func(c *scriptedConn) { c.destructive = true }},
		{"wrong-error", func(c *scriptedConn) { c.expiryErr = io.EOF }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			netproxyShaped := newScriptedConn()
			tc.tune(netproxyShaped)
			defer netproxyShaped.Close()

			netShaped := newScriptedConn()
			tc.tune(netShaped)
			defer netShaped.Close()

			want := ProbeNetproxyPacketConn(netproxyShaped)
			got := ProbeNetPacketConn(netPacketConnAdapter{netShaped})
			if got.Honoured != want.Honoured || got.DeadlineError != want.DeadlineError || got.Alive != want.Alive {
				t.Fatalf("shapes disagree: net.PacketConn honoured=%v deadlineErr=%v alive=%v; "+
					"netproxy.PacketConn honoured=%v deadlineErr=%v alive=%v",
					got.Honoured, got.DeadlineError, got.Alive,
					want.Honoured, want.DeadlineError, want.Alive)
			}
		})
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func TestIsDeadline(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"deadline-exceeded", os.ErrDeadlineExceeded, true},
		{"wrapped", fmt.Errorf("read: %w", os.ErrDeadlineExceeded), true},
		{"net-timeout", timeoutErr{}, true},
		{"eof", io.EOF, false},
		{"plain", errors.New("boom"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isDeadline(tc.err); got != tc.want {
				t.Fatalf("isDeadline(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}
