package vless

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/vmess"
)

// rbScript is a scripted underlay for the ReadBuffered tests: Read hands out
// the script in order and counts the calls. Once frozen, Read fails with
// errRbFrozen instead of touching the script, which turns "this Read must be
// served from userspace memory" into an observable error rather than a bare
// count.
type rbScript struct {
	script []byte
	reads  int
	frozen bool
}

var errRbFrozen = errors.New("read_buffered_test: underlay read while frozen")

func (s *rbScript) Read(p []byte) (int, error) {
	s.reads++
	if s.frozen {
		return 0, errRbFrozen
	}
	if len(s.script) == 0 {
		return 0, io.EOF
	}
	n := copy(p, s.script)
	s.script = s.script[n:]
	return n, nil
}
func (s *rbScript) Write(p []byte) (int, error)      { return len(p), nil }
func (s *rbScript) Close() error                     { return nil }
func (s *rbScript) LocalAddr() net.Addr              { return nil }
func (s *rbScript) RemoteAddr() net.Addr             { return nil }
func (s *rbScript) SetDeadline(time.Time) error      { return nil }
func (s *rbScript) SetReadDeadline(time.Time) error  { return nil }
func (s *rbScript) SetWriteDeadline(time.Time) error { return nil }

func rbCheckBuffered(t *testing.T, step string, conn *Conn, want int) {
	t.Helper()
	if got := conn.ReadBuffered(); got != want {
		t.Fatalf("%s: ReadBuffered() = %d, want %d", step, got, want)
	}
	if got := netproxy.ReadBuffered(conn); got != want {
		t.Fatalf("%s: netproxy.ReadBuffered(conn) = %d, want %d", step, got, want)
	}
}

func rbRead(t *testing.T, conn io.Reader, p []byte) int {
	t.Helper()
	n, err := conn.Read(p)
	if err != nil {
		t.Fatalf("Read(%d bytes) = %d, %v", len(p), n, err)
	}
	return n
}

// TestConnReadBufferedForwardsBufferedReader pins the dialer's shape: the
// VLESS layer reads the response header and then passes Reads straight
// through to the buffered reader beneath it, so the hint must equal exactly
// the plaintext that layer holds, and a Read of that many bytes must be
// served without touching the underlay.
func TestConnReadBufferedForwardsBufferedReader(t *testing.T) {
	plaintext := bytes.Repeat([]byte("vless plaintext,"), 400)
	// Response header: version 0, no addons.
	wire := append([]byte{0, 0}, plaintext...)
	under := &rbScript{script: wire}
	buffered := netproxy.ForceBufferedReaderConn(under, 32<<10)
	conn := &Conn{
		Conn: buffered,
		metadata: Metadata{Metadata: vmess.Metadata{
			Metadata: protocol.Metadata{IsClient: true},
			Network:  "tcp",
		}},
		cmdKey: make([]byte, 16),
	}
	buf := make([]byte, len(plaintext))

	rbCheckBuffered(t, "before the first Read", conn, 0)
	if under.reads != 0 {
		t.Fatalf("ReadBuffered touched the underlay: reads = %d", under.reads)
	}

	got := append([]byte(nil), buf[:rbRead(t, conn, buf[:1])]...)
	if under.reads != 1 {
		t.Fatalf("first Read: underlay reads = %d, want 1 (bufio pulled the stream)", under.reads)
	}
	reads := under.reads
	rbCheckBuffered(t, "after 1 byte", conn, len(plaintext)-1)
	under.frozen = true
	got = append(got, buf[:rbRead(t, conn, buf[:conn.ReadBuffered()])]...)
	rbCheckBuffered(t, "after draining", conn, 0)
	if under.reads != reads {
		t.Fatalf("draining read the underlay: reads = %d, want %d", under.reads, reads)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("plaintext mismatch: got %d bytes, want %d", len(got), len(plaintext))
	}
	if buffered.ReadBuffered() != 0 {
		t.Fatalf("bufio layer still reports %d bytes", buffered.ReadBuffered())
	}
}
