package shadowsocks_stream

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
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

func rbCheckBuffered(t *testing.T, step string, conn *TcpConn, want int) {
	t.Helper()
	if got := conn.ReadBuffered(); got != want {
		t.Fatalf("%s: ReadBuffered() = %d, want %d", step, got, want)
	}
	// The relay reaches the conn through the generic walk, which must not
	// stop at this layer.
	if got := netproxy.ReadBuffered(conn); got != want {
		t.Fatalf("%s: netproxy.ReadBuffered(conn) = %d, want %d", step, got, want)
	}
}

func rbRead(t *testing.T, conn *TcpConn, p []byte) int {
	t.Helper()
	n, err := conn.Read(p)
	if err != nil {
		t.Fatalf("Read(%d bytes) = %d, %v", len(p), n, err)
	}
	return n
}

// TestTcpConnReadBufferedForwardsBufferedReader pins the dialer's shape: a
// BufferedReaderConn beneath a layer that keeps nothing itself. The hint
// must equal exactly the plaintext the bufio layer holds, and a Read of
// that many bytes must be served without touching the underlay.
func TestTcpConnReadBufferedForwardsBufferedReader(t *testing.T) {
	plaintext := bytes.Repeat([]byte("shadowsocks-stream plaintext,"), 300)
	wire, decryptor := encryptedStream(t, "aes-256-cfb", plaintext)
	under := &rbScript{script: wire}
	conn := NewTcpConn(netproxy.ForceBufferedReaderConn(under, 32<<10), decryptor)
	buf := make([]byte, len(plaintext))

	rbCheckBuffered(t, "before the first Read", conn, 0)
	if under.reads != 0 {
		t.Fatalf("ReadBuffered touched the underlay: reads = %d", under.reads)
	}

	got := append([]byte(nil), buf[:rbRead(t, conn, buf[:5])]...)
	if under.reads != 1 {
		t.Fatalf("first Read: underlay reads = %d, want 1 (bufio pulled the stream)", under.reads)
	}
	reads := under.reads
	// bufio pulls the whole stream at once, so the unread plaintext is
	// exactly what the buffered layer reports.
	rbCheckBuffered(t, "after 5 bytes", conn, len(plaintext)-5)
	under.frozen = true
	got = append(got, buf[:rbRead(t, conn, buf[:conn.ReadBuffered()])]...)
	rbCheckBuffered(t, "after draining", conn, 0)
	if under.reads != reads {
		t.Fatalf("draining read the underlay: reads = %d, want %d", under.reads, reads)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("plaintext mismatch: got %d bytes, want %d", len(got), len(plaintext))
	}
}

// TestTcpConnReadBufferedPlainUnderlayHoldsNothing shows the layer itself
// never retains plaintext: with no buffered reader beneath it the hint is
// always zero, including right after a partial read.
func TestTcpConnReadBufferedPlainUnderlayHoldsNothing(t *testing.T) {
	plaintext := bytes.Repeat([]byte("x"), 1000)
	wire, decryptor := encryptedStream(t, "aes-256-cfb", plaintext)
	under := &rbScript{script: wire}
	conn := NewTcpConn(under, decryptor)
	buf := make([]byte, len(plaintext))

	if n := rbRead(t, conn, buf[:5]); n != 5 {
		t.Fatalf("first Read = %d, want 5", n)
	}
	reads := under.reads
	rbCheckBuffered(t, "after 5 bytes", conn, 0)
	// The next Read must go to the underlay: nothing was retained here.
	under.frozen = true
	if n, err := conn.Read(buf[5:6]); n != 0 || !errors.Is(err, errRbFrozen) {
		t.Fatalf("Read after a partial read = %d, %v, want the underlay to be consulted", n, err)
	}
	under.frozen = false
	if n := rbRead(t, conn, buf[5:]); n != len(plaintext)-5 {
		t.Fatalf("rest = %d, want %d", n, len(plaintext)-5)
	}
	if under.reads != reads+2 {
		t.Fatalf("underlay reads = %d, want %d (the probe plus the refill)", under.reads, reads+2)
	}
	rbCheckBuffered(t, "after draining", conn, 0)
}
