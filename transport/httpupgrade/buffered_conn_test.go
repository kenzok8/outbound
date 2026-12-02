package httpupgrade

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
)

// Releasing the reader must not cost the wrapper any of the optional
// capabilities it forwards for the wrapped conn.
var (
	_ interface{ CloseWrite() error } = (*bufferedConn)(nil)
	_ netproxy.ReadDeadlineBehavior   = (*bufferedConn)(nil)
	_ netproxy.WriteDeadlineBehavior  = (*bufferedConn)(nil)
)

const upgradeResponseHead = "HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n"

// probeConn is the client end of a test pipe. It counts the reads that reach
// the wrapped conn, so a test can tell bytes served from the handshake reader
// apart from bytes fetched from the wire, and it declares every optional
// capability bufferedConn is expected to keep forwarding.
type probeConn struct {
	netproxy.Conn
	reads      atomic.Int32
	closeWrite atomic.Bool
}

func (c *probeConn) Read(p []byte) (int, error) {
	c.reads.Add(1)
	return c.Conn.Read(p)
}

func (c *probeConn) CloseWrite() error {
	c.closeWrite.Store(true)
	return nil
}

func (c *probeConn) ReadDeadlineClosesSession() bool  { return true }
func (c *probeConn) WriteDeadlineClosesSession() bool { return true }

// pipeDialer hands the dialer a probeConn over one end of a net.Pipe and runs
// serve on the other end. The client end is published for the test, which
// reads it only after DialContext has returned.
type pipeDialer struct {
	serve func(server net.Conn)

	client *probeConn
}

func (d *pipeDialer) DialContext(context.Context, string, string) (netproxy.Conn, error) {
	client, server := net.Pipe()
	d.client = &probeConn{Conn: client}
	go func() {
		defer func() { _ = server.Close() }()
		d.serve(server)
	}()
	return d.client, nil
}

// readRequestHead consumes the upgrade request through its blank line, the
// point from which the server side may answer.
func readRequestHead(conn net.Conn) bool {
	var req bytes.Buffer
	buf := make([]byte, 256)
	for !bytes.Contains(req.Bytes(), []byte("\r\n\r\n")) {
		n, err := conn.Read(buf)
		if n > 0 {
			req.Write(buf[:n])
		}
		if err != nil {
			return false
		}
	}
	return true
}

// servePrefixThenWire answers the upgrade with prefix written in the same
// write as the response head, so the handshake pre-reads it behind the 101,
// and then writes "wire" once release fires. Every exit leaves the server end
// to its deferred Close, which also unblocks a failed test's deferred client
// Close.
func servePrefixThenWire(prefix []byte, release <-chan struct{}) func(net.Conn) {
	return func(server net.Conn) {
		if !readRequestHead(server) {
			return
		}
		if _, err := server.Write(append([]byte(upgradeResponseHead), prefix...)); err != nil {
			return
		}
		<-release
		// Blocks until the client reads it or closes its end.
		_, _ = server.Write([]byte("wire"))
	}
}

func TestBufferedConnReleasesReaderOncePreReadBytesDrain(t *testing.T) {
	const prefix = "payload"

	release := make(chan struct{})
	var releaseOnce sync.Once
	fire := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(fire)

	d := &pipeDialer{serve: servePrefixThenWire([]byte(prefix), release)}
	dialer := &Dialer{
		nextDialer: d,
		host:       "proxy.example",
		path:       "/upgrade",
	}
	conn, err := dialer.DialContext(context.Background(), "tcp", "proxy.example:80")
	if err != nil {
		t.Fatalf("DialContext() error = %v", err)
	}
	defer func() { _ = conn.Close() }()

	bc, ok := conn.(*bufferedConn)
	if !ok {
		t.Fatalf("DialContext() conn = %T, want *bufferedConn while pre-read bytes remain", conn)
	}
	if bc.reader == nil {
		t.Fatal("the handshake left no reader although bytes were pre-read")
	}
	if got := bc.reader.Buffered(); got != len(prefix) {
		t.Fatalf("pre-read bytes = %d, want %d", got, len(prefix))
	}
	probe := d.client
	readsAtDial := probe.reads.Load()

	assertForwarding := func(when string) {
		t.Helper()
		if !netproxy.ReadDeadlineClosesSession(conn) || !netproxy.WriteDeadlineClosesSession(conn) {
			t.Fatalf("%s: the wrapped conn's deadline declarations are no longer forwarded", when)
		}
	}
	assertForwarding("right after the upgrade")

	// A zero-length read neither consumes nor releases.
	if n, err := conn.Read(nil); n != 0 || err != nil {
		t.Fatalf("empty Read() = %d, %v, want 0, nil", n, err)
	}
	if bc.reader == nil {
		t.Fatal("an empty Read released the reader with bytes still buffered")
	}

	// Partial reads keep the reader while pre-read bytes remain, and serve
	// them without touching the wire.
	head := make([]byte, 3)
	if _, err := io.ReadFull(conn, head); err != nil {
		t.Fatalf("ReadFull(head) error = %v", err)
	}
	if string(head) != prefix[:len(head)] {
		t.Fatalf("head = %q, want %q", head, prefix[:len(head)])
	}
	if bc.reader == nil {
		t.Fatal("a partial read released the reader with bytes still buffered")
	}
	if got := bc.reader.Buffered(); got != len(prefix)-len(head) {
		t.Fatalf("bytes left after a partial read = %d, want %d", got, len(prefix)-len(head))
	}
	if got := probe.reads.Load(); got != readsAtDial {
		t.Fatalf("reads reaching the wrapped conn = %d, want %d: pre-read bytes must be served by the reader", got, readsAtDial)
	}

	// Consuming the last pre-read byte releases the reader.
	rest := make([]byte, len(prefix)-len(head))
	if _, err := io.ReadFull(conn, rest); err != nil {
		t.Fatalf("ReadFull(rest) error = %v", err)
	}
	if string(rest) != prefix[len(head):] {
		t.Fatalf("rest = %q, want %q", rest, prefix[len(head):])
	}
	if bc.reader != nil {
		t.Fatalf("reader = %p, want nil once the pre-read bytes are consumed", bc.reader)
	}
	if got := probe.reads.Load(); got != readsAtDial {
		t.Fatalf("reads reaching the wrapped conn = %d, want %d: pre-read bytes must be served by the reader", got, readsAtDial)
	}
	assertForwarding("after the reader was released")

	// The next read reaches the wire, not a stale reader.
	fire()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, len("wire")+1)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("Read() after the drain error = %v", err)
	}
	if string(buf[:n]) != "wire" {
		t.Fatalf("Read() after the drain = %q, want \"wire\"", buf[:n])
	}
	if got := probe.reads.Load(); got != readsAtDial+1 {
		t.Fatalf("reads reaching the wrapped conn = %d, want %d: the read after the drain must hit the wire", got, readsAtDial+1)
	}
	if bc.reader != nil {
		t.Fatalf("reader = %p after a wire read, want nil", bc.reader)
	}

	if err := bc.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite() error = %v", err)
	}
	if !probe.closeWrite.Load() {
		t.Fatal("CloseWrite no longer reaches the wrapped conn")
	}
}

// serveChunks writes the response head together with the first chunk and the
// rest one chunk per write, so the prefix reaches the client in several
// wrapped reads, then waits for the client to close.
func serveChunks(prefix []byte, writeSize int) func(net.Conn) {
	return func(server net.Conn) {
		if !readRequestHead(server) {
			return
		}
		if _, err := server.Write(append([]byte(upgradeResponseHead), prefix[:writeSize]...)); err != nil {
			return
		}
		for off := writeSize; off < len(prefix); off += writeSize {
			end := min(off+writeSize, len(prefix))
			if _, err := server.Write(prefix[off:end]); err != nil {
				return
			}
		}
		buf := make([]byte, 1)
		_, _ = server.Read(buf)
	}
}

// The handshake reader holds 32 KiB. A longer prefix arrives in several
// writes, so the handover from the reader to direct reads happens mid-stream
// and must neither lose nor reorder bytes.
func TestDialContextPreservesPrefixLargerThanReaderBuffer(t *testing.T) {
	const total = 40 << 10
	const writeSize = 8 << 10

	prefix := make([]byte, total)
	for i := range prefix {
		prefix[i] = byte(i)
	}
	d := &pipeDialer{serve: serveChunks(prefix, writeSize)}
	dialer := &Dialer{
		nextDialer: d,
		host:       "proxy.example",
		path:       "/upgrade",
	}
	conn, err := dialer.DialContext(context.Background(), "tcp", "proxy.example:80")
	if err != nil {
		t.Fatalf("DialContext() error = %v", err)
	}
	defer func() { _ = conn.Close() }()

	bc, ok := conn.(*bufferedConn)
	if !ok {
		t.Fatalf("DialContext() conn = %T, want *bufferedConn while pre-read bytes remain", conn)
	}
	got := make([]byte, total)
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("ReadFull() error = %v", err)
	}
	if !bytes.Equal(got, prefix) {
		t.Fatal("prefix bytes were lost or reordered across the reader handover")
	}
	if bc.reader != nil {
		t.Fatalf("reader = %p, want nil once the pre-read bytes are consumed", bc.reader)
	}
}
