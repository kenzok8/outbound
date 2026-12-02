package netproxy

import (
	"bytes"
	"errors"
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// readInPieces reads n bytes through c with io.ReadFull calls of at most
// piece bytes, the way a chunked protocol reads its frames.
func readInPieces(t testing.TB, c *BufferedReaderConn, n, piece int) {
	t.Helper()
	buf := make([]byte, piece)
	for done := 0; done < n; {
		want := min(piece, n-done)
		if _, err := io.ReadFull(c, buf[:want]); err != nil {
			t.Fatalf("read %d of %d: %v", done, n, err)
		}
		done += want
	}
}

// parkedRead starts a Read on c that can only return once the peer sends or
// closes, waits until the reader has parked and holds it there, and returns
// the held bytes of pooled window and a function that lets the park proceed.
// While held, the reader's state is safe to inspect.
func parkedRead(t testing.TB, c *BufferedReaderConn, probe *parkProbeConn) (held int64, done <-chan struct{}, release func()) {
	t.Helper()
	finished := make(chan struct{})
	probe.holdNextPark()
	go func() {
		defer close(finished)
		_, _ = c.Read(make([]byte, 8))
	}()
	select {
	case <-probe.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("reader never parked")
	}
	held = parkedBytes(c, probe)
	var once atomic.Bool
	release = func() {
		if once.CompareAndSwap(false, true) {
			probe.release()
		}
	}
	t.Cleanup(release)
	return held, finished, release
}

// parkedTCPPair is a loopback pair whose client side goes through a
// BufferedReaderConn built over a parkProbeConn.
func parkedTCPPair(t testing.TB) (*BufferedReaderConn, net.Conn, *parkProbeConn) {
	t.Helper()
	client, server := tcpPair(t)
	probe := newParkProbeConn(client)
	return ForceBufferedReaderConn(probe, 0), server, probe
}

// TestBufferedReaderParksOnNoWindowAfterBurst checks the idle contract for
// the socket path: after a burst of any shape has been read, the connection
// parks inside Read holding no pooled window at all, and the window comes
// back on the next read.
func TestBufferedReaderParksOnNoWindowAfterBurst(t *testing.T) {
	for _, burst := range []int{4096, 32 << 10, 36 << 10, 64 << 10, 100 << 10} {
		t.Run(strconv.Itoa(burst), func(t *testing.T) {
			c, server, probe := parkedTCPPair(t)
			defer func() { _ = server.Close() }()
			payload := bytes.Repeat([]byte("x"), burst)
			go func() { _, _ = server.Write(payload) }()
			readInPieces(t, c, burst, 16<<10)
			if got := c.reader.HeldBytes(); got != defaultReadBufferSize {
				t.Fatalf("between reads the reader holds %d bytes, want the %d-byte window", got, defaultReadBufferSize)
			}
			// Drop the transfer's last underlay read signal before parking.
			select {
			case <-probe.entered:
			default:
			}
			held, done, release := parkedRead(t, c, probe)
			if held != 0 {
				t.Fatalf("parked reader holds %d bytes", held)
			}
			if got := c.reader.Size(); got != defaultReadBufferSize {
				t.Fatalf("window size while parked = %d", got)
			}
			release()
			if _, err := server.Write([]byte("y")); err != nil {
				t.Fatal(err)
			}
			<-done
			if got := c.reader.HeldBytes(); got != defaultReadBufferSize {
				t.Fatalf("window after wake = %d", got)
			}
		})
	}
}

// TestBufferedReaderBulkReadsStayFullSize checks the bulk contract for the
// socket path: data that is already queued is read in full-size windows, one
// socket read per window, with no smaller reads in between.
func TestBufferedReaderBulkReadsStayFullSize(t *testing.T) {
	c, server, probe := parkedTCPPair(t)
	defer func() { _ = server.Close() }()
	// Make room for the whole burst in the receive queue, so every read
	// finds a full window waiting (the default queue is smaller than this).
	if err := probe.SetReadBuffer(1 << 20); err != nil {
		t.Fatal(err)
	}
	const windows = 8
	payload := bytes.Repeat([]byte("z"), windows*defaultReadBufferSize)
	if _, err := server.Write(payload); err != nil {
		t.Fatal(err)
	}
	// A returned Write only means the bytes left the sender. Wait until they
	// are all queued, so that every read finds a full window waiting.
	waitQueued(t, probe.TCPConn, len(payload))
	readInPieces(t, c, len(payload), 16<<10)
	reads := probe.socketReads.Load()
	if reads != windows {
		t.Fatalf("256 KiB took %d socket reads, want %d full windows", reads, windows)
	}
}

// TestBufferedReaderParkedWindowSurvivesDeadline checks that a read deadline
// expiring during a park ends the read with the deadline error (nothing is
// released, the next read takes a window again) and that the window is back
// for the data that follows.
func TestBufferedReaderParkedWindowSurvivesDeadline(t *testing.T) {
	c, server, probe := parkedTCPPair(t)
	defer func() { _ = server.Close() }()
	if err := c.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	held, done, release := parkedRead(t, c, probe)
	if held != 0 {
		t.Fatalf("parked reader holds %d bytes", held)
	}
	release()
	<-done
	if got := c.reader.Size(); got != defaultReadBufferSize {
		t.Fatal("a retryable error must not release the reader")
	}
	if err := c.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = server.Write([]byte("ok")) }()
	buf := make([]byte, 2)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ok" {
		t.Fatalf("read after deadline: %q, %v", buf, err)
	}
	if got := c.reader.HeldBytes(); got != defaultReadBufferSize {
		t.Fatalf("window after retry = %d", got)
	}
}

// TestBufferedReaderCloseWhileParkedReleases checks the terminal release on
// the socket path: the park ends in net.ErrClosed and the reader is Put.
func TestBufferedReaderCloseWhileParkedReleases(t *testing.T) {
	for _, who := range []string{"peer", "self"} {
		t.Run(who, func(t *testing.T) {
			c, server, probe := parkedTCPPair(t)
			defer func() { _ = server.Close() }()
			_, done, release := parkedRead(t, c, probe)
			release()
			if who == "peer" {
				_ = server.Close()
			} else {
				_ = c.Close()
			}
			<-done
			if got := c.reader.Size(); got != 0 {
				t.Fatalf("reader not released after %s closed: size %d", who, got)
			}
		})
	}
}

// TestBufferedReaderEOFWhileParkedReleases: the peer's FIN ends the parked
// read with io.EOF and releases the reader.
func TestBufferedReaderEOFWhileParkedReleases(t *testing.T) {
	c, server, probe := parkedTCPPair(t)
	held, done, release := parkedRead(t, c, probe)
	if held != 0 {
		t.Fatalf("parked reader holds %d bytes", held)
	}
	release()
	_ = server.Close()
	<-done
	if got := c.reader.Size(); got != 0 {
		t.Fatalf("reader not released after EOF: size %d", got)
	}
}

// TestBufferedReaderResetWhileParked checks that a reset surfacing on the
// socket path is an error that carries ECONNRESET, as net.Conn.Read's would.
func TestBufferedReaderResetWhileParked(t *testing.T) {
	c, server, probe := parkedTCPPair(t)
	errc := make(chan error, 1)
	probe.holdNextPark()
	go func() {
		_, err := c.Read(make([]byte, 8))
		errc <- err
	}()
	select {
	case <-probe.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("reader never parked")
	}
	probe.release()
	if err := server.(*net.TCPConn).SetLinger(0); err != nil {
		t.Fatal(err)
	}
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	err := <-errc
	if err == io.EOF {
		t.Skip("a linger-0 close of the loopback peer reads as EOF on this kernel: a plain read(2) returns 0 as well, so ECONNRESET cannot be exercised here")
	}
	if !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("reset while parked: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if got := c.reader.Size(); got != 0 {
		t.Fatalf("reader not released after reset: size %d", got)
	}
}
