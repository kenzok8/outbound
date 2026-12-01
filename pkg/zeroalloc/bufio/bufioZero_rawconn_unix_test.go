//go:build unix

package bufio

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// signalRawConn wraps a socket's RawConn and reports the buffered reader's
// parks: the reader's callback returns false right before it blocks in the
// network poller, which is also after it put its window back. A park that
// was announced with arm is then held until holdAtPark's release function
// runs, so a test can inspect the reader's state without racing the wake-up.
type signalRawConn struct {
	syscall.RawConn
	invocations atomic.Int64
	hold        atomic.Bool
	parked      chan struct{}
	resume      chan struct{}
}

// arm makes the next park wait for holdAtPark's release. Call it before the
// read that is going to park.
func (r *signalRawConn) arm() { r.hold.Store(true) }

func (r *signalRawConn) Read(f func(uintptr) bool) error {
	return r.RawConn.Read(func(fd uintptr) bool {
		r.invocations.Add(1)
		done := f(fd)
		if !done {
			select {
			case r.parked <- struct{}{}:
			default:
			}
			if r.hold.Load() {
				<-r.resume
			}
		}
		return done
	})
}

func (r *signalRawConn) dataReads() int64 { return r.invocations.Load() }

// rawPair is a loopback TCP pair with a signalRawConn on the client side.
func rawPair(t testing.TB) (client *net.TCPConn, server net.Conn, raw *signalRawConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ch := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		ch <- c
	}()
	dialer := net.Dialer{Timeout: 5 * time.Second}
	c, err := dialer.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	select {
	case server = <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("peer never accepted")
	}
	t.Cleanup(func() {
		c.Close()
		server.Close()
	})
	rc, err := c.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	return c.(*net.TCPConn), server, &signalRawConn{RawConn: rc, parked: make(chan struct{}, 1), resume: make(chan struct{})}
}

// holdAtPark waits for the reader to release its window for a park and holds
// it there; the returned function lets the park proceed (and is idempotent,
// also registered as a cleanup so a failing test does not leak the reader).
func holdAtPark(t testing.TB, raw *signalRawConn) (release func()) {
	t.Helper()
	select {
	case <-raw.parked:
	case <-time.After(5 * time.Second):
		t.Fatal("reader never parked")
	}
	var once sync.Once
	release = func() {
		once.Do(func() {
			raw.hold.Store(false)
			raw.resume <- struct{}{}
		})
	}
	t.Cleanup(release)
	return release
}

// readInBackground runs r.Read(p) on its own goroutine and hands back the
// result channel.
func readInBackground(r *Reader, p []byte) <-chan error {
	done := make(chan error, 1)
	go func() {
		_, err := r.Read(p)
		done <- err
	}()
	return done
}

func await(t testing.TB, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("read never returned")
		return nil
	}
}

func TestRawReaderParksOnNoWindow(t *testing.T) {
	client, server, raw := rawPair(t)
	r := NewReaderSizeRawConn(client, 32<<10, raw)
	if r.Size() != 32<<10 || r.HeldBytes() != 32<<10 {
		t.Fatalf("before reading: size=%d held=%d", r.Size(), r.HeldBytes())
	}
	buf := make([]byte, 16)
	raw.arm()
	done := readInBackground(r, buf)
	release := holdAtPark(t, raw)
	if got := r.HeldBytes(); got != 0 {
		t.Fatalf("parked reader still holds a %d-byte window", got)
	}
	if got := r.Size(); got != 32<<10 {
		t.Fatalf("size while parked = %d", got)
	}
	release()
	if _, err := server.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if err := await(t, done); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf[:5], []byte("hello")) {
		t.Fatalf("read %q", buf[:5])
	}
	if got := r.HeldBytes(); got != 32<<10 {
		t.Fatalf("window after wake = %d bytes", got)
	}
	r.Put()
	if r.HeldBytes() != 0 || r.Size() != 0 {
		t.Fatal("Put did not release the window")
	}
}

func TestRawReaderCloseWhileParked(t *testing.T) {
	client, server, raw := rawPair(t)
	r := NewReaderSizeRawConn(client, 32<<10, raw)
	raw.arm()
	done := readInBackground(r, make([]byte, 16))
	release := holdAtPark(t, raw)
	release()
	client.Close()
	server.Close()
	err := await(t, done)
	if !errors.Is(err, net.ErrClosed) {
		t.Fatalf("close while parked: %v", err)
	}
	if _, ok := err.(*net.OpError); !ok {
		t.Fatalf("want *net.OpError like net.Conn.Read, got %T", err)
	}
	if got := r.HeldBytes(); got != 0 {
		t.Fatalf("window not released by the failed park: %d", got)
	}
	r.Put() // must not hand a foreign window to the pool
	if r.Size() != 0 {
		t.Fatal("Put left the reader alive")
	}
}

func TestRawReaderDeadlineWhileParkedThenRetry(t *testing.T) {
	client, server, raw := rawPair(t)
	r := NewReaderSizeRawConn(client, 32<<10, raw)
	server.Write([]byte("ab"))
	buf := make([]byte, 8)
	if n, err := r.Read(buf); err != nil || string(buf[:n]) != "ab" {
		t.Fatalf("read %q, %v", buf[:n], err)
	}
	client.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	raw.arm()
	done := readInBackground(r, buf)
	release := holdAtPark(t, raw)
	release()
	err := await(t, done)
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("deadline while parked: %v", err)
	}
	if got := r.HeldBytes(); got != 0 {
		t.Fatalf("window not released by the timed-out park: %d", got)
	}
	// A retryable error leaves a reader without window; every entry point
	// must still work and take one again.
	if err := r.UnreadByte(); err != nil {
		t.Fatal(err)
	}
	if got := r.HeldBytes(); got != 32<<10 {
		t.Fatalf("UnreadByte did not take a window: %d", got)
	}
	if b, err := r.ReadByte(); err != nil || b != 'b' {
		t.Fatalf("unread byte read back as %q, %v", b, err)
	}
	client.SetReadDeadline(time.Time{})
	raw.arm()
	done = readInBackground(r, buf)
	release = holdAtPark(t, raw)
	if r.HeldBytes() != 0 {
		t.Fatal("window held while parked for the retry")
	}
	release()
	server.Write([]byte("cd"))
	if err := await(t, done); err != nil {
		t.Fatal(err)
	}
	if string(buf[:2]) != "cd" {
		t.Fatalf("retry read %q", buf[:2])
	}
	if r.HeldBytes() != 32<<10 {
		t.Fatalf("window after retry = %d", r.HeldBytes())
	}
	// Peek and ReadSlice after a timed-out park take a window too.
	client.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := r.Peek(4); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("Peek deadline: %v", err)
	}
	if r.HeldBytes() != 0 {
		t.Fatalf("Peek timed out while holding %d bytes", r.HeldBytes())
	}
	client.SetReadDeadline(time.Time{})
	go server.Write([]byte("line" + string(rune(10))))
	if line, err := r.ReadSlice('l'); err != nil || string(line) != "l" {
		t.Fatalf("ReadSlice after timeout: %q, %v", line, err)
	}
	r.Put()
}

func TestRawReaderEOFAndReset(t *testing.T) {
	t.Run("eof", func(t *testing.T) {
		client, server, raw := rawPair(t)
		r := NewReaderSizeRawConn(client, 32<<10, raw)
		server.Write([]byte("bye"))
		server.Close()
		done := readInBackground(r, make([]byte, 16))
		if err := await(t, done); err != nil {
			t.Fatal(err)
		}
		if _, err := r.Read(make([]byte, 16)); err != io.EOF {
			t.Fatalf("want io.EOF, got %v", err)
		}
		if r.Buffered() != 0 {
			t.Fatalf("buffered after EOF: %d", r.Buffered())
		}
	})
	t.Run("reset", func(t *testing.T) {
		client, server, raw := rawPair(t)
		r := NewReaderSizeRawConn(client, 32<<10, raw)
		tc := server.(*net.TCPConn)
		tc.SetLinger(0)
		tc.Close()
		time.Sleep(20 * time.Millisecond)
		_, err := r.Read(make([]byte, 16))
		if !errors.Is(err, syscall.ECONNRESET) {
			t.Fatalf("want ECONNRESET, got %v", err)
		}
		if _, ok := err.(*net.OpError); !ok {
			t.Fatalf("want *net.OpError, got %T", err)
		}
	})
}

func TestRawReaderReadsFullSizeWindows(t *testing.T) {
	client, server, raw := rawPair(t)
	r := NewReaderSizeRawConn(client, 32<<10, raw)
	payload := make([]byte, 64<<10)
	for i := range payload {
		payload[i] = byte(i)
	}
	if _, err := server.Write(payload); err != nil {
		t.Fatal(err)
	}
	// Let the bytes reach the receive queue before the reader starts.
	time.Sleep(50 * time.Millisecond)
	got := make([]byte, 0, len(payload))
	piece := make([]byte, 100)
	for len(got) < len(payload) {
		n, err := r.Read(piece)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, piece[:n]...)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("payload mismatch")
	}
	if reads := raw.dataReads(); reads != 2 {
		t.Fatalf("64 KiB took %d socket reads, want 2 full windows (no park happened)", reads)
	}
	r.Put()
}

func TestRawReaderPacedReadsWakeOncePerChunk(t *testing.T) {
	client, server, raw := rawPair(t)
	r := NewReaderSizeRawConn(client, 32<<10, raw)
	const chunks = 8
	const chunk = 16 << 10
	go func() {
		for i := 0; i < chunks; i++ {
			server.Write(make([]byte, chunk))
			time.Sleep(2 * time.Millisecond)
		}
	}()
	piece := make([]byte, 4<<10)
	total := 0
	for total < chunks*chunk {
		n, err := r.Read(piece)
		if err != nil {
			t.Fatal(err)
		}
		total += n
	}
	// Every chunk is read by exactly one socket read; the parks before
	// them are the EAGAIN reads a blocking net.Conn.Read makes as well.
	reads := raw.dataReads()
	parks := reads - int64(chunks)
	if parks < 0 || parks > chunks {
		t.Fatalf("%d socket reads for %d chunks", reads, chunks)
	}
	r.Put()
}

func TestRawReaderPartialWindowFillsPlainly(t *testing.T) {
	client, server, raw := rawPair(t)
	r := NewReaderSizeRawConn(client, 32<<10, raw)
	server.Write(make([]byte, 4096))
	peeked := make(chan error, 1)
	go func() {
		_, err := r.Peek(6000) // 4096 buffered, 1904 to go: fills into the window
		peeked <- err
	}()
	time.Sleep(50 * time.Millisecond)
	select {
	case err := <-peeked:
		t.Fatalf("Peek finished early: %v", err)
	case <-raw.parked:
		t.Fatal("a partial window must fill with a plain read, not a releasing one")
	default:
	}
	if got := r.HeldBytes(); got != 32<<10 {
		t.Fatalf("window released with data buffered: %d", got)
	}
	server.Write(make([]byte, 1904))
	if err := <-peeked; err != nil {
		t.Fatal(err)
	}
	if r.Buffered() != 6000 {
		t.Fatalf("buffered %d", r.Buffered())
	}
	if reads := raw.dataReads(); reads != 1 {
		t.Fatalf("raw reads = %d, want 1", reads)
	}
	r.Put()
}

func TestRawReaderUnreadByteOnReleasedWindow(t *testing.T) {
	client, server, raw := rawPair(t)
	r := NewReaderSizeRawConn(client, 32<<10, raw)
	server.Write([]byte("x"))
	buf := make([]byte, 4)
	if n, err := r.Read(buf); err != nil || n != 1 {
		t.Fatalf("read %d, %v", n, err)
	}
	client.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	if _, err := r.Read(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("want deadline, got %v", err)
	}
	if r.HeldBytes() != 0 {
		t.Fatal("window held after timed-out park")
	}
	if err := r.UnreadByte(); err != nil {
		t.Fatal(err)
	}
	if r.Buffered() != 1 || r.HeldBytes() != 32<<10 {
		t.Fatalf("buffered %d, held %d", r.Buffered(), r.HeldBytes())
	}
	if b, err := r.ReadByte(); err != nil || b != 'x' {
		t.Fatalf("read back %q, %v", b, err)
	}
	r.Put()
}

func TestRawReaderLargeReadGoesStraightToCaller(t *testing.T) {
	client, server, raw := rawPair(t)
	r := NewReaderSizeRawConn(client, 32<<10, raw)
	done := readInBackground(r, make([]byte, 64<<10))
	// The direct read bypasses the RawConn: no park is reported, so wait
	// for the data instead.
	time.Sleep(20 * time.Millisecond)
	if got := raw.invocations.Load(); got != 0 {
		t.Fatalf("large read used the socket path %d times", got)
	}
	server.Write(make([]byte, 64<<10))
	if err := await(t, done); err != nil {
		t.Fatal(err)
	}
	if r.HeldBytes() != 32<<10 {
		t.Fatalf("window = %d", r.HeldBytes())
	}
	r.Put()
}
