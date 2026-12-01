package anytls

import (
	"bytes"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
)

// readSpyConn is a session conn that must never be reached by a stream Read
// served from the stream's own buffers.
type readSpyConn struct {
	reads atomic.Int32
}

func (c *readSpyConn) Read(p []byte) (int, error)       { c.reads.Add(1); return 0, io.EOF }
func (c *readSpyConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *readSpyConn) Close() error                     { return nil }
func (c *readSpyConn) SetDeadline(time.Time) error      { return nil }
func (c *readSpyConn) SetReadDeadline(time.Time) error  { return nil }
func (c *readSpyConn) SetWriteDeadline(time.Time) error { return nil }
func (c *readSpyConn) LocalAddr() net.Addr              { return testAddr("local") }
func (c *readSpyConn) RemoteAddr() net.Addr             { return testAddr("remote") }

// enqueuePayload queues one chunk of payload on the stream.
func enqueuePayload(t *testing.T, s *stream, payload []byte) {
	t.Helper()
	chunk := pool.Get(len(payload))
	copy(chunk, payload)
	if err := s.enqueue(chunk); err != nil {
		t.Fatalf("enqueue() error = %v", err)
	}
}

func TestStreamReadDropsPoolBufferAliasWhenDrained(t *testing.T) {
	// One byte over 16 KiB, so the chunk is served from the pool's 32 KiB bucket.
	const size = 16385

	for _, tc := range []struct {
		name  string
		first int // bytes taken by the first Read; the rest by the second
	}{
		{name: "single read", first: size},
		{name: "partial reads", first: size - 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := &readSpyConn{}
			s := newSession(conn, 1)
			stream := newStream(s, 1)
			chunk := pool.Get(size)
			for i := range chunk {
				chunk[i] = byte(i)
			}
			if err := stream.enqueue(chunk); err != nil {
				t.Fatalf("enqueue() error = %v", err)
			}

			out := make([]byte, size)
			n, err := stream.Read(out[:tc.first])
			if err != nil || n != tc.first {
				t.Fatalf("first Read() = %d, %v, want %d, nil", n, err, tc.first)
			}
			if tc.first < size {
				if stream.readBuf == nil || len(stream.readBuf) != size-tc.first {
					t.Fatalf("unread remainder = %d bytes, want %d", len(stream.readBuf), size-tc.first)
				}
			}
			n, err = stream.Read(out[tc.first:])
			if err != nil || n != size-tc.first {
				t.Fatalf("second Read() = %d, %v, want %d, nil", n, err, size-tc.first)
			}
			for i := range out {
				if out[i] != byte(i) {
					t.Fatalf("out[%d] = %d, want %d", i, out[i], byte(i))
				}
			}

			// The drained stream must not keep the pool buffer reachable
			// through a zero-length slice that still points into it.
			if stream.readBuf != nil || stream.readBufPB != nil {
				t.Fatalf("drained stream still references its pool buffer: readBuf len/cap = %d/%d, readBufPB cap = %d",
					len(stream.readBuf), cap(stream.readBuf), cap(stream.readBufPB))
			}
			if got := conn.reads.Load(); got != 0 {
				t.Fatalf("session conn reads = %d, want 0", got)
			}
		})
	}
}

func TestStreamReadBufferedReportsUnreadRemainder(t *testing.T) {
	conn := &readSpyConn{}
	s := newSession(conn, 1)
	stream := newStream(s, 1)

	if n := stream.ReadBuffered(); n != 0 {
		t.Fatalf("empty stream ReadBuffered() = %d, want 0", n)
	}
	// The generic walker must find the stream's own count.
	if n := netproxy.ReadBuffered(stream); n != 0 {
		t.Fatalf("empty stream netproxy.ReadBuffered() = %d, want 0", n)
	}

	payload := []byte("hello world")
	enqueuePayload(t, stream, payload)
	// A queued chunk is not counted: its size is unknown until it is taken.
	if n := stream.ReadBuffered(); n != 0 {
		t.Fatalf("ReadBuffered() with a queued chunk = %d, want 0", n)
	}

	// The first Read takes the whole chunk into readBuf and hands out a part.
	head := make([]byte, 5)
	if n, err := stream.Read(head); err != nil || string(head[:n]) != "hello" {
		t.Fatalf("Read(head) = %q, %v, want \"hello\"", head[:n], err)
	}
	if n := stream.ReadBuffered(); n != len(payload)-len(head) {
		t.Fatalf("ReadBuffered() after the first read = %d, want %d", n, len(payload)-len(head))
	}
	if n := netproxy.ReadBuffered(stream); n != len(payload)-len(head) {
		t.Fatalf("netproxy.ReadBuffered() after the first read = %d, want %d", n, len(payload)-len(head))
	}

	mid := make([]byte, 3)
	if n, err := stream.Read(mid); err != nil || string(mid[:n]) != " wo" {
		t.Fatalf("Read(mid) = %q, %v, want \" wo\"", mid[:n], err)
	}
	if n := stream.ReadBuffered(); n != len(payload)-len(head)-len(mid) {
		t.Fatalf("ReadBuffered() after the second read = %d, want %d", n, len(payload)-len(head)-len(mid))
	}

	// A second chunk queued behind must be neither counted nor consumed.
	enqueuePayload(t, stream, []byte("next"))
	remainder := len(payload) - len(head) - len(mid)
	if n := stream.ReadBuffered(); n != remainder {
		t.Fatalf("ReadBuffered() with a chunk queued behind the remainder = %d, want %d", n, remainder)
	}

	// The next Read returns exactly the reported bytes, from memory: it
	// neither pulls the queued chunk nor reaches the session conn.
	rest := make([]byte, remainder+8)
	n, err := stream.Read(rest)
	if err != nil || n != remainder || string(rest[:n]) != "rld" {
		t.Fatalf("Read(rest) = %q, %v, want %d bytes \"rld\"", rest[:n], err, remainder)
	}
	if n := stream.ReadBuffered(); n != 0 {
		t.Fatalf("ReadBuffered() after the remainder was read = %d, want 0", n)
	}
	if queued := len(stream.inbound); queued != 1 {
		t.Fatalf("queued chunks = %d, want 1: the read must not touch inbound", queued)
	}
	if got := conn.reads.Load(); got != 0 {
		t.Fatalf("session conn reads = %d, want 0", got)
	}
	if stream.readBuf != nil || stream.readBufPB != nil {
		t.Fatal("drained stream still references its pool buffer")
	}

	// Only the following Read takes the queued chunk.
	n, err = stream.Read(rest)
	if err != nil || string(rest[:n]) != "next" {
		t.Fatalf("Read(queued) = %q, %v, want \"next\"", rest[:n], err)
	}
	if n := stream.ReadBuffered(); n != 0 {
		t.Fatalf("ReadBuffered() after the queued chunk was read = %d, want 0", n)
	}
}

func TestStreamReadBufferedZeroWhileReadInFlight(t *testing.T) {
	conn := &readSpyConn{}
	s := newSession(conn, 1)
	stream := newStream(s, 1)

	type result struct {
		n   int
		buf string
		err error
	}
	readDone := make(chan result, 1)
	go func() {
		buf := make([]byte, 16)
		n, err := stream.Read(buf)
		readDone <- result{n: n, buf: string(buf[:n]), err: err}
	}()

	// Wait until the Read owns the reader side and is parked on inbound.
	deadline := time.Now().Add(5 * time.Second)
	for stream.readMutex.TryLock() {
		stream.readMutex.Unlock()
		if time.Now().After(deadline) {
			t.Fatal("Read did not start")
		}
		time.Sleep(50 * time.Microsecond)
	}
	if n := stream.ReadBuffered(); n != 0 {
		t.Fatalf("ReadBuffered() with a Read in flight = %d, want 0", n)
	}
	if n := netproxy.ReadBuffered(stream); n != 0 {
		t.Fatalf("netproxy.ReadBuffered() with a Read in flight = %d, want 0", n)
	}

	enqueuePayload(t, stream, []byte("late"))
	select {
	case got := <-readDone:
		if got.err != nil || got.buf != "late" {
			t.Fatalf("parked Read() = %q, %v, want \"late\"", got.buf, got.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Read did not return after a chunk was queued")
	}
	if n := stream.ReadBuffered(); n != 0 {
		t.Fatalf("ReadBuffered() after the Read returned = %d, want 0", n)
	}
}

// TestStreamReadBufferedConcurrentWithReads gives the race detector the
// interleavings the TryLock in ReadBuffered exists for: chunks larger than
// the read buffer leave remainders behind, so ReadBuffered observes both
// empty and non-empty readBuf values while Read is reslicing it.
func TestStreamReadBufferedConcurrentWithReads(t *testing.T) {
	conn := &readSpyConn{}
	s := newSession(conn, 1)
	stream := newStream(s, 1)
	const rounds = 500
	const maxChunk = 10
	total := 0
	for i := 0; i < rounds; i++ {
		total += 1 + i%maxChunk
	}

	var wg sync.WaitGroup
	var reading atomic.Bool
	reading.Store(true)
	wg.Add(2)
	go func() {
		defer wg.Done()
		buf := make([]byte, 7)
		for got := 0; got < total; {
			n, err := stream.Read(buf)
			if err != nil {
				t.Errorf("Read() error = %v", err)
				return
			}
			got += n
		}
		reading.Store(false)
	}()
	go func() {
		defer wg.Done()
		for reading.Load() {
			if n := stream.ReadBuffered(); n < 0 || n > maxChunk {
				t.Errorf("ReadBuffered() = %d, want 0..%d", n, maxChunk)
				return
			}
		}
	}()
	// The reader consumes every byte fed, so feeding from the test goroutine
	// cannot stall behind the 16-slot queue.
	for i := 0; i < rounds; i++ {
		enqueuePayload(t, stream, make([]byte, 1+i%maxChunk))
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("concurrent readers did not finish")
	}
	if n := stream.ReadBuffered(); n != 0 {
		t.Fatalf("ReadBuffered() after all bytes were read = %d, want 0", n)
	}
	if queued := len(stream.inbound); queued != 0 {
		t.Fatalf("queued chunks = %d, want 0", queued)
	}
}

func TestPacketStreamReadBufferedIsZero(t *testing.T) {
	conn := &readSpyConn{}
	s := newSession(conn, 1)
	packet := &packetStream{stream: newStream(s, 1), addr: "127.0.0.1:53"}

	// One complete datagram followed by the framed start of the next one. The
	// first ReadFrom leaves readBuf holding a partial payload whose completion
	// needs another chunk.
	next := appendLengthPrefixed(nil, []byte("xyz"))
	enqueuePayload(t, packet.stream, append(appendLengthPrefixed(nil, []byte("abcd")), next[:3]...))

	buf := make([]byte, 16)
	n, _, err := packet.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], []byte("abcd")) {
		t.Fatalf("ReadFrom() = %q, %v, want \"abcd\"", buf[:n], err)
	}
	if got := packet.stream.ReadBuffered(); got != 3 {
		t.Fatalf("stream-level remainder = %d, want 3", got)
	}
	// The datagram stream must not advertise it as immediately readable...
	if got := packet.ReadBuffered(); got != 0 {
		t.Fatalf("packetStream ReadBuffered() = %d, want 0", got)
	}
	if got := netproxy.ReadBuffered(packet); got != 0 {
		t.Fatalf("netproxy.ReadBuffered(packetStream) = %d, want 0", got)
	}
	// ...and indeed the next ReadFrom cannot complete on it alone.
	type result struct {
		n   int
		buf string
		err error
	}
	readDone := make(chan result, 1)
	go func() {
		n, _, err := packet.ReadFrom(buf)
		readDone <- result{n: n, buf: string(buf[:n]), err: err}
	}()
	select {
	case <-readDone:
		t.Fatal("ReadFrom completed on a partial datagram")
	case <-time.After(50 * time.Millisecond):
	}
	enqueuePayload(t, packet.stream, next[3:])
	select {
	case got := <-readDone:
		if got.err != nil || got.buf != "xyz" {
			t.Fatalf("ReadFrom() = %q, %v, want \"xyz\"", got.buf, got.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ReadFrom did not return after the rest of the datagram was queued")
	}
	if got := packet.ReadBuffered(); got != 0 {
		t.Fatalf("ReadBuffered() after the datagram was read = %d, want 0", got)
	}
	if packet.readBuf != nil || packet.readBufPB != nil {
		t.Fatal("drained packet stream still references its pool buffer")
	}
	if got := conn.reads.Load(); got != 0 {
		t.Fatalf("session conn reads = %d, want 0", got)
	}
}
