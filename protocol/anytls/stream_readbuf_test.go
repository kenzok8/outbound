package anytls

import (
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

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
