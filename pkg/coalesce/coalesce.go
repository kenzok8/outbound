// Package coalesce batches the ciphertext records a TLS/utls layer emits
// per application write into a single socket write. crypto/tls and utls
// both issue one underlying Write per TLS record; without coalescing a
// 32KB application write costs three write syscalls. The drain points are
// designed around three invariants proven on the anytls path:
//
//   - Read flushes first: every write-then-wait-for-peer pattern (TLS
//     handshake waiting for ServerHello, KeyUpdate responses, alerts)
//     sends writes through the coalescer and then blocks on a read.
//   - Explicit Flush after each framed write burst covers write-only
//     streams that never read.
//   - Close flushes close_notify before closing.
package coalesce

import (
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
)

// Conn sits between crypto/tls and the real socket. crypto/tls writes
// one syscall per TLS record (91.5k write syscalls per GB at 32KB frames: two
// full 16KB records plus an orphan ~7B one). This layer accumulates the
// ciphertext records produced by a single upper-layer write burst and flushes
// them with one socket write, cutting syscalls per 32KB frame from three to
// one.
//
// Contract with the caller: the anytls session flushes after each framed
// write burst (end of writeConnLockedWithDeadline) and on Close, so data
// never sits buffered past the caller's write return. Errors surface at flush
// time, which is safe: TLS cannot resume after a partial record write anyway.
type Conn struct {
	net.Conn

	mu  sync.Mutex
	buf []byte

	wdNano atomic.Int64 // write deadline as unix nanoseconds; 0 = none
}

func New(c net.Conn) *Conn {
	return &Conn{Conn: c}
}

// Write accumulates ciphertext and reports full success. The bytes are copied
// because crypto/tls reuses its record output buffers after Write returns.
func (c *Conn) Write(p []byte) (int, error) {
	c.mu.Lock()
	if c.buf == nil && len(p) > bufIdleCap {
		c.buf = getBurstBuf(len(p))
	}
	c.buf = append(c.buf, p...)
	n := len(c.buf)
	c.mu.Unlock()
	if n > bufHardLimit {
		// Self-defense: if a caller ever forgets to flush, drop the
		// accumulation instead of growing without bound.
		_ = c.Flush()
	}
	return len(p), nil
}

const bufHardLimit = 128 << 10

// bufIdleCap is the most a connection keeps between bursts without borrowing
// from the pool. Bursts up to this size (handshake records, close_notify,
// KeyUpdate responses) stay allocation-free on the connection's own buffer. A
// buffer that grew for a larger burst is returned to burstPool when its flush
// completes, so an idle connection never holds the working memory of its
// largest write.
const bufIdleCap = 4 << 10

// burstPool recycles the buffers of large write bursts. Bulk senders flush a
// burst every few records: borrowing instead of reallocating keeps them at one
// buffer per burst in flight. Buffers no burst claims are dropped by the
// garbage collector, as with any sync.Pool, so the pool never holds more than
// the bursts between two collections.
var burstPool = sync.Pool{New: func() any { return make([]byte, 0, 64<<10) }}

// getBurstBuf returns a buffer with room for n bytes, for a burst larger than
// bufIdleCap. Callers hold c.mu.
func getBurstBuf(n int) []byte {
	b := burstPool.Get().([]byte)[:0]
	if cap(b) < n {
		b = make([]byte, 0, n)
	}
	return b
}

// releaseBurst resets the connection's buffer once its flush is over,
// returning it to the pool when it outgrew bufIdleCap. Buffers past the hard
// limit are not worth keeping. Callers hold c.mu.
func (c *Conn) releaseBurst() {
	if cap(c.buf) > bufIdleCap {
		if cap(c.buf) <= bufHardLimit {
			// Boxing the slice header is the one allocation a large burst costs
			// (24 bytes per 72 KiB, measured); a sync.Pool is still the right
			// home for these because it lets the collector reclaim idle buffers.
			burstPool.Put(c.buf[:0]) //nolint:staticcheck // SA6002: see above
		}
		c.buf = nil
		return
	}
	c.buf = c.buf[:0]
}

// Flush writes accumulated records with a single socket write.
func (c *Conn) Flush() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.buf) == 0 {
		return nil
	}
	if wd := c.wdNano.Load(); wd != 0 && !time.Unix(0, wd).After(time.Now()) {
		c.releaseBurst()
		return os.ErrDeadlineExceeded
	}
	_, err := c.Conn.Write(c.buf)
	c.releaseBurst()
	return err
}

// SetWriteDeadline records the deadline for Flush and forwards it so the
// kernel enforces it during the flush write itself.
func (c *Conn) SetWriteDeadline(t time.Time) error {
	if t.IsZero() {
		c.wdNano.Store(0)
	} else {
		c.wdNano.Store(t.UnixNano())
	}
	return c.Conn.SetWriteDeadline(t)
}

// Read flushes any pending records before blocking on the socket. Every
// "write then wait for peer" pattern — the TLS handshake waiting for
// ServerHello, KeyUpdate responses, keepalives — sends its writes through the
// coalescer and then reads; without this hook those records would sit
// buffered forever. Write-only streams are covered by the session's explicit
// flush after each framed write burst.
func (c *Conn) Read(p []byte) (int, error) {
	if c.Pending() != 0 {
		if err := c.Flush(); err != nil {
			return 0, err
		}
	}
	return c.Conn.Read(p)
}

// Pending returns the number of buffered bytes (diagnostics/tests).
func (c *Conn) Pending() int {
	c.mu.Lock()
	n := len(c.buf)
	c.mu.Unlock()
	return n
}

// Close tears the connection down. The raw conn is closed FIRST, without
// taking mu: a flush can be blocked mid-write holding mu (a synchronous
// pipe in tests, or a full TCP send buffer when no caller deadline is
// armed), and closing the socket unblocks it and every waiter behind it.
// Pending bytes — at most a close_notify, since steady-state callers flush
// per burst — are dropped; that beats deadlocking the deadline escape
// hatches that call Close.
func (c *Conn) Close() error {
	return c.Conn.Close()
}

// CloseWrite flushes the coalesced records and then half-closes the underlying
// socket. net.Conn has no CloseWrite, so embedding it does not promote one: a
// caller that peels to this layer (XTLS/Vision's direct mode, which writes its
// payload to exactly this conn, and dae's relay) would otherwise half-close
// nothing while the socket stays fully open. Flushing first matters here:
// everything written so far is still in c.buf, and a FIN that overtakes its own
// records would truncate them.
func (c *Conn) CloseWrite() error {
	if err := c.Flush(); err != nil {
		return err
	}
	return netproxy.ForwardCloseWrite(c.Conn)
}
