//go:build unix

package bufio

import (
	"io"
	"net"
	"os"
	"syscall"

	"github.com/daeuniverse/outbound/pool"
)

// NewReaderSizeRawConn is NewReaderSize for a connection that exposes its
// socket as a syscall.RawConn (a *net.TCPConn does). A buffered read that
// finds nothing queued parks the goroutine in the runtime's network poller
// until the peer sends; the plain reader parks holding the whole pooled
// window for that time. This reader gives the window back before parking and
// takes one again when the read is retried, so an idle connection holds no
// window at all, while buffered reads stay full-size and the syscall pattern
// is the one net.Conn.Read has anyway: one read returning EAGAIN per park,
// one read per wake.
//
// Only the buffered reads with an empty window release it. A large read that
// goes straight into the caller's buffer parks on the caller's buffer, and
// the partial fills of Peek and ReadSlice, which keep unread data in the
// the window, park holding the window as before. Read errors are wrapped in a
// *net.OpError like net.Conn.Read's (without the addresses): a zero read is
// io.EOF, a close during the park net.ErrClosed and an expired deadline
// os.ErrDeadlineExceeded. Deadlines set on the connection apply because the
// poller wait is the same.
func NewReaderSizeRawConn(rd io.Reader, size int, raw syscall.RawConn) *Reader {
	return newReader(rd, size, raw)
}

// newRawState binds the socket read of one reader. The step function is
// allocated once per reader: syscall.RawConn takes a function, and a fresh
// closure per read would cost an allocation per underlay read.
func newRawState(raw syscall.RawConn, b *Reader) *rawState {
	rs := &rawState{conn: raw}
	rs.step = func(fd uintptr) bool {
		b.ensure()
		for {
			rs.n, rs.err = syscall.Read(int(fd), b.buf)
			if rs.err != syscall.EINTR {
				break
			}
		}
		if rs.err == syscall.EAGAIN || rs.err == syscall.EWOULDBLOCK {
			// Nothing queued: give the window back for the duration of the
			// park; step takes one again when the poller calls it.
			pool.Put(b.buf)
			b.buf = nil
			return false
		}
		return true
	}
	return rs
}

// readRaw reads once from the socket behind b.raw into the window. While the
// read would block, the window is given away before the goroutine parks in
// the network poller (which calls the step again once the socket is
// readable), and one is taken again for the retry: on return b.buf may be a
// different array, or none when the read ended in an error after a park. The
// caller guarantees an empty window, so nothing has to be carried over, and
// reads b.buf afresh afterwards.
func (b *Reader) readRaw() (int, error) {
	rs := b.raw
	rs.n, rs.err = 0, nil
	err := rs.conn.Read(rs.step)
	switch {
	case err != nil:
		// The poller's own error: the connection closed or the deadline
		// expired while parked (the window is already given away) or
		// before the read.
		return 0, &net.OpError{Op: "read", Err: err}
	case rs.err != nil:
		return 0, &net.OpError{Op: "read", Err: os.NewSyscallError("read", rs.err)}
	case rs.n == 0:
		return 0, io.EOF
	}
	return rs.n, nil
}
