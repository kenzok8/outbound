package udphop

import (
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
)

// scriptedUnderlay answers ReadFrom from a script, one entry per call, and
// reports every later call as a closed conn.
type scriptedUnderlay struct {
	net.PacketConn // nil: only the methods below are called
	script         []readResult
	calls          atomic.Int32
}

type readResult struct {
	payload []byte
	err     error
}

func (u *scriptedUnderlay) ReadFrom(p []byte) (int, net.Addr, error) {
	i := int(u.calls.Add(1)) - 1
	if i >= len(u.script) {
		return 0, nil, net.ErrClosed
	}
	r := u.script[i]
	if r.err != nil {
		return 0, nil, r.err
	}
	return copy(p, r.payload), testHopAddr, nil
}
func (u *scriptedUnderlay) Close() error                          { return nil }
func (u *scriptedUnderlay) LocalAddr() net.Addr                   { return testHopAddr }
func (u *scriptedUnderlay) SetReadDeadline(time.Time) error       { return nil }
func (u *scriptedUnderlay) SetWriteDeadline(time.Time) error      { return nil }
func (u *scriptedUnderlay) SetDeadline(time.Time) error           { return nil }
func (u *scriptedUnderlay) WriteTo([]byte, net.Addr) (int, error) { return 0, net.ErrClosed }

var testHopAddr = &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}

func newSingleLoopConn(u *scriptedUnderlay, backoff time.Duration) *udpHopPacketConn {
	return &udpHopPacketConn{
		closeChan:        make(chan struct{}),
		recvQueue:        make(chan *udpPacket, 8),
		bufPool:          newHopBufPool(),
		currentConn:      u,
		recvRetryBackoff: backoff,
	}
}

func awaitPacket(t *testing.T, u *udpHopPacketConn) string {
	t.Helper()
	select {
	case p := <-u.recvQueue:
		return string(p.Buf[:p.N])
	case <-time.After(3 * time.Second):
		t.Fatal("no datagram reached the queue")
		return ""
	}
}

// TestRecvLoopSingleReadsOnAfterTypedDrop pins that a typed short-buffer
// drop (a datagram the underlay consumed) is not treated like a transient
// error: with the backoff stretched so far that one wait would exceed the
// test, the datagram after the drops must still arrive at once.
func TestRecvLoopSingleReadsOnAfterTypedDrop(t *testing.T) {
	drop := netproxy.DatagramDropped(io.ErrShortBuffer)
	u := newSingleLoopConn(&scriptedUnderlay{script: []readResult{{err: drop}, {err: drop}, {payload: []byte("pkt")}}}, time.Hour)
	go u.recvLoopSingle(u.currentConn)
	if got := awaitPacket(t, u); got != "pkt" {
		t.Fatalf("queued %q, want \"pkt\"", got)
	}
	close(u.closeChan)
}

// TestRecvLoopSingleStillBacksOffAfterOtherError pins that the retry with
// backoff is kept for errors that are not the typed drop.
func TestRecvLoopSingleStillBacksOffAfterOtherError(t *testing.T) {
	u := newSingleLoopConn(&scriptedUnderlay{script: []readResult{{err: io.ErrShortBuffer}, {payload: []byte("pkt")}}}, time.Millisecond)
	go u.recvLoopSingle(u.currentConn)
	if got := awaitPacket(t, u); got != "pkt" {
		t.Fatalf("queued %q, want \"pkt\"", got)
	}
	close(u.closeChan)
}
