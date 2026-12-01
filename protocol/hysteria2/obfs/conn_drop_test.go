package obfs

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

var testUnderlayAddr = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53}

func (u *scriptedUnderlay) ReadFrom(p []byte) (int, net.Addr, error) {
	i := int(u.calls.Add(1)) - 1
	if i >= len(u.script) {
		return 0, nil, net.ErrClosed
	}
	r := u.script[i]
	if r.err != nil {
		return 0, testUnderlayAddr, r.err
	}
	return copy(p, r.payload), testUnderlayAddr, nil
}
func (u *scriptedUnderlay) Close() error                          { return nil }
func (u *scriptedUnderlay) LocalAddr() net.Addr                   { return testUnderlayAddr }
func (u *scriptedUnderlay) SetReadDeadline(time.Time) error       { return nil }
func (u *scriptedUnderlay) SetWriteDeadline(time.Time) error      { return nil }
func (u *scriptedUnderlay) SetDeadline(time.Time) error           { return nil }
func (u *scriptedUnderlay) WriteTo([]byte, net.Addr) (int, error) { return 0, net.ErrClosed }

func obfuscatedPacket(t *testing.T, ob obfuscator, plain string) []byte {
	t.Helper()
	wire := make([]byte, ob.Overhead()+len(plain)+16)
	n := ob.Obfuscate([]byte(plain), wire)
	if n <= 0 {
		t.Fatal("obfuscator rejected the test packet")
	}
	return wire[:n]
}

// TestReadFromReadsOnAfterTypedDrop pins that a typed short-buffer drop from
// the underlay (a datagram the underlay consumed because readBuf could not
// hold it) never reaches quic-go, whose listen loop closes the transport on
// any read error, and that the loop reads on instead.
func TestReadFromReadsOnAfterTypedDrop(t *testing.T) {
	ob, err := newSalamanderObfuscator([]byte("psk1"))
	if err != nil {
		t.Fatal(err)
	}
	drop := netproxy.DatagramDropped(io.ErrShortBuffer)
	for _, drops := range []int{1, 3} {
		script := make([]readResult, drops)
		for i := range script {
			script[i] = readResult{err: drop}
		}
		script = append(script, readResult{payload: obfuscatedPacket(t, ob, "hello")})
		underlay := &scriptedUnderlay{script: script}
		conn := wrapPacketConn(underlay, ob).(*obfsPacketConn)
		out := make([]byte, 1500)
		n, _, err := conn.ReadFrom(out)
		if err != nil || string(out[:n]) != "hello" {
			t.Fatalf("after %d typed drops: ReadFrom = %q, %v; want the next deobfuscated datagram", drops, out[:n], err)
		}
		if got := int(underlay.calls.Load()); got != drops+1 {
			t.Fatalf("underlay reads = %d, want %d", got, drops+1)
		}
	}
}

// TestReadFromStillReportsOtherReadErrors pins that only the typed drop is
// absorbed: a bare io.ErrShortBuffer promises nothing about the datagram and
// must still reach the caller, like any other error.
func TestReadFromStillReportsOtherReadErrors(t *testing.T) {
	ob, err := newSalamanderObfuscator([]byte("psk1"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []error{io.ErrShortBuffer, net.ErrClosed, netproxy.DatagramDropped(io.ErrUnexpectedEOF)} {
		underlay := &scriptedUnderlay{script: []readResult{{err: want}}}
		conn := wrapPacketConn(underlay, ob).(*obfsPacketConn)
		_, _, err := conn.ReadFrom(make([]byte, 1500))
		if err != want {
			t.Fatalf("ReadFrom error = %v, want %v", err, want)
		}
		if got := int(underlay.calls.Load()); got != 1 {
			t.Fatalf("underlay reads = %d, want 1", got)
		}
	}
}
