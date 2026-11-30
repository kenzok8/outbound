package tuic

import (
	"bytes"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/daeuniverse/outbound/protocol/tuic/common"

	"github.com/olicesx/quic-go"
)

// limitDatagramConn rejects the first oversized datagram with a wrapped
// DatagramTooLargeError, exactly as a transport that shrinks its datagram
// limit would surface it, and records everything after that.
type limitDatagramConn struct {
	*wbDatagramConn
	limit    int
	rejected atomic.Bool
}

func (c *limitDatagramConn) SendDatagram(b []byte) error {
	if len(b) > c.limit && !c.rejected.Swap(true) {
		return fmt.Errorf("send: %w", &quic.DatagramTooLargeError{MaxDataLen: int64(c.limit)})
	}
	return c.wbDatagramConn.SendDatagram(b)
}

func newNativePacketConn(conn *wbDatagramConn) *quicStreamPacketConn {
	return &quicStreamPacketConn{
		quicConn:              conn,
		incomingPackets:       NewPackets(),
		udpRelayMode:          common.NATIVE,
		maxUdpRelayPacketSize: 0,
	}
}

// TestWriteToNativeSendAllocations pins the native relay send path to two
// allocations, the Packet and its embedded *CommandHead. The too-large check
// used errors.As with a pointer target; that target escapes, so every send
// paid a third allocation for it.
func TestWriteToNativeSendAllocations(t *testing.T) {
	conn := newWbDatagramConn()
	q := newNativePacketConn(conn)
	const addr = "203.0.113.10:443"
	payload := make([]byte, 1000)
	if _, err := q.WriteTo(payload, addr); err != nil {
		t.Fatal(err)
	}
	allocs := testing.AllocsPerRun(200, func() {
		if _, err := q.WriteTo(payload, addr); err != nil {
			t.Fatal(err)
		}
	})
	// Two remain: the Packet and its embedded *CommandHead.
	if allocs > 2 {
		t.Fatalf("WriteTo allocates %.0f times per send, want at most 2", allocs)
	}
}

// TestWriteToNativeFragmentsOnWrappedTooLargeError checks that the too-large
// check still finds its target through the error chain, as errors.As did.
func TestWriteToNativeFragmentsOnWrappedTooLargeError(t *testing.T) {
	wb := newWbDatagramConn()
	conn := &limitDatagramConn{wbDatagramConn: wb, limit: 600}
	q := newNativePacketConn(wb)
	q.quicConn = conn
	const addr = "203.0.113.10:443"
	payload := make([]byte, 1000)
	n, err := q.WriteTo(payload, addr)
	if err != nil || n != len(payload) {
		t.Fatalf("WriteTo: n=%d err=%v", n, err)
	}
	if got := wb.count(); got < 2 {
		t.Fatalf("sent %d datagrams, expected fragmentation", got)
	}
	if !conn.rejected.Load() {
		t.Fatal("the oversized datagram was never offered to the transport")
	}
	var joined []byte
	for i := 0; i < wb.count(); i++ {
		r := bytes.NewReader(wb.datagram(i))
		head, err := ReadCommandHead(r)
		if err != nil {
			t.Fatalf("datagram %d: ReadCommandHead: %v", i, err)
		}
		packet, err := ReadPacketWithHead(head, r)
		if err != nil {
			t.Fatalf("datagram %d: ReadPacketWithHead: %v", i, err)
		}
		joined = append(joined, packet.DATA...)
	}
	if !bytes.HasPrefix(payload, joined) {
		t.Fatal("fragment payloads are not a prefix of the original datagram")
	}
}
