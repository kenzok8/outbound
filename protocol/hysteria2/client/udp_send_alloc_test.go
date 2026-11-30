package client

import (
	"bytes"
	"fmt"
	"net/netip"
	"testing"

	"github.com/daeuniverse/outbound/protocol/hysteria2/internal/protocol"

	"github.com/olicesx/quic-go"
)

func newSendTestUdpConn(send func([]byte, *protocol.UDPMessage) error) *udpConn {
	const target = "203.0.113.10:443"
	return &udpConn{
		ID:                1,
		SendBuf:           make([]byte, protocol.MaxUDPSize),
		SendFunc:          send,
		target:            target,
		writeAddrStr:      target,
		writeAddrBytes:    []byte(target),
		defaultTargetAddr: netip.MustParseAddrPort(target),
	}
}

// TestWriteLockedAllocatesOnlyTheMessage pins the unfragmented send path to a
// single allocation, the UDPMessage handed to the transport. The too-large
// check used errors.As with a pointer target, and that target escapes through
// the interface conversion, so every send, including the no-error case, paid a
// second allocation for one pointer.
func TestWriteLockedAllocatesOnlyTheMessage(t *testing.T) {
	u := newSendTestUdpConn(func([]byte, *protocol.UDPMessage) error { return nil })
	payload := make([]byte, 1000)
	if _, err := u.writeLocked(payload, u.target); err != nil {
		t.Fatal(err)
	}
	allocs := testing.AllocsPerRun(200, func() {
		if _, err := u.writeLocked(payload, u.target); err != nil {
			t.Fatal(err)
		}
	})
	if allocs > 1 {
		t.Fatalf("writeLocked allocates %.0f times per send, want 1", allocs)
	}
}

// TestWriteLockedFragmentsOnWrappedTooLargeError checks that the too-large
// check still finds its target through the error chain, as errors.As did, and
// that the fragments reassemble to the payload.
func TestWriteLockedFragmentsOnWrappedTooLargeError(t *testing.T) {
	const limit = 600
	var sent []*protocol.UDPMessage
	u := newSendTestUdpConn(func(_ []byte, m *protocol.UDPMessage) error {
		if m.Size() > limit {
			return fmt.Errorf("send: %w", &quic.DatagramTooLargeError{MaxDataLen: limit})
		}
		sent = append(sent, m)
		return nil
	})
	payload := make([]byte, 1000)
	for i := range payload {
		payload[i] = byte(i)
	}
	n, err := u.writeLocked(payload, u.target)
	if err != nil || n != len(payload) {
		t.Fatalf("writeLocked: n=%d err=%v", n, err)
	}
	if len(sent) < 2 {
		t.Fatalf("sent %d datagrams, expected fragmentation", len(sent))
	}
	var got []byte
	for i, m := range sent {
		if i == 0 && m.PacketID == 0 {
			t.Fatal("fragments carry PacketID 0")
		}
		if m.PacketID != sent[0].PacketID || m.FragCount != uint8(len(sent)) || m.FragID != uint8(i) {
			t.Fatalf("fragment %d: PacketID=%d FragID=%d FragCount=%d, want %d/%d/%d",
				i, m.PacketID, m.FragID, m.FragCount, sent[0].PacketID, i, len(sent))
		}
		got = append(got, m.Data...)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("fragments do not reassemble to the payload")
	}
}
