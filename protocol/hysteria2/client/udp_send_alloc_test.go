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

// TestWriteLockedAllocatesNothing pins the unfragmented send path to zero
// allocations. Two per-send allocations used to hide here: the errors.As
// pointer target, which escapes through the interface conversion, and the
// message handed to the transport, which is now the connection's own and is
// refilled for every datagram.
func TestWriteLockedAllocatesNothing(t *testing.T) {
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
	if allocs > 0 {
		t.Fatalf("writeLocked allocates %.0f times per send, want 0", allocs)
	}
}

// TestWriteLockedRefillsTheReusedMessage checks the other side of reusing the
// message: every datagram must reach the transport complete, with no field
// left over from the previous one. The fake copies each message as it
// arrives because the pointer is reused.
func TestWriteLockedRefillsTheReusedMessage(t *testing.T) {
	var seen []protocol.UDPMessage
	u := newSendTestUdpConn(func(_ []byte, msg *protocol.UDPMessage) error {
		seen = append(seen, *msg)
		return nil
	})
	first := []byte("first datagram")
	second := []byte("second datagram, longer")
	for _, b := range [][]byte{first, second} {
		if _, err := u.writeLocked(b, u.target); err != nil {
			t.Fatal(err)
		}
	}
	if len(seen) != 2 {
		t.Fatalf("transport saw %d messages, want 2", len(seen))
	}
	for i, want := range [][]byte{first, second} {
		got := seen[i]
		if got.SessionID != u.ID || got.FragCount != 1 || got.PacketID != 0 || got.FragID != 0 {
			t.Errorf("message %d header = %+v", i, got)
		}
		if got.Release != nil {
			t.Errorf("message %d carries a release callback on the send path", i)
		}
		if string(got.Data) != string(want) {
			t.Errorf("message %d data = %q, want %q", i, got.Data, want)
		}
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
