package shadowsocks_stream

import (
	"bytes"
	"errors"
	"io"
	"net/netip"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/ciphers"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol/infra/socks"
)

// queuedDatagram is one datagram a datagramQueueConn will hand out.
type queuedDatagram struct {
	data []byte
	from netip.AddrPort
}

// datagramQueueConn is an in-memory datagram underlay. Like a kernel
// recvfrom, each ReadFrom consumes exactly one queued datagram and copies at
// most len(p) bytes of it, so a caller that passes a short buffer loses the
// rest with no error.
type datagramQueueConn struct {
	queue []queuedDatagram
}

func (c *datagramQueueConn) ReadFrom(p []byte) (int, netip.AddrPort, error) {
	if len(c.queue) == 0 {
		return 0, netip.AddrPort{}, io.EOF
	}
	dg := c.queue[0]
	c.queue = c.queue[1:]
	return copy(p, dg.data), dg.from, nil
}

func (c *datagramQueueConn) Read(p []byte) (int, error) {
	n, _, err := c.ReadFrom(p)
	return n, err
}

func (c *datagramQueueConn) Write(p []byte) (int, error)             { return len(p), nil }
func (c *datagramQueueConn) WriteTo(p []byte, _ string) (int, error) { return len(p), nil }
func (c *datagramQueueConn) Close() error                            { return nil }
func (c *datagramQueueConn) SetDeadline(time.Time) error             { return nil }
func (c *datagramQueueConn) SetReadDeadline(time.Time) error         { return nil }
func (c *datagramQueueConn) SetWriteDeadline(time.Time) error        { return nil }

// patternPayload returns a deterministic non-zero payload.
func patternPayload(size int) []byte {
	payload := make([]byte, size)
	for i := range payload {
		payload[i] = byte(i*7 + 3)
	}
	return payload
}

// assertDatagramDrop checks the typed contract: io.ErrShortBuffer is the
// cause and the error classifies as a datagram drop.
func assertDatagramDrop(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("errors.Is(err, io.ErrShortBuffer) = false for %T: %v", err, err)
	}
	var dropped *netproxy.ErrDatagramDropped
	if !errors.As(err, &dropped) {
		t.Fatalf("errors.As(err, *netproxy.ErrDatagramDropped) = false for %T: %v", err, err)
	}
}

// shortBufferCases are the (payload, caller buffer) shapes every polling
// ReadFrom must handle: drops for payload > buffer, full delivery otherwise.
func shortBufferCases() []struct {
	name        string
	payloadSize int
	bufSize     int
} {
	return []struct {
		name        string
		payloadSize int
		bufSize     int
	}{
		{"2KiB buffer / 4096B reply (reported shape)", 4096, 2048},
		{"2KiB buffer / 2049B reply (one over)", 2049, 2048},
		{"1500B buffer / 65000B reply", 65000, 1500},
		{"2KiB buffer / 2048B reply (exact fit)", 2048, 2048},
		{"64B buffer / 64B reply (exact fit)", 64, 64},
		{"2KiB buffer / 1200B reply", 1200, 2048},
		{"65536B buffer / 65000B reply", 65000, 65536},
	}
}

// sealUdp produces one stream-cipher UDP wire frame (IV + target + payload)
// through the conn's own write path, so the read side is tested against
// exactly what the write side emits.
func sealUdp(t *testing.T, cipher *ciphers.StreamCipher, payload []byte, target string) []byte {
	t.Helper()
	recorder := &recordingPacketConn{}
	conn := NewUdpConn(recorder, cipher, nil, "127.0.0.1:8388")
	if _, err := conn.WriteTo(payload, target); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	if len(recorder.writes) != 1 {
		t.Fatalf("writes = %d, want 1", len(recorder.writes))
	}
	return recorder.writes[0].data
}

// sealTransport produces one transport-mode wire frame (IV + payload).
func sealTransport(t *testing.T, cipher *ciphers.StreamCipher, payload []byte) []byte {
	t.Helper()
	recorder := &recordingPacketConn{}
	conn := NewUdpConn(recorder, cipher, nil, "127.0.0.1:8388")
	if _, err := conn.WriteTransport(payload); err != nil {
		t.Fatalf("WriteTransport: %v", err)
	}
	if len(recorder.writes) != 1 {
		t.Fatalf("writes = %d, want 1", len(recorder.writes))
	}
	return recorder.writes[0].data
}

func newTestStreamCipher(t *testing.T) *ciphers.StreamCipher {
	t.Helper()
	cipher, err := ciphers.NewStreamCipher("aes-256-cfb", "password")
	if err != nil {
		t.Fatalf("NewStreamCipher: %v", err)
	}
	return cipher
}

// TestUdpConnReadFromOversizedDatagramIsDroppedNotTruncated locks the
// polling contract for the socks-addressed stream-cipher UDP conn: a stream
// cipher has no tag, so a truncated read decrypts "successfully" into a short
// payload unless the whole datagram is received first.
func TestUdpConnReadFromOversizedDatagramIsDroppedNotTruncated(t *testing.T) {
	cipher := newTestStreamCipher(t)
	first := "198.51.100.7:443"
	second := "203.0.113.9:53"
	firstAddrPort, _ := netip.ParseAddrPort(first)
	secondAddrPort, _ := netip.ParseAddrPort(second)
	next := []byte("next datagram")
	defaultAddr, err := socks.ParseAddr(first)
	if err != nil {
		t.Fatalf("ParseAddr: %v", err)
	}

	for _, tc := range shortBufferCases() {
		t.Run(tc.name, func(t *testing.T) {
			payload := patternPayload(tc.payloadSize)
			underlay := &datagramQueueConn{queue: []queuedDatagram{
				{data: sealUdp(t, cipher, payload, first), from: netip.MustParseAddrPort("127.0.0.1:8388")},
				{data: sealUdp(t, cipher, next, second), from: netip.MustParseAddrPort("127.0.0.1:8388")},
			}}
			conn := NewUdpConn(underlay, cipher, defaultAddr, "127.0.0.1:8388")
			buf := make([]byte, tc.bufSize)

			n, from, err := conn.ReadFrom(buf)
			if tc.payloadSize > tc.bufSize {
				// (a) short buffer: typed drop, nothing delivered.
				assertDatagramDrop(t, err)
				if n != 0 {
					t.Fatalf("n = %d on drop, want 0", n)
				}
				if from != firstAddrPort {
					t.Fatalf("from = %v on drop, want %v", from, firstAddrPort)
				}
			} else {
				// (c) large enough buffer: the full payload byte for byte.
				if err != nil {
					t.Fatalf("ReadFrom error = %v, want nil", err)
				}
				if n != len(payload) || !bytes.Equal(buf[:n], payload) {
					t.Fatalf("ReadFrom n = %d, payload equal = %v", n, bytes.Equal(buf[:n], payload))
				}
				if from != firstAddrPort {
					t.Fatalf("from = %v, want %v", from, firstAddrPort)
				}
			}

			// (b) The oversized datagram was consumed: the next one is
			// deliverable with the right address.
			big := make([]byte, 65536)
			n, from, err = conn.ReadFrom(big)
			if err != nil {
				t.Fatalf("second ReadFrom error = %v, want nil", err)
			}
			if string(big[:n]) != string(next) || from != secondAddrPort {
				t.Fatalf("second ReadFrom = (%q, %v), want (%q, %v)", big[:n], from, next, secondAddrPort)
			}
			if _, _, err := conn.ReadFrom(big); !errors.Is(err, io.EOF) {
				t.Fatalf("third ReadFrom error = %v, want io.EOF (queue must be drained)", err)
			}
		})
	}
}

// TestUdpTransportConnReadFromOversizedDatagramIsDroppedNotTruncated is the
// transport-mode twin (IV + payload, fixed tunnel target, no socks address).
func TestUdpTransportConnReadFromOversizedDatagramIsDroppedNotTruncated(t *testing.T) {
	cipher := newTestStreamCipher(t)
	next := []byte("next datagram")

	for _, tc := range shortBufferCases() {
		t.Run(tc.name, func(t *testing.T) {
			payload := patternPayload(tc.payloadSize)
			underlay := &datagramQueueConn{queue: []queuedDatagram{
				{data: sealTransport(t, cipher, payload), from: netip.MustParseAddrPort("127.0.0.1:8388")},
				{data: sealTransport(t, cipher, next), from: netip.MustParseAddrPort("127.0.0.1:8388")},
			}}
			conn := &UdpTransportConn{UdpConn: NewUdpConn(underlay, cipher, nil, "127.0.0.1:8388")}
			buf := make([]byte, tc.bufSize)

			n, _, err := conn.ReadFrom(buf)
			if tc.payloadSize > tc.bufSize {
				assertDatagramDrop(t, err)
				if n != 0 {
					t.Fatalf("n = %d on drop, want 0", n)
				}
			} else {
				if err != nil {
					t.Fatalf("ReadFrom error = %v, want nil", err)
				}
				if n != len(payload) || !bytes.Equal(buf[:n], payload) {
					t.Fatalf("ReadFrom n = %d, payload equal = %v", n, bytes.Equal(buf[:n], payload))
				}
			}

			big := make([]byte, 65536)
			n, _, err = conn.ReadFrom(big)
			if err != nil || string(big[:n]) != string(next) {
				t.Fatalf("second ReadFrom = (%q, %v), want (%q, nil)", big[:n], err, next)
			}
			if _, _, err := conn.ReadFrom(big); !errors.Is(err, io.EOF) {
				t.Fatalf("third ReadFrom error = %v, want io.EOF (queue must be drained)", err)
			}
		})
	}
}

// TestUdpTransportConnReadReportsShortBuffer covers the Read entry point of
// transport mode, which shares ReadTransport with ReadFrom.
func TestUdpTransportConnReadReportsShortBuffer(t *testing.T) {
	cipher := newTestStreamCipher(t)
	underlay := &datagramQueueConn{queue: []queuedDatagram{
		{data: sealTransport(t, cipher, patternPayload(4096))},
		{data: sealTransport(t, cipher, []byte("ok"))},
	}}
	conn := &UdpTransportConn{UdpConn: NewUdpConn(underlay, cipher, nil, "127.0.0.1:8388")}
	_, err := conn.Read(make([]byte, 2048))
	assertDatagramDrop(t, err)
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil || string(buf[:n]) != "ok" {
		t.Fatalf(`Read after drop = (%q, %v), want ("ok", nil)`, buf[:n], err)
	}
}
