package proto

import (
	"bytes"
	"errors"
	"io"
	"net/netip"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/ciphers"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol/infra/socks"
	"github.com/daeuniverse/outbound/protocol/shadowsocks_stream"
)

var socksParseAddr = socks.ParseAddr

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

// datagramQueueConn is an in-memory underlay whose Read pops exactly one
// queued datagram and copies at most len(p) bytes of it, like a datagram
// socket would.
type datagramQueueConn struct {
	queue [][]byte
}

func (c *datagramQueueConn) Read(p []byte) (int, error) {
	if len(c.queue) == 0 {
		return 0, io.EOF
	}
	dg := c.queue[0]
	c.queue = c.queue[1:]
	return copy(p, dg), nil
}

func (c *datagramQueueConn) Write(p []byte) (int, error)             { return len(p), nil }
func (c *datagramQueueConn) WriteTo(p []byte, _ string) (int, error) { return len(p), nil }
func (c *datagramQueueConn) ReadFrom(p []byte) (int, netip.AddrPort, error) {
	n, err := c.Read(p)
	return n, netip.AddrPort{}, err
}
func (c *datagramQueueConn) Close() error                     { return nil }
func (c *datagramQueueConn) SetDeadline(time.Time) error      { return nil }
func (c *datagramQueueConn) SetReadDeadline(time.Time) error  { return nil }
func (c *datagramQueueConn) SetWriteDeadline(time.Time) error { return nil }

// shortBufferCases are the (payload, caller buffer) shapes the polling
// ReadFrom must handle. The socks address is part of the encrypted transport
// payload, so a caller buffer must hold addr+payload for the reply to fit;
// overhead is that address length.
func shortBufferCases(overhead int) []struct {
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
		{"exact-fit buffer / 2048B reply", 2048, 2048 + overhead},
		{"exact-fit buffer / 64B reply", 64, 64 + overhead},
		{"2KiB buffer / 1200B reply", 1200, 2048},
		{"65536B buffer / 65000B reply", 65000, 65536},
	}
}

// TestPacketConnReadFromOversizedDatagramIsDroppedNotTruncated runs the
// production stack: the SSR conn over a stream-cipher transport conn, whose
// Read already reports a short caller buffer as the typed drop.
func TestPacketConnReadFromOversizedDatagramIsDroppedNotTruncated(t *testing.T) {
	cipher, err := ciphers.NewStreamCipher("aes-256-cfb", "password")
	if err != nil {
		t.Fatalf("NewStreamCipher: %v", err)
	}
	target := "198.51.100.7:443"
	targetAddrPort, _ := netip.ParseAddrPort(target)
	overhead := len(mustSocksAddr(t, target))
	next := []byte("next datagram")

	// Seal wire frames (socks address + payload, then the stream cipher)
	// through the production write path.
	seal := func(payload []byte, to string) []byte {
		recorder := &recordingPacketConn{}
		transport := &shadowsocks_stream.UdpTransportConn{
			UdpConn: shadowsocks_stream.NewUdpConn(recorder, cipher, nil, "127.0.0.1:8388"),
		}
		pc, err := NewPacketConn(transport, &noOpProtocol{}, target)
		if err != nil {
			t.Fatalf("NewPacketConn: %v", err)
		}
		if _, err := pc.WriteTo(payload, to); err != nil {
			t.Fatalf("WriteTo: %v", err)
		}
		if len(recorder.writes) != 1 {
			t.Fatalf("writes = %d, want 1", len(recorder.writes))
		}
		return recorder.writes[0].data
	}

	for _, tc := range shortBufferCases(overhead) {
		t.Run(tc.name, func(t *testing.T) {
			payload := patternPayload(tc.payloadSize)
			underlay := &datagramQueueConn{queue: [][]byte{
				seal(payload, target),
				seal(next, "203.0.113.9:53"),
			}}
			transport := &shadowsocks_stream.UdpTransportConn{
				UdpConn: shadowsocks_stream.NewUdpConn(underlay, cipher, nil, "127.0.0.1:8388"),
			}
			pc, err := NewPacketConn(transport, &noOpProtocol{}, target)
			if err != nil {
				t.Fatalf("NewPacketConn: %v", err)
			}
			buf := make([]byte, tc.bufSize)

			n, from, err := pc.ReadFrom(buf)
			if tc.payloadSize+overhead > tc.bufSize {
				// (a) short buffer: typed drop, nothing delivered.
				assertDatagramDrop(t, err)
				if n != 0 {
					t.Fatalf("n = %d on drop, want 0", n)
				}
			} else {
				// (c) large enough buffer: the full payload byte for byte.
				if err != nil {
					t.Fatalf("ReadFrom error = %v, want nil", err)
				}
				if n != len(payload) || !bytes.Equal(buf[:n], payload) {
					t.Fatalf("ReadFrom n = %d, payload equal = %v", n, bytes.Equal(buf[:n], payload))
				}
				if from != targetAddrPort {
					t.Fatalf("from = %v, want %v", from, targetAddrPort)
				}
			}

			// (b) The oversized datagram was consumed: the next one is
			// deliverable with the right address.
			big := make([]byte, 65536)
			n, from, err = pc.ReadFrom(big)
			if err != nil {
				t.Fatalf("second ReadFrom error = %v, want nil", err)
			}
			if string(big[:n]) != string(next) || from.String() != "203.0.113.9:53" {
				t.Fatalf("second ReadFrom = (%q, %v), want (%q, 203.0.113.9:53)", big[:n], from, next)
			}
			if _, _, err := pc.ReadFrom(big); !errors.Is(err, io.EOF) {
				t.Fatalf("third ReadFrom error = %v, want io.EOF (queue must be drained)", err)
			}
		})
	}
}

// growingProtocol is a decoder whose output is longer than its input for
// the first datagram only. No shipped SSR decoder does this (every one emits
// at most its input length), so this is the only shape that can reach the
// local fit guard.
type growingProtocol struct {
	noOpProtocol
	grew bool
}

func (p *growingProtocol) DecodePkt(data []byte) (pool.Bytes, error) {
	if p.grew {
		return p.noOpProtocol.DecodePkt(data)
	}
	p.grew = true
	out := pool.Get(len(data) + 4096)
	copy(out, data)
	return out, nil
}

// TestPacketConnReadFromGuardDropsPayloadBeyondCallerBuffer pins the local
// guard: whatever the decoder emits, the final copy never hands back a cut
// payload as success. With a silently truncating underlay the cut is
// invisible at this layer (decoded never exceeds the input), which is why the
// production underlay reports the drop itself (see the test above).
func TestPacketConnReadFromGuardDropsPayloadBeyondCallerBuffer(t *testing.T) {
	target := "198.51.100.7:443"
	frame := append([]byte(nil), mustSocksAddr(t, target)...)
	frame = append(frame, patternPayload(1200)...)

	underlay := &datagramQueueConn{queue: [][]byte{frame, append(append([]byte(nil), mustSocksAddr(t, target)...), []byte("ok")...)}}
	pc, err := NewPacketConn(underlay, &growingProtocol{}, target)
	if err != nil {
		t.Fatalf("NewPacketConn: %v", err)
	}
	buf := make([]byte, 2048)
	n, _, err := pc.ReadFrom(buf)
	assertDatagramDrop(t, err)
	if n != 0 {
		t.Fatalf("n = %d on drop, want 0", n)
	}
	// The datagram was consumed by the underlay's Read: the next one is
	// deliverable.
	n, from, err := pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "ok" || from.String() != target {
		t.Fatalf("second ReadFrom = (%q, %v, %v), want (ok, %v, nil)", buf[:n], from, err, target)
	}
}
func mustSocksAddr(t *testing.T, addr string) []byte {
	t.Helper()
	a, err := socksParseAddr(addr)
	if err != nil {
		t.Fatalf("ParseAddr(%s): %v", addr, err)
	}
	return append([]byte(nil), a...)
}
