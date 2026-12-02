package socks5

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
)

// queuedDatagram is one datagram a queuePacketConn will hand out.
type queuedDatagram struct {
	data []byte
	from netip.AddrPort
}

// queuePacketConn is an in-memory datagram underlay. Like a kernel recvfrom,
// each ReadFrom consumes exactly one queued datagram and copies at most
// len(p) bytes of it, so a caller that passes a short buffer loses the rest
// with no error. failWith, when set, is returned instead.
type queuePacketConn struct {
	queue    []queuedDatagram
	failWith error
}

func (c *queuePacketConn) ReadFrom(p []byte) (int, netip.AddrPort, error) {
	if c.failWith != nil {
		return 0, netip.AddrPort{}, c.failWith
	}
	if len(c.queue) == 0 {
		return 0, netip.AddrPort{}, io.EOF
	}
	dg := c.queue[0]
	c.queue = c.queue[1:]
	return copy(p, dg.data), dg.from, nil
}

func (c *queuePacketConn) Read(p []byte) (int, error) {
	n, _, err := c.ReadFrom(p)
	return n, err
}

func (c *queuePacketConn) Write(p []byte) (int, error)             { return len(p), nil }
func (c *queuePacketConn) WriteTo(p []byte, _ string) (int, error) { return len(p), nil }
func (c *queuePacketConn) Close() error                            { return nil }
func (c *queuePacketConn) SetDeadline(time.Time) error             { return nil }
func (c *queuePacketConn) SetReadDeadline(time.Time) error         { return nil }
func (c *queuePacketConn) SetWriteDeadline(time.Time) error        { return nil }

// socksUDPFrame builds one RSV|FRAG|ATYP=IPv4|ADDR|PORT|payload reply frame.
func socksUDPFrame(payload []byte, target netip.AddrPort) []byte {
	frame := make([]byte, 10+len(payload))
	frame[3] = 0x01
	ip := target.Addr().As4()
	copy(frame[4:8], ip[:])
	binary.BigEndian.PutUint16(frame[8:10], target.Port())
	copy(frame[10:], payload)
	return frame
}

// patternPayload returns a deterministic payload whose bytes are all
// distinct from zero so a truncated copy cannot compare equal by accident.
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

// TestPktConnReadFromOversizedDatagramIsDroppedNotTruncated locks the
// polling reply contract: a reply whose payload does not fit the caller's
// buffer is consumed and reported as a typed datagram drop, never delivered
// truncated, and the following datagram stays deliverable with its address.
// The 4096/2048 row is the reported shape (dae reads with a ~2 KiB pool
// buffer), which used to come back as a 2038-byte "successful" reply.
func TestPktConnReadFromOversizedDatagramIsDroppedNotTruncated(t *testing.T) {
	first := netip.MustParseAddrPort("198.51.100.7:443")
	second := netip.MustParseAddrPort("203.0.113.9:53")
	next := []byte("next datagram")

	cases := []struct {
		name        string
		payloadSize int
		bufSize     int
	}{
		{"2KiB buffer / 4096B reply (reported shape)", 4096, 2048},
		{"1.5KiB buffer / 4096B reply", 4096, 1536},
		{"2KiB buffer / 2049B reply (one over)", 2049, 2048},
		{"1500B buffer / 65000B reply", 65000, 1500},
		{"2KiB buffer / 2048B reply (exact fit)", 2048, 2048},
		{"64B buffer / 64B reply (exact fit)", 64, 64},
		{"2KiB buffer / 1200B reply", 1200, 2048},
		{"65536B buffer / 65000B reply", 65000, 65536},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			payload := patternPayload(tc.payloadSize)
			underlay := &queuePacketConn{queue: []queuedDatagram{
				{data: socksUDPFrame(payload, first), from: netip.MustParseAddrPort("127.0.0.1:1080")},
				{data: socksUDPFrame(next, second), from: netip.MustParseAddrPort("127.0.0.1:1080")},
			}}
			pc := &PktConn{PacketConn: underlay}
			buf := make([]byte, tc.bufSize)

			n, from, err := pc.ReadFrom(buf)
			if tc.payloadSize > tc.bufSize {
				// (a) short buffer: typed drop, nothing written.
				assertDatagramDrop(t, err)
				if n != 0 {
					t.Fatalf("n = %d on drop, want 0", n)
				}
				if from != first {
					t.Fatalf("from = %v on drop, want the reply's target %v", from, first)
				}
			} else {
				// (c) large enough buffer: the full payload byte for byte.
				if err != nil {
					t.Fatalf("ReadFrom error = %v, want nil", err)
				}
				if n != len(payload) {
					t.Fatalf("n = %d, want %d", n, len(payload))
				}
				if !bytes.Equal(buf[:n], payload) {
					t.Fatalf("payload mismatch (len %d)", n)
				}
				if from != first {
					t.Fatalf("from = %v, want %v", from, first)
				}
			}

			// (b) the oversized datagram was consumed: the next ReadFrom
			// returns the following datagram intact with the right address.
			big := make([]byte, 65536)
			n, from, err = pc.ReadFrom(big)
			if err != nil {
				t.Fatalf("second ReadFrom error = %v, want nil", err)
			}
			if string(big[:n]) != string(next) {
				t.Fatalf("second payload = %q, want %q", big[:n], next)
			}
			if from != second {
				t.Fatalf("second from = %v, want %v", from, second)
			}
			if _, _, err := pc.ReadFrom(big); !errors.Is(err, io.EOF) {
				t.Fatalf("third ReadFrom error = %v, want io.EOF (queue must be drained)", err)
			}
		})
	}
}

// TestPktConnReadFromUnderlayErrorPassthrough keeps the underlay's read
// errors untouched by the staging buffer: they pass through as they are and
// never masquerade as a datagram drop.
func TestPktConnReadFromUnderlayErrorPassthrough(t *testing.T) {
	sentinel := errors.New("underlay read failed")
	underlay := &queuePacketConn{failWith: sentinel}
	pc := &PktConn{PacketConn: underlay}
	_, _, err := pc.ReadFrom(make([]byte, 128))
	if !errors.Is(err, sentinel) {
		t.Fatalf("underlay error = %v, want the sentinel", err)
	}
	var dropped *netproxy.ErrDatagramDropped
	if errors.As(err, &dropped) || errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("underlay error %v must not classify as a datagram drop", err)
	}

	underlay.failWith = nil
	if _, _, err := pc.ReadFrom(make([]byte, 128)); !errors.Is(err, io.EOF) {
		t.Fatalf("empty queue error = %v, want io.EOF", err)
	}
}

// udpPacketConn adapts a real *net.UDPConn to netproxy.PacketConn so the
// polling path can be exercised over a genuine kernel socket.
type udpPacketConn struct {
	*net.UDPConn
}

func (c *udpPacketConn) ReadFrom(p []byte) (int, netip.AddrPort, error) {
	return c.ReadFromUDPAddrPort(p)
}

func (c *udpPacketConn) WriteTo(p []byte, addr string) (int, error) {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return 0, err
	}
	return c.WriteToUDPAddrPort(p, ap)
}

var _ netproxy.PacketConn = (*udpPacketConn)(nil)

// loopbackCarriesDatagram reports whether this environment's loopback
// delivers a datagram of the given size at all (some sandboxes silently
// blackhole loopback datagrams above ~1472 bytes regardless of the lo MTU).
func loopbackCarriesDatagram(relay, peer *net.UDPConn, size int) bool {
	if _, err := peer.Write(make([]byte, size)); err != nil {
		return false
	}
	_ = relay.SetReadDeadline(time.Now().Add(2 * time.Second))
	defer func() { _ = relay.SetReadDeadline(time.Time{}) }()
	buf := make([]byte, 65536)
	n, _, err := relay.ReadFromUDPAddrPort(buf)
	return err == nil && n == size
}

// TestPktConnReadFromRealSocketOversizedReply is the real-socket shape of
// the reported bug: a SOCKS5 UDP relay socket is a *net.UDPConn on the IPv4
// loopback, and the kernel truncates a datagram larger than the buffer the
// underlay is given without any error.
func TestPktConnReadFromRealSocketOversizedReply(t *testing.T) {
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer func() { _ = relay.Close() }()
	peer, err := net.DialUDP("udp", nil, relay.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer func() { _ = peer.Close() }()
	if !loopbackCarriesDatagram(relay, peer, 4096) {
		t.Skip("loopback does not deliver 4096-byte datagrams here (needs a netns with lo MTU 65536, e.g. unshare -n)")
	}

	pc := &PktConn{PacketConn: &udpPacketConn{UDPConn: relay}}
	bigTarget := netip.MustParseAddrPort("198.51.100.7:443")
	nextTarget := netip.MustParseAddrPort("203.0.113.9:53")
	bigPayload := patternPayload(4096)

	if err := relay.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}

	// (a) A 4096-byte reply read with a 2 KiB buffer: typed drop, consumed.
	if _, err := peer.Write(socksUDPFrame(bigPayload, bigTarget)); err != nil {
		t.Fatalf("Write oversized: %v", err)
	}
	buf := make([]byte, 2048)
	n, from, err := pc.ReadFrom(buf)
	assertDatagramDrop(t, err)
	if n != 0 {
		t.Fatalf("n = %d on drop, want 0", n)
	}
	if from != bigTarget {
		t.Fatalf("from = %v on drop, want %v", from, bigTarget)
	}

	// (b) The following datagram is deliverable with the right address.
	if _, err := peer.Write(socksUDPFrame([]byte("next"), nextTarget)); err != nil {
		t.Fatalf("Write next: %v", err)
	}
	big := make([]byte, 65536)
	n, from, err = pc.ReadFrom(big)
	if err != nil {
		t.Fatalf("second ReadFrom error = %v, want nil", err)
	}
	if string(big[:n]) != "next" || from != nextTarget {
		t.Fatalf("second ReadFrom = (%q, %v), want (%q, %v)", big[:n], from, "next", nextTarget)
	}

	// (c) A large enough buffer gets the full 4096-byte payload byte for byte.
	if _, err := peer.Write(socksUDPFrame(bigPayload, bigTarget)); err != nil {
		t.Fatalf("Write oversized again: %v", err)
	}
	exact := make([]byte, 4096)
	n, from, err = pc.ReadFrom(exact)
	if err != nil {
		t.Fatalf("third ReadFrom error = %v, want nil", err)
	}
	if n != len(bigPayload) || !bytes.Equal(exact[:n], bigPayload) {
		t.Fatalf("third ReadFrom n = %d, payload equal = %v", n, bytes.Equal(exact[:n], bigPayload))
	}
	if from != bigTarget {
		t.Fatalf("third from = %v, want %v", from, bigTarget)
	}
}
