package socks5

import (
	"io"
	"net/netip"
	"testing"
	"time"
)

// queuedReplyPacketConn is an in-memory underlay for benchmarks: every
// ReadFrom returns one pre-framed SOCKS UDP datagram, truncated to the caller's
// buffer exactly like a kernel recvfrom would do.
type queuedReplyPacketConn struct {
	frame []byte
	from  netip.AddrPort
}

func (c *queuedReplyPacketConn) ReadFrom(p []byte) (int, netip.AddrPort, error) {
	return copy(p, c.frame), c.from, nil
}
func (c *queuedReplyPacketConn) Read(p []byte) (int, error) {
	n, _, err := c.ReadFrom(p)
	return n, err
}
func (c *queuedReplyPacketConn) Write(p []byte) (int, error)             { return len(p), nil }
func (c *queuedReplyPacketConn) WriteTo(p []byte, _ string) (int, error) { return len(p), nil }
func (c *queuedReplyPacketConn) Close() error                            { return nil }
func (c *queuedReplyPacketConn) SetDeadline(time.Time) error             { return nil }
func (c *queuedReplyPacketConn) SetReadDeadline(time.Time) error         { return nil }
func (c *queuedReplyPacketConn) SetWriteDeadline(time.Time) error        { return nil }

var _ io.Reader = (*queuedReplyPacketConn)(nil)

// BenchmarkPktConnReadFrom measures the polling reply path with dae's ~2 KiB
// pool buffer as the caller buffer for a DNS-sized and a QUIC-sized payload.
func BenchmarkPktConnReadFrom(b *testing.B) {
	for _, size := range []int{64, 1200} {
		b.Run(map[int]string{64: "payload64", 1200: "payload1200"}[size], func(b *testing.B) {
			underlay := &queuedReplyPacketConn{
				frame: socksUDPFrame(patternPayload(size), netip.MustParseAddrPort("198.51.100.7:443")),
				from:  netip.MustParseAddrPort("203.0.113.9:1080"),
			}
			pc := &PktConn{PacketConn: underlay}
			buf := make([]byte, 2048)
			b.SetBytes(int64(size))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				n, _, err := pc.ReadFrom(buf)
				if err != nil || n != size {
					b.Fatalf("ReadFrom = (%d, %v), want (%d, nil)", n, err, size)
				}
			}
		})
	}
}
