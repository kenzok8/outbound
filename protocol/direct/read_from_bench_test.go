//go:build linux

package direct

import (
	"net"
	"testing"
)

func benchUDPPair(b *testing.B) (server, client *net.UDPConn) {
	b.Helper()
	srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatalf("ListenUDP: %v", err)
	}
	cli, err := net.DialUDP("udp", nil, srv.LocalAddr().(*net.UDPAddr))
	if err != nil {
		_ = srv.Close()
		b.Fatalf("DialUDP: %v", err)
	}
	b.Cleanup(func() {
		_ = cli.Close()
		_ = srv.Close()
	})
	return srv, cli
}

// BenchmarkDirectPacketConnReadFrom measures the polling read path of the
// direct conn over a real loopback socket (one write + one read per op).
func BenchmarkDirectPacketConnReadFrom(b *testing.B) {
	for _, size := range []int{64, 1200} {
		b.Run(map[int]string{64: "payload64", 1200: "payload1200"}[size], func(b *testing.B) {
			srv, cli := benchUDPPair(b)
			conn := &directPacketConn{UDPConn: srv, FullCone: true}
			payload := make([]byte, size)
			buf := make([]byte, 2048)
			b.SetBytes(int64(size))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := cli.Write(payload); err != nil {
					b.Fatalf("Write: %v", err)
				}
				n, _, err := conn.ReadFrom(buf)
				if err != nil || n != size {
					b.Fatalf("ReadFrom = (%d, %v), want (%d, nil)", n, err, size)
				}
			}
		})
	}
}

// recvStrategy is one receive strategy for a UDP socket; prepare runs once
// per socket so a strategy can cache per-socket state.
type recvStrategy struct {
	name    string
	prepare func(c *net.UDPConn) (recv func(p []byte) (int, error), err error)
}

// udpRecvStrategies lists, for a same-run A/B: Go's plain read (what the
// direct conn used before it became truncation-aware), the production
// truncation-aware path, and the portable ReadMsgUDP primitive the non-Linux
// implementations use.
func udpRecvStrategies() []recvStrategy {
	return []recvStrategy{
		{name: "ReadFromUDPAddrPort", prepare: func(c *net.UDPConn) (func([]byte) (int, error), error) {
			return func(p []byte) (int, error) {
				n, _, err := c.ReadFromUDPAddrPort(p)
				return n, err
			}, nil
		}},
		{name: "readFromTruncationAware", prepare: func(c *net.UDPConn) (func([]byte) (int, error), error) {
			conn := &directPacketConn{UDPConn: c, FullCone: true}
			return func(p []byte) (int, error) {
				n, _, err := conn.readFromTruncationAware(p)
				return n, err
			}, nil
		}},
		{name: "ReadMsgUDP", prepare: func(c *net.UDPConn) (func([]byte) (int, error), error) {
			return func(p []byte) (int, error) {
				n, _, _, _, err := c.ReadMsgUDP(p, nil)
				return n, err
			}, nil
		}},
	}
}

// BenchmarkUDPConnReadStrategies is a same-run A/B of the receive strategies
// over one real loopback socket each (one write + one read per op), so the
// cost of truncation detection is read against Go's plain read under the
// same machine load.
func BenchmarkUDPConnReadStrategies(b *testing.B) {
	for _, tc := range udpRecvStrategies() {
		b.Run(tc.name, func(b *testing.B) {
			srv, cli := benchUDPPair(b)
			recv, err := tc.prepare(srv)
			if err != nil {
				b.Fatalf("prepare: %v", err)
			}
			payload := make([]byte, 1200)
			buf := make([]byte, 2048)
			b.SetBytes(int64(len(payload)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := cli.Write(payload); err != nil {
					b.Fatalf("Write: %v", err)
				}
				n, err := recv(buf)
				if err != nil || n != len(payload) {
					b.Fatalf("recv = (%d, %v), want (%d, nil)", n, err, len(payload))
				}
			}
		})
	}
}
