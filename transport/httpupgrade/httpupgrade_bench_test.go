package httpupgrade

import (
	"context"
	"net"
	"strconv"
	"testing"

	"github.com/daeuniverse/outbound/netproxy"
)

// benchDialer serves back-to-back upgrades over net.Pipe. Every dial gets a
// fresh pipe whose server end answers with prefix bytes written behind the
// response head, then drains the client until it closes.
type benchDialer struct{ prefix int }

func (d *benchDialer) DialContext(context.Context, string, string) (netproxy.Conn, error) {
	client, server := net.Pipe()
	go func() {
		defer func() { _ = server.Close() }()
		if !readRequestHead(server) {
			return
		}
		resp := make([]byte, len(upgradeResponseHead)+d.prefix)
		copy(resp, upgradeResponseHead)
		if _, err := server.Write(resp); err != nil {
			return
		}
		if d.prefix == 0 {
			// Nothing was pre-read, so the first read has to fetch from the
			// wire: give it one byte.
			if _, err := server.Write([]byte{0}); err != nil {
				return
			}
		}
		buf := make([]byte, 256)
		for {
			if _, err := server.Read(buf); err != nil {
				return
			}
		}
	}()
	return client, nil
}

// BenchmarkDialContextHandshakeFirstRead measures one upgraded dial end to
// end over an in-memory pipe: the HTTP upgrade handshake followed by the
// relay's first Read (a 32 KiB buffer, as dae's relay uses), which returns
// the bytes the server sent behind the 101 response. The prefix sizes cover
// a server that sent nothing beyond the handshake (0: DialContext returns
// the bare conn and the Read fetches from the wire), a small first flight
// (256), a TLS-record-sized first flight (1200) and a full reader buffer
// (32768).
func BenchmarkDialContextHandshakeFirstRead(b *testing.B) {
	for _, prefix := range []int{0, 256, 1200, 32768} {
		b.Run(strconv.Itoa(prefix), func(b *testing.B) {
			dialer := &Dialer{
				nextDialer: &benchDialer{prefix: prefix},
				host:       "proxy.example",
				path:       "/upgrade",
			}
			ctx := context.Background()
			buf := make([]byte, 32<<10)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				conn, err := dialer.DialContext(ctx, "tcp", "proxy.example:80")
				if err != nil {
					b.Fatalf("DialContext() error = %v", err)
				}
				if n, err := conn.Read(buf); err != nil || n == 0 {
					b.Fatalf("Read() = %d, %v, want data", n, err)
				}
				_ = conn.Close()
			}
		})
	}
}
