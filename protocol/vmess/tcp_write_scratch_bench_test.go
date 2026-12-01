package vmess

import (
	"context"
	"fmt"
	"io"
	"testing"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/infra/bench"
)

type writeScratchParentDialer struct{ c netproxy.Conn }

func (d writeScratchParentDialer) DialContext(context.Context, string, string) (netproxy.Conn, error) {
	return d.c, nil
}

// writeScratchClient dials a client-side TCP conn through a parent dialer
// that hands out a conn which drops writes.
func writeScratchClient(b *testing.B) *Conn {
	b.Helper()
	d, err := NewDialer(writeScratchParentDialer{bench.NewDiscardConn()}, protocol.Header{
		ProxyAddress: "127.0.0.1:1080",
		Password:     "b831381d-6324-4d53-ad4f-8cda48b30811",
		Cipher:       "aes-128-gcm",
		Feature1:     "",
		IsClient:     true,
	})
	if err != nil {
		b.Fatal(err)
	}
	conn, err := d.DialContext(context.Background(), "tcp", "203.0.113.10:443")
	if err != nil {
		b.Fatal(err)
	}
	return conn.(*Conn)
}

// BenchmarkTCPConnWriteScratch measures the steady-state write cost per
// connection at the sizes that sit on either side of the owned-scratch
// threshold, serially and from four goroutines on distinct connections. It
// is the benchmark the owned-scratch/large-frame-pool split was decided on;
// run it interleaved against a baseline binary (go test -c) with -cpu=4.
func BenchmarkTCPConnWriteScratch(b *testing.B) {
	for _, size := range []int{1024, 32 << 10, 64 << 10} {
		payload := make([]byte, size)
		b.Run(fmt.Sprintf("serial/%d", size), func(b *testing.B) {
			w := writeScratchClient(b)
			writeScratchWarm(b, w, payload)
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				if n, err := w.Write(payload); err != nil || n != len(payload) {
					b.Fatalf("write = %d, %v", n, err)
				}
			}
		})
		b.Run(fmt.Sprintf("parallel/%d", size), func(b *testing.B) {
			b.SetBytes(int64(size))
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				w := writeScratchClient(b)
				writeScratchWarm(b, w, payload)
				for pb.Next() {
					if n, err := w.Write(payload); err != nil || n != len(payload) {
						b.Errorf("write = %d, %v", n, err)
						return
					}
				}
			})
		})
	}
}

// writeScratchWarm takes the first write (request header path) and one
// steady-state write, so the loop measures the steady state only.
func writeScratchWarm(b *testing.B, w io.Writer, payload []byte) {
	b.Helper()
	for range 2 {
		if n, err := w.Write(payload); err != nil || n != len(payload) {
			b.Fatalf("warm-up write = %d, %v", n, err)
		}
	}
}
