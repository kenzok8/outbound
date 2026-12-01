package shadowsocks_2022

import (
	"fmt"
	"io"
	"testing"

	"github.com/daeuniverse/outbound/ciphers"
	"github.com/daeuniverse/outbound/protocol/infra/bench"
	"github.com/daeuniverse/outbound/protocol/shadowsocks"
	"github.com/daeuniverse/outbound/protocol/socks5"
)

// writeScratchClient builds a client-side conn over a conn that drops
// writes.
func writeScratchClient(b *testing.B) *TCPConn {
	b.Helper()
	conf := ciphers.Aead2022CiphersConf["2022-blake3-aes-128-gcm"]
	psk := analysisPSKList(1, conf.KeyLen)
	core, err := NewSS2022Core(conf, psk, psk[0])
	if err != nil {
		b.Fatal(err)
	}
	addr, err := socks5.AddressFromString("127.0.0.1:8080")
	if err != nil {
		b.Fatal(err)
	}
	return NewTCPConn(bench.NewNetDiscardConn(), core, shadowsocks.NewRandomSaltGenerator(conf.SaltLen), addr, nil).(*TCPConn)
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
