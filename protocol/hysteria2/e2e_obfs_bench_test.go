package hysteria2_test

import (
	"context"
	"testing"
)

// relayBenchmark streams total bytes each way through the TCP relay per
// iteration, over one QUIC connection, against the loopback echo target.
func relayBenchmark(b *testing.B, serverOpts []hy2ServerOption, query string) {
	echoAddr := loopbackEchoTarget(b)
	proxyAddr := startHysteria2Server(b, "user:pass", serverOpts...)
	d := newHysteria2ClientDialerFromLink(b, proxyAddr, "user", "pass", query)
	const total = 8 << 20
	b.SetBytes(2 * total)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c, err := d.DialContext(context.Background(), "tcp", echoAddr.String())
		if err != nil {
			b.Fatal(err)
		}
		verifyRelayRoundTrip(b, c, total)
		_ = c.Close()
	}
}

// BenchmarkE2EHysteria2TCPRelay measures the per-packet transport cost of the
// relay without obfuscation: the reference the obfuscated relay is held to.
func BenchmarkE2EHysteria2TCPRelay(b *testing.B) {
	relayBenchmark(b, nil, "")
}

// BenchmarkE2EHysteria2ObfsTCPRelay is the same relay under salamander
// obfuscation.
func BenchmarkE2EHysteria2ObfsTCPRelay(b *testing.B) {
	relayBenchmark(b, []hy2ServerOption{withObfs([]byte(obfsPassword))}, obfsQuery())
}
