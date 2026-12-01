//go:build linux

package direct

import (
	"bytes"
	"fmt"
	"net"
	"testing"

	"github.com/daeuniverse/outbound/netproxy"
)

// BenchmarkDirectPacketReceiverFetch times fetch on a full batch of prequeued
// IPv4 loopback datagrams of one size. One op is one fetch of
// directPacketReceiverBatchSize datagrams, so ns/op divided by the batch size
// is the per-datagram cost of the epoll thread's receive path: the length
// probe plus the consuming read. Prequeueing runs with the timer stopped.
// The 64 KiB sizes need the socket to hold a whole batch, i.e. a
// net.core.rmem_max of at least 4 MiB; fetch fails loudly when it cannot.
func BenchmarkDirectPacketReceiverFetch(b *testing.B) {
	for _, size := range []int{64, 256, 1200, 4096, 8192, 16384, 32768, 65507} {
		b.Run(fmt.Sprintf("%d", size), func(b *testing.B) {
			benchFetchPrequeued(b, size)
		})
	}
}

func benchFetchPrequeued(b *testing.B, size int) {
	b.ReportAllocs()
	width := directPacketReceiverBatchSize
	rx := mustListenDirectReceiverUDP(b)
	if err := rx.SetReadBuffer(4 << 20); err != nil {
		b.Fatalf("SetReadBuffer: %v", err)
	}
	tx, err := net.DialUDP("udp4", nil, rx.LocalAddr().(*net.UDPAddr))
	if err != nil {
		b.Fatalf("DialUDP: %v", err)
	}
	defer func() { _ = tx.Close() }()
	defer func() { _ = rx.Close() }()
	fd, err := directPacketReceiverFD(&directPacketConn{UDPConn: rx})
	if err != nil {
		b.Fatalf("receiver fd: %v", err)
	}
	from := tx.LocalAddr().(*net.UDPAddr).AddrPort()
	registry := &packetReceiverRegistry{}
	entry := &directPacketReceiverEntry{fd: fd, pending: make([]*netproxy.ReceivedPacket, 0, width)}
	entry.active.Store(true)
	payload := bytes.Repeat([]byte{0x5a}, size)

	b.ResetTimer()
	for range b.N {
		b.StopTimer()
		for range width {
			if _, err := tx.Write(payload); err != nil {
				b.Fatalf("prequeue: %v", err)
			}
		}
		b.StartTimer()
		registry.fetch(entry)
		if len(entry.pending) != width {
			b.Fatalf("fetched %d of %d prequeued datagrams; net.core.rmem_max is too small for this size", len(entry.pending), width)
		}
		for _, packet := range entry.pending {
			if packet.Err != nil || packet.From != from || len(packet.Data) != size {
				b.Fatalf("packet: len=%d from=%v err=%v, want len=%d from=%v", len(packet.Data), packet.From, packet.Err, size, from)
			}
			packet.Release()
		}
		clear(entry.pending)
		entry.pending = entry.pending[:0]
	}
	b.StopTimer()
}
