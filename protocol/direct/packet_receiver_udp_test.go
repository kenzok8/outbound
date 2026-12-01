//go:build linux

package direct

import (
	"bytes"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
	"golang.org/x/sys/unix"
)

// TestDirectPacketReceiverUDPSourceAddress drives the whole receiver (epoll
// registration, fetch, delivery) over real IPv4 and IPv6 loopback sockets,
// connected and unconnected. Every datagram must arrive complete and with the
// sender's address: the length probe only measures, so the consuming read is
// the step that decodes the peer address, whatever the socket family.
func TestDirectPacketReceiverUDPSourceAddress(t *testing.T) {
	for _, tc := range []struct {
		network string
		ip      net.IP
		max     int
	}{
		{"udp4", net.IPv4(127, 0, 0, 1), 65507},
		{"udp6", net.IPv6loopback, 65527},
	} {
		for _, connected := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/connected=%t", tc.network, connected), func(t *testing.T) {
				src := mustListenDirectReceiverUDPOn(t, tc.network, tc.ip)
				defer func() { _ = src.Close() }()
				var dst *net.UDPConn
				var err error
				if connected {
					dst, err = net.DialUDP(tc.network, nil, src.LocalAddr().(*net.UDPAddr))
				} else {
					dst, err = net.ListenUDP(tc.network, &net.UDPAddr{IP: tc.ip, Port: 0})
				}
				if err != nil {
					t.Fatalf("receiver socket: %v", err)
				}
				conn := &directPacketConn{UDPConn: dst, FullCone: !connected, receiver: defaultPacketReceiverRegistry}
				defer func() { _ = conn.Close() }()
				packets := make(chan *netproxy.ReceivedPacket, 2*directPacketReceiverBatchSize)
				stop, ok := conn.RegisterPacketReceiver(func(p *netproxy.ReceivedPacket) bool {
					packets <- p
					return true
				})
				if !ok {
					t.Fatal("RegisterPacketReceiver() = false")
				}
				defer stop()
				from := src.LocalAddr().(*net.UDPAddr).AddrPort()
				dstAddr := dst.LocalAddr().(*net.UDPAddr)

				// Sizes straddle both buffer tiers and the IPv4/IPv6 payload
				// limits; the zero-length datagrams pin that a 0-byte probe is
				// a datagram, not an empty queue. The rounds repeat so a
				// re-armed epoll wakeup also serves the zero-length datagram
				// that trails each maximum-size one.
				sizes := []int{0, 1, 1200, 8192, 8193, 32768, tc.max, 0}
				for round := range 3 {
					for i, size := range sizes {
						if _, err := src.WriteToUDP(bytes.Repeat([]byte{0x5a}, size), dstAddr); err != nil {
							t.Fatalf("round %d: write %d bytes: %v", round, size, err)
						}
						_ = i
					}
					for i, size := range sizes {
						select {
						case p := <-packets:
							ok := p.Err == nil && p.From == from && len(p.Data) == size && (size == 0 || p.Data[size-1] == 0x5a)
							gotLen, gotFrom, gotErr := len(p.Data), p.From, p.Err
							p.Release()
							if !ok {
								t.Fatalf("round %d datagram %d: len=%d from=%v err=%v, want len=%d from=%v", round, i, gotLen, gotFrom, gotErr, size, from)
							}
						case <-time.After(2 * time.Second):
							if size > 1200 {
								t.Skipf("%s loopback cannot deliver a %d-byte datagram in this environment", tc.network, size)
							}
							t.Fatalf("round %d datagram %d (%d bytes) timed out", round, i, size)
						}
					}
				}
			})
		}
	}
}

// TestDirectPacketReceiverFetchBatchLimit pins the fetch loop: it stops at
// directPacketReceiverBatchSize datagrams and leaves the rest queued, and an
// empty queue ends the loop without queuing an error packet.
func TestDirectPacketReceiverFetchBatchLimit(t *testing.T) {
	entry, peer, cleanup := newUnixDatagramReceiverEntry(t)
	defer cleanup()
	registry := &packetReceiverRegistry{}
	queued := directPacketReceiverBatchSize + 7
	for range queued {
		mustUnixSend(t, peer, []byte("x"))
	}

	registry.fetch(entry)
	if got := len(entry.pending); got != directPacketReceiverBatchSize {
		t.Fatalf("first fetch queued %d datagrams, want the batch limit %d", got, directPacketReceiverBatchSize)
	}
	releaseDirectReceiverPending(t, entry)

	registry.fetch(entry)
	if got := len(entry.pending); got != queued-directPacketReceiverBatchSize {
		t.Fatalf("second fetch queued %d datagrams, want %d", got, queued-directPacketReceiverBatchSize)
	}
	releaseDirectReceiverPending(t, entry)

	registry.fetch(entry)
	if got := len(entry.pending); got != 0 {
		t.Fatalf("fetch on a drained socket queued %d datagrams, want none (EAGAIN is not an error packet)", got)
	}
}

// TestDirectPacketReceiverFetchSkipsInactiveEntry pins the per-iteration
// active check: once the entry is retired, fetch must leave whatever is
// queued on the socket untouched instead of reading it.
func TestDirectPacketReceiverFetchSkipsInactiveEntry(t *testing.T) {
	entry, peer, cleanup := newUnixDatagramReceiverEntry(t)
	defer cleanup()
	mustUnixSend(t, peer, []byte("later"))
	entry.active.Store(false)

	(&packetReceiverRegistry{}).fetch(entry)
	if got := len(entry.pending); got != 0 {
		t.Fatalf("fetch on an inactive entry queued %d datagrams, want none", got)
	}
	buf := make([]byte, 16)
	n, _, err := unix.Recvfrom(entry.fd, buf, unix.MSG_DONTWAIT)
	if err != nil || string(buf[:n]) != "later" {
		t.Fatalf("datagram left on the socket = %q, %v, want \"later\"", buf[:n], err)
	}
}

// TestDirectPacketReceiverPeekLenMatchesRecvfrom checks the raw length probe
// against unix.Recvfrom on a real UDP socket: same length and errno for an
// empty queue and for every size that crosses a buffer tier or the IPv4
// payload limit, and the datagram stays queued for the consuming read.
func TestDirectPacketReceiverPeekLenMatchesRecvfrom(t *testing.T) {
	src, dst := mustListenDirectReceiverUDP(t), mustListenDirectReceiverUDP(t)
	defer func() { _ = src.Close() }()
	defer func() { _ = dst.Close() }()
	fd, err := directPacketReceiverFD(&directPacketConn{UDPConn: dst})
	if err != nil {
		t.Fatal(err)
	}
	flags := unix.MSG_DONTWAIT | unix.MSG_PEEK | unix.MSG_TRUNC
	var scratch [1]byte

	if _, _, err := unix.Recvfrom(fd, scratch[:], flags); err != unix.EAGAIN {
		t.Fatalf("Recvfrom peek on an empty socket = %v, want EAGAIN", err)
	}
	if n, err := directPacketReceiverPeekLen(fd, &scratch); n != 0 || err != unix.EAGAIN {
		t.Fatalf("peek on an empty socket = %d, %v, want 0, EAGAIN", n, err)
	}

	for _, size := range []int{0, 1, 1200, 8192, 8193, 65507} {
		payload := bytes.Repeat([]byte{'x'}, size)
		if _, err := src.WriteToUDP(payload, dst.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Fatalf("write %d bytes: %v", size, err)
		}
		wantN, _, wantErr := unix.Recvfrom(fd, scratch[:], flags)
		if wantErr != nil || wantN != size {
			t.Fatalf("Recvfrom peek of %d bytes = %d, %v", size, wantN, wantErr)
		}
		gotN, gotErr := directPacketReceiverPeekLen(fd, &scratch)
		if gotN != wantN || gotErr != wantErr {
			t.Fatalf("peek of %d bytes = %d, %v, want %d, %v", size, gotN, gotErr, wantN, wantErr)
		}
		buf := make([]byte, size+1)
		n, _, err := unix.Recvfrom(fd, buf, unix.MSG_DONTWAIT)
		if err != nil || n != size || !bytes.Equal(buf[:n], payload) {
			t.Fatalf("after two peeks: consumed %d, %v, want the whole %d-byte datagram", n, err, size)
		}
	}
}

func releaseDirectReceiverPending(t *testing.T, entry *directPacketReceiverEntry) {
	t.Helper()
	for _, packet := range entry.pending {
		if packet.Err != nil {
			t.Fatalf("queued packet error = %v", packet.Err)
		}
		packet.Release()
	}
	clear(entry.pending)
	entry.pending = entry.pending[:0]
}
