//go:build linux

package direct

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// TestDirectPacketReceiverRecvfromMatchesRecvfrom reads twin datagrams with
// unix.Recvfrom and with the raw consuming read on real sockets of every
// shape the receiver registers, and checks that length, errno and the decoded
// peer address agree: x/sys/unix's Sockaddr is the reference the raw decode
// replaced.
func TestDirectPacketReceiverRecvfromMatchesRecvfrom(t *testing.T) {
	for _, tc := range []struct {
		network string
		ip      net.IP
	}{
		{"udp4", net.IPv4(127, 0, 0, 1)},
		{"udp6", net.IPv6loopback},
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
					t.Fatal(err)
				}
				defer func() { _ = dst.Close() }()
				fd, err := directPacketReceiverFD(&directPacketConn{UDPConn: dst})
				if err != nil {
					t.Fatal(err)
				}
				var name unix.RawSockaddrAny
				var nameLen uint32

				if _, _, err := unix.Recvfrom(fd, make([]byte, 16), unix.MSG_DONTWAIT); err != unix.EAGAIN {
					t.Fatalf("Recvfrom on an empty socket = %v, want EAGAIN", err)
				}
				if n, err := directPacketReceiverRecvfrom(fd, make([]byte, 16), &name, &nameLen); n != 0 || err != unix.EAGAIN {
					t.Fatalf("raw recvfrom on an empty socket = %d, %v, want 0, EAGAIN", n, err)
				}

				for _, size := range []int{0, 1, 1200, 8192, 65507} {
					payload := bytes.Repeat([]byte{'y'}, size)
					// Twin datagrams: the first is read the library way,
					// the second the raw way.
					for range 2 {
						if _, err := src.WriteToUDP(payload, dst.LocalAddr().(*net.UDPAddr)); err != nil {
							t.Fatalf("write %d bytes: %v", size, err)
						}
					}
					wantN, wantSA, wantErr := unix.Recvfrom(fd, make([]byte, size+1), unix.MSG_DONTWAIT)
					if wantErr != nil || wantN != size {
						t.Fatalf("Recvfrom %d bytes = %d, %v", size, wantN, wantErr)
					}
					wantFrom, ok := referenceAddrPort(wantSA)
					if !ok {
						t.Fatalf("Recvfrom reported an address this test cannot decode: %T", wantSA)
					}
					buf := make([]byte, size+1)
					gotN, gotErr := directPacketReceiverRecvfrom(fd, buf, &name, &nameLen)
					if gotErr != nil || gotN != wantN || !bytes.Equal(buf[:gotN], payload) {
						t.Fatalf("raw recvfrom %d bytes = %d, %v, want %d, nil", size, gotN, gotErr, wantN)
					}
					gotFrom, ok := directPacketReceiverAddrPort(&name)
					if !ok || gotFrom != wantFrom {
						t.Fatalf("raw decode = %v, %t, want %v (family %d, namelen %d)", gotFrom, ok, wantFrom, name.Addr.Family, nameLen)
					}
				}
			})
		}
	}

	// An unnamed SOCK_DGRAM socketpair reports no usable peer either way.
	entry, peer, cleanup := newUnixDatagramReceiverEntry(t)
	defer cleanup()
	mustUnixSend(t, peer, []byte("pair"))
	_, wantSA, err := unix.Recvfrom(entry.fd, make([]byte, 16), unix.MSG_DONTWAIT)
	if err != nil {
		t.Fatal(err)
	}
	wantFrom, ok := referenceAddrPort(wantSA)
	if !ok || wantFrom != (netip.AddrPort{}) {
		t.Fatalf("socketpair via Recvfrom = %v, %t (%T), want an empty address", wantFrom, ok, wantSA)
	}
	var name unix.RawSockaddrAny
	var nameLen uint32
	mustUnixSend(t, peer, []byte("pair"))
	if n, err := directPacketReceiverRecvfrom(entry.fd, make([]byte, 16), &name, &nameLen); err != nil || n != 4 {
		t.Fatalf("socketpair via raw recvfrom = %d, %v, want 4, nil", n, err)
	}
	if gotFrom, ok := directPacketReceiverAddrPort(&name); !ok || gotFrom != (netip.AddrPort{}) {
		t.Fatalf("socketpair raw decode = %v, %t (family %d), want an empty address", gotFrom, ok, name.Addr.Family)
	}
}

// referenceAddrPort is the mapping fetch used before it decoded the kernel
// address buffer itself, applied to the library's Sockaddr.
func referenceAddrPort(sockaddr unix.Sockaddr) (netip.AddrPort, bool) {
	switch addr := sockaddr.(type) {
	case *unix.SockaddrInet4:
		return netip.AddrPortFrom(netip.AddrFrom4(addr.Addr), uint16(addr.Port)), true
	case *unix.SockaddrInet6:
		return netip.AddrPortFrom(netip.AddrFrom16(addr.Addr), uint16(addr.Port)), true
	case *unix.SockaddrUnix, nil:
		return netip.AddrPort{}, true
	}
	return netip.AddrPort{}, false
}

// kernelAddrPort builds the buffer the kernel writes for an INET peer: the
// family as a native unsigned short, the port in network byte order, for
// IPv6 the flow label, then the address.
func kernelAddrPort(family uint16, addr []byte, port uint16) unix.RawSockaddrAny {
	var name unix.RawSockaddrAny
	name.Addr.Family = family
	raw := unsafe.Slice((*byte)(unsafe.Pointer(&name)), unix.SizeofSockaddrAny)
	binary.BigEndian.PutUint16(raw[2:4], port)
	addrOff := 4
	if family == unix.AF_INET6 {
		addrOff = 8
	}
	copy(raw[addrOff:], addr)
	return name
}

// TestDirectPacketReceiverAddrPortDecodesKernelLayout pins the raw decode on
// fixed kernel-layout buffers, including the port byte order and the families
// that carry no usable peer, rejects unknown families, and cross-checks
// random INET peers against x/sys/unix's Sockaddr mapping.
func TestDirectPacketReceiverAddrPortDecodesKernelLayout(t *testing.T) {
	v4 := [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 1}
	for _, tc := range []struct {
		name   unix.RawSockaddrAny
		want   netip.AddrPort
		wantOK bool
	}{
		{kernelAddrPort(unix.AF_INET, []byte{1, 2, 3, 4}, 80), netip.MustParseAddrPort("1.2.3.4:80"), true},
		{kernelAddrPort(unix.AF_INET, []byte{255, 255, 255, 255}, 65535), netip.MustParseAddrPort("255.255.255.255:65535"), true},
		{kernelAddrPort(unix.AF_INET, []byte{0, 0, 0, 0}, 0), netip.MustParseAddrPort("0.0.0.0:0"), true},
		{kernelAddrPort(unix.AF_INET6, []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, 1), netip.MustParseAddrPort("[::1]:1"), true},
		{kernelAddrPort(unix.AF_INET6, []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, 443), netip.MustParseAddrPort("[2001:db8::1]:443"), true},
		// A 4-in-6 peer stays a 16-byte address, as it did before.
		{kernelAddrPort(unix.AF_INET6, v4[:], 53), netip.MustParseAddrPort("[::ffff:10.0.0.1]:53"), true},
		{unix.RawSockaddrAny{}, netip.AddrPort{}, true},
		{unix.RawSockaddrAny{Addr: unix.RawSockaddr{Family: unix.AF_UNIX}}, netip.AddrPort{}, true},
		{unix.RawSockaddrAny{Addr: unix.RawSockaddr{Family: unix.AF_NETLINK}}, netip.AddrPort{}, false},
	} {
		got, ok := directPacketReceiverAddrPort(&tc.name)
		if got != tc.want || ok != tc.wantOK {
			t.Fatalf("family %d decode = %v, %t, want %v, %t", tc.name.Addr.Family, got, ok, tc.want, tc.wantOK)
		}
	}

	for range 1000 {
		port := uint16(rand.Uint32())
		var want netip.AddrPort
		var name unix.RawSockaddrAny
		if rand.IntN(2) == 0 {
			addr := [4]byte{byte(rand.Uint32()), byte(rand.Uint32()), byte(rand.Uint32()), byte(rand.Uint32())}
			name = kernelAddrPort(unix.AF_INET, addr[:], port)
			want = netip.AddrPortFrom(netip.AddrFrom4(addr), port)
		} else {
			var addr [16]byte
			for i := range addr {
				addr[i] = byte(rand.Uint32())
			}
			name = kernelAddrPort(unix.AF_INET6, addr[:], port)
			want = netip.AddrPortFrom(netip.AddrFrom16(addr), port)
		}
		if got, ok := directPacketReceiverAddrPort(&name); !ok || got != want {
			t.Fatalf("random family %d decode = %v, %t, want %v", name.Addr.Family, got, ok, want)
		}
	}
}
