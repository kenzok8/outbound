//go:build linux

package direct

import (
	"fmt"
	"net"
	"net/netip"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// TestAddrPortNamesScopedPeerLikeGo pins the zone of a link-local peer: the
// interface name, as ReadFromUDPAddrPort reports it, and the scope id as a
// number when no interface has it.
func TestAddrPortNamesScopedPeerLikeGo(t *testing.T) {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skipf("no loopback interface to name: %v", err)
	}
	for _, tc := range []struct {
		scope uint32
		zone  string
	}{
		{scope: uint32(lo.Index), zone: lo.Name},
		{scope: 0x7fffffff, zone: "2147483647"},
	} {
		st := &rawReadState{}
		sa6 := (*unix.RawSockaddrInet6)(unsafe.Pointer(&st.sa))
		sa6.Family = unix.AF_INET6
		sa6.Addr = [16]byte{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
		sa6.Scope_id = tc.scope
		portBytes := (*[2]byte)(unsafe.Pointer(&sa6.Port))
		portBytes[0], portBytes[1] = 0x12, 0x34 // network byte order, as the kernel writes it
		want := netip.MustParseAddrPort(fmt.Sprintf("[fe80::1%%%s]:4660", tc.zone))
		if got := st.addrPort(); got != want {
			t.Fatalf("addrPort() = %v, want %v", got, want)
		}
	}
}
