//go:build unix && !linux

package direct

import (
	"io"
	"net/netip"
	"syscall"

	"github.com/daeuniverse/outbound/netproxy"
)

// directReadState is unused off Linux; see read_from_linux.go.
type directReadState struct{}

// readFromTruncationAware receives with ReadMsgUDP so the kernel's MSG_TRUNC
// result flag is visible, and reports a truncated datagram as the typed
// datagram drop. Go's plain ReadFromUDPAddrPort discards that flag.
func (c *directPacketConn) readFromTruncationAware(p []byte) (int, netip.AddrPort, error) {
	n, _, flags, addr, err := c.UDPConn.ReadMsgUDP(p, nil)
	if err != nil {
		return n, addr.AddrPort(), err
	}
	if flags&syscall.MSG_TRUNC != 0 {
		return 0, addr.AddrPort(), netproxy.DatagramDropped(io.ErrShortBuffer)
	}
	return n, addr.AddrPort(), nil
}
