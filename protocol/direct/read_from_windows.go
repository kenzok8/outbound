//go:build windows

package direct

import (
	"errors"
	"io"
	"net/netip"

	"github.com/daeuniverse/outbound/netproxy"
	"golang.org/x/sys/windows"
)

// directReadState is unused on Windows; see read_from_linux.go.
type directReadState struct{}

// readFromTruncationAware receives with ReadMsgUDP (WSARecvMsg) and reports a
// truncated datagram as the typed datagram drop. Winsock signals a datagram
// larger than the buffer either through the MSG_TRUNC result flag or through
// WSAEMSGSIZE, and both consume the datagram.
func (c *directPacketConn) readFromTruncationAware(p []byte) (int, netip.AddrPort, error) {
	n, _, flags, addr, err := c.UDPConn.ReadMsgUDP(p, nil)
	if err != nil && !errors.Is(err, windows.WSAEMSGSIZE) {
		return 0, addr.AddrPort(), err
	}
	if err != nil || flags&windows.MSG_TRUNC != 0 {
		return 0, addr.AddrPort(), netproxy.DatagramDropped(io.ErrShortBuffer)
	}
	return n, addr.AddrPort(), nil
}
