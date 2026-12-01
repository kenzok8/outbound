//go:build !linux && !unix && !windows

package direct

import (
	"net/netip"
)

// directReadState is unused on platforms without a truncation signal; see
// read_from_linux.go.
type directReadState struct{}

// readFromTruncationAware falls back to Go's plain read on platforms whose
// recv cannot report truncation. The contract cannot be upheld here, and the
// behavior is unchanged from before the truncation-aware paths existed.
func (c *directPacketConn) readFromTruncationAware(p []byte) (int, netip.AddrPort, error) {
	return c.ReadFromUDPAddrPort(p)
}
