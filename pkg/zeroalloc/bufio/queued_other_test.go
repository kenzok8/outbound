//go:build unix && !linux

package bufio

import (
	"net"
	"testing"
	"time"
)

// waitQueued has no portable queue query: give the bytes time to land.
func waitQueued(t testing.TB, conn *net.TCPConn, n int) {
	time.Sleep(50 * time.Millisecond)
}
