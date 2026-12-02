//go:build linux

package bufio

import (
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// waitQueued blocks until n bytes sit in conn's receive queue, so a read that
// must find them there, and so read full-size windows, does not race their
// arrival. It fails, with what did arrive, if they do not within 5 s.
func waitQueued(t testing.TB, conn *net.TCPConn, n int) {
	t.Helper()
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		var queued int
		if err := raw.Control(func(fd uintptr) { queued, _ = unix.IoctlGetInt(int(fd), unix.TIOCINQ) }); err != nil {
			t.Fatal(err)
		}
		if queued >= n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("only %d of %d bytes reached the receive queue", queued, n)
		}
		time.Sleep(time.Millisecond)
	}
}
