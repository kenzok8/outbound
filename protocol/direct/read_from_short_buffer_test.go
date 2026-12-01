package direct

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
)

// patternPayload returns a deterministic non-zero payload.
func patternPayload(size int) []byte {
	payload := make([]byte, size)
	for i := range payload {
		payload[i] = byte(i*7 + 3)
	}
	return payload
}

// assertDatagramDrop checks the typed contract: io.ErrShortBuffer is the
// cause and the error classifies as a datagram drop.
func assertDatagramDrop(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("errors.Is(err, io.ErrShortBuffer) = false for %T: %v", err, err)
	}
	var dropped *netproxy.ErrDatagramDropped
	if !errors.As(err, &dropped) {
		t.Fatalf("errors.As(err, *netproxy.ErrDatagramDropped) = false for %T: %v", err, err)
	}
}

// udpPair binds a server socket on ip and a client connected to it.
func udpPair(t *testing.T, ip string) (srv, cli *net.UDPConn) {
	t.Helper()
	srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(ip)})
	if err != nil {
		t.Fatalf("ListenUDP(%s): %v", ip, err)
	}
	cli, err = net.DialUDP("udp", nil, srv.LocalAddr().(*net.UDPAddr))
	if err != nil {
		_ = srv.Close()
		t.Fatalf("DialUDP(%s): %v", ip, err)
	}
	t.Cleanup(func() {
		_ = cli.Close()
		_ = srv.Close()
	})
	// Some sandboxes drop the first datagram on a fresh loopback pair (this
	// has been observed with Go's own read, 8/8 fresh pairs); warm the pair
	// up so the test's own first datagram is delivered.
	_, _ = cli.Write([]byte("warmup"))
	_ = srv.SetReadDeadline(time.Now().Add(time.Second))
	_, _, _ = srv.ReadFromUDPAddrPort(make([]byte, 1))
	_ = srv.SetReadDeadline(time.Time{})
	return srv, cli
}

// loopbackCarriesDatagram reports whether this environment's loopback
// delivers a datagram of the given size at all (some sandboxes silently
// blackhole loopback datagrams above ~1472 bytes regardless of the lo MTU).
func loopbackCarriesDatagram(srv, cli *net.UDPConn, size int) bool {
	if _, err := cli.Write(make([]byte, size)); err != nil {
		return false
	}
	_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	defer func() { _ = srv.SetReadDeadline(time.Time{}) }()
	buf := make([]byte, 65536)
	n, _, err := srv.ReadFromUDPAddrPort(buf)
	return err == nil && n == size
}

// TestDirectPacketConnReadFromOversizedDatagramIsDroppedNotTruncated locks
// the polling contract on real sockets for both address families: a datagram
// that does not fit the caller's buffer is consumed and reported as a typed
// datagram drop, never delivered truncated, and the following datagram stays
// deliverable with the right source address.
func TestDirectPacketConnReadFromOversizedDatagramIsDroppedNotTruncated(t *testing.T) {
	cases := []struct {
		name        string
		payloadSize int
		bufSize     int
	}{
		{"2KiB buffer / 4096B datagram", 4096, 2048},
		{"1.5KiB buffer / 4096B datagram", 4096, 1536},
		{"2KiB buffer / 2049B datagram (one over)", 2049, 2048},
		{"2KiB buffer / 65000B datagram", 65000, 2048},
		{"2KiB buffer / 2048B datagram (exact fit)", 2048, 2048},
		{"64B buffer / 64B datagram (exact fit)", 64, 64},
		{"2KiB buffer / 1200B datagram", 1200, 2048},
		{"4096B buffer / 4096B datagram (exact fit)", 4096, 4096},
		{"65536B buffer / 4096B datagram", 4096, 65536},
	}
	for _, family := range []struct{ name, ip string }{{"IPv4", "127.0.0.1"}, {"IPv6", "::1"}} {
		t.Run(family.name, func(t *testing.T) {
			srv, cli := udpPair(t, family.ip)
			if !loopbackCarriesDatagram(srv, cli, 4096) {
				t.Skip("loopback does not deliver 4096-byte datagrams here (needs a netns with lo MTU 65536, e.g. unshare -n)")
			}
			conn := &directPacketConn{UDPConn: srv, FullCone: true}
			peer := cli.LocalAddr().(*net.UDPAddr).AddrPort()
			next := []byte("next datagram")

			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					payload := patternPayload(tc.payloadSize)
					if err := srv.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
						t.Fatalf("SetReadDeadline: %v", err)
					}
					if _, err := cli.Write(payload); err != nil {
						t.Fatalf("Write: %v", err)
					}

					buf := make([]byte, tc.bufSize)
					n, from, err := conn.ReadFrom(buf)
					if tc.payloadSize > tc.bufSize {
						// (a) short buffer: typed drop, nothing reported.
						assertDatagramDrop(t, err)
						if n != 0 {
							t.Fatalf("n = %d on drop, want 0", n)
						}
					} else {
						// (c) large enough buffer: the full payload byte for byte.
						if err != nil {
							t.Fatalf("ReadFrom error = %v, want nil", err)
						}
						if n != len(payload) || !bytes.Equal(buf[:n], payload) {
							t.Fatalf("ReadFrom n = %d, payload equal = %v", n, bytes.Equal(buf[:n], payload))
						}
					}
					if from != peer {
						t.Fatalf("from = %v, want %v", from, peer)
					}

					// (b) The oversized datagram was consumed: the next one
					// is deliverable with the right source address.
					if _, err := cli.Write(next); err != nil {
						t.Fatalf("Write next: %v", err)
					}
					big := make([]byte, 65536)
					n, from, err = conn.ReadFrom(big)
					if err != nil {
						t.Fatalf("second ReadFrom error = %v, want nil", err)
					}
					if string(big[:n]) != string(next) || from != peer {
						t.Fatalf("second ReadFrom = (%q, %v), want (%q, %v)", big[:n], from, next, peer)
					}
				})
			}
		})
	}
}

// TestDirectPacketConnReadFromZeroBufferDropsDatagram pins the degenerate
// caller buffer: the datagram is still consumed and reported, not lost.
func TestDirectPacketConnReadFromZeroBufferDropsDatagram(t *testing.T) {
	srv, cli := udpPair(t, "127.0.0.1")
	conn := &directPacketConn{UDPConn: srv, FullCone: true}
	if err := srv.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	if _, err := cli.Write([]byte("x")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	_, _, err := conn.ReadFrom(nil)
	assertDatagramDrop(t, err)

	if _, err := cli.Write([]byte("y")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	buf := make([]byte, 16)
	n, _, err := conn.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "y" {
		t.Fatalf(`ReadFrom after zero-buffer drop = (%q, %v), want ("y", nil)`, buf[:n], err)
	}
}

// TestDirectPacketConnReadFromBlocksUntilDatagram covers the EAGAIN hand-off
// to RawConn.Read: an empty socket blocks until a datagram arrives.
func TestDirectPacketConnReadFromBlocksUntilDatagram(t *testing.T) {
	srv, cli := udpPair(t, "127.0.0.1")
	conn := &directPacketConn{UDPConn: srv, FullCone: true}
	type result struct {
		n   int
		err error
	}
	resCh := make(chan result, 1)
	go func() {
		buf := make([]byte, 64)
		n, _, err := conn.ReadFrom(buf)
		if err == nil && string(buf[:n]) != "late" {
			err = errors.New("payload mismatch")
		}
		resCh <- result{n, err}
	}()
	select {
	case r := <-resCh:
		t.Fatalf("ReadFrom returned before any datagram: %+v", r)
	case <-time.After(150 * time.Millisecond):
	}
	if _, err := cli.Write([]byte("late")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	select {
	case r := <-resCh:
		if r.err != nil || r.n != 4 {
			t.Fatalf("ReadFrom = (%d, %v), want (4, nil)", r.n, r.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ReadFrom did not wake up for the datagram")
	}
}

// TestDirectPacketConnReadFromCloseAndDeadlineSemantics keeps the error
// contract dae relies on: Close surfaces net.ErrClosed and a read deadline
// surfaces os.ErrDeadlineExceeded as a net.Error timeout, in Go's own "read"
// error shape.
func TestDirectPacketConnReadFromCloseAndDeadlineSemantics(t *testing.T) {
	srv, cli := udpPair(t, "127.0.0.1")
	conn := &directPacketConn{UDPConn: srv, FullCone: true}

	if err := srv.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	_, _, err := conn.ReadFrom(make([]byte, 64))
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("deadline error = %v, want os.ErrDeadlineExceeded", err)
	}
	var nerr net.Error
	if !errors.As(err, &nerr) || !nerr.Timeout() {
		t.Fatalf("deadline error %T does not report Timeout(): %v", err, err)
	}
	if !strings.HasPrefix(err.Error(), "read udp ") {
		t.Fatalf("deadline error text = %q, want Go's read shape", err.Error())
	}
	if err := srv.SetReadDeadline(time.Time{}); err != nil {
		t.Fatalf("clear deadline: %v", err)
	}

	errCh := make(chan error, 1)
	go func() {
		_, _, err := conn.ReadFrom(make([]byte, 64))
		errCh <- err
	}()
	time.Sleep(100 * time.Millisecond)
	_ = cli.Close()
	_ = srv.Close()
	select {
	case err := <-errCh:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("close error = %v, want net.ErrClosed", err)
		}
		if !strings.HasPrefix(err.Error(), "read udp ") {
			t.Fatalf("close error text = %q, want Go's read shape", err.Error())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not unblock ReadFrom")
	}
}

// TestDirectPacketConnReadFromAddrMatchesGoRead pins address parity with
// ReadFromUDPAddrPort on a dual-stack socket: an IPv4 peer keeps its
// IPv4-mapped form, an IPv6 peer keeps its own form.
func TestDirectPacketConnReadFromAddrMatchesGoRead(t *testing.T) {
	srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv6unspecified})
	if err != nil {
		t.Skipf("dual-stack UDP unavailable: %v", err)
	}
	defer func() { _ = srv.Close() }()
	conn := &directPacketConn{UDPConn: srv, FullCone: true}

	clients := []struct {
		name string
		ip   net.IP
	}{
		{"IPv4 peer on [::] socket", net.IPv4(127, 0, 0, 1)},
		{"IPv6 peer on [::] socket", net.IPv6loopback},
	}
	for _, c := range clients {
		t.Run(c.name, func(t *testing.T) {
			cli, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: c.ip, Port: srv.LocalAddr().(*net.UDPAddr).Port})
			if err != nil {
				t.Fatalf("DialUDP: %v", err)
			}
			defer func() { _ = cli.Close() }()

			// One datagram through Go's own read, one through the conn. If
			// Go's own read cannot see the datagram, the environment does not
			// deliver to a dual-stack wildcard socket (some sandboxes); that
			// is not a property of the conn under test.
			var want netip.AddrPort
			if _, err := cli.Write([]byte("go")); err != nil {
				t.Fatalf("Write: %v", err)
			}
			_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
			_, want, err = srv.ReadFromUDPAddrPort(make([]byte, 64))
			_ = srv.SetReadDeadline(time.Time{})
			if err != nil {
				t.Skipf("loopback does not deliver to a [::] socket here (needs a fresh netns, e.g. unshare -n): %v", err)
			}
			_ = srv.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := cli.Write([]byte("raw")); err != nil {
				t.Fatalf("Write: %v", err)
			}
			_, got, err := conn.ReadFrom(make([]byte, 64))
			if err != nil {
				t.Fatalf("ReadFrom: %v", err)
			}
			if got != want {
				t.Fatalf("source = %v, want ReadFromUDPAddrPort's %v", got, want)
			}
			if got == (netip.AddrPort{}) {
				t.Fatal("source address was not reported")
			}
		})
	}
}

// TestDirectPacketConnReadReportsDropInBothConeModes covers the Read entry
// point on a connected (non-FullCone) and an unconnected (FullCone) socket.
func TestDirectPacketConnReadReportsDropInBothConeModes(t *testing.T) {
	for _, fullCone := range []bool{true, false} {
		name := "non-FullCone (connected)"
		if fullCone {
			name = "FullCone"
		}
		t.Run(name, func(t *testing.T) {
			listener, cli := udpPair(t, "127.0.0.1")
			var conn *directPacketConn
			if fullCone {
				conn = &directPacketConn{UDPConn: listener, FullCone: true}
			} else {
				// The client side is a connected socket whose peer is the
				// listener; read from the client and write from the listener.
				conn = &directPacketConn{UDPConn: cli, FullCone: false}
			}
			sock := conn.UDPConn
			peer, dst := cli, listener.LocalAddr().(*net.UDPAddr)
			if !fullCone {
				peer, dst = listener, cli.LocalAddr().(*net.UDPAddr)
			}
			// The FullCone writer is the connected client (plain Write); the
			// non-FullCone writer is the unconnected listener (WriteToUDP).
			writeFromPeer := func(b []byte) error {
				if fullCone {
					_, err := peer.Write(b)
					return err
				}
				_, err := peer.WriteToUDP(b, dst)
				return err
			}
			if err := writeFromPeer(make([]byte, 4096)); err != nil {
				t.Fatalf("probe Write: %v", err)
			}
			_ = sock.SetReadDeadline(time.Now().Add(2 * time.Second))
			_, _, probeErr := sock.ReadFromUDPAddrPort(make([]byte, 65536))
			_ = sock.SetReadDeadline(time.Time{})
			if probeErr != nil {
				t.Skip("loopback does not deliver 4096-byte datagrams here (needs a netns with lo MTU 65536, e.g. unshare -n)")
			}
			if err := sock.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatalf("SetReadDeadline: %v", err)
			}
			if err := writeFromPeer(make([]byte, 4096)); err != nil {
				t.Fatalf("Write: %v", err)
			}
			_, err := conn.Read(make([]byte, 2048))
			assertDatagramDrop(t, err)
			if err := writeFromPeer([]byte("ok")); err != nil {
				t.Fatalf("Write: %v", err)
			}
			buf := make([]byte, 64)
			n, err := conn.Read(buf)
			if err != nil || string(buf[:n]) != "ok" {
				t.Fatalf(`Read after drop = (%q, %v), want ("ok", nil)`, buf[:n], err)
			}
		})
	}
}
