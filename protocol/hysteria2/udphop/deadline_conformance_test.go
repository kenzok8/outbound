package udphop

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/netproxy/nettest"
)

// Contract: arming a read deadline must make a blocked read return a deadline
// error, and must not destroy the transport or its hop schedule.
func TestReadDeadlineConformance(t *testing.T) {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	conn, err := NewUDPHopPacketConnContext(context.Background(),
		&UDPHopAddr{IP: net.IPv4(127, 0, 0, 1), Ports: []uint16{5000, 5001}},
		time.Hour,
		func(context.Context, net.Addr) (net.PacketConn, error) { return socket, nil })
	if err != nil {
		t.Fatalf("NewUDPHopPacketConnContext: %v", err)
	}
	defer conn.Close()

	probe := nettest.ProbeNetPacketConn(conn)
	t.Logf("honoured=%v deadlineErr=%v alive=%v err=%v",
		probe.Honoured, probe.DeadlineError, probe.Alive, probe.Err)

	if !probe.Honoured {
		t.Fatal("read deadline ignored: a blocked ReadFrom never returned")
	}
	if !probe.DeadlineError {
		t.Fatalf("read deadline surfaced as %v, want a deadline expiry", probe.Err)
	}
	if !probe.Alive {
		t.Fatal("read deadline destroyed the transport; it must only fail the read")
	}
}
