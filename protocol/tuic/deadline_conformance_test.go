package tuic

import (
	"testing"

	"github.com/daeuniverse/outbound/netproxy/nettest"
)

// Contract: a read deadline fails the pending read and leaves the association
// alive; only a write deadline may end it (and that is declared).
func TestReadDeadlineConformance(t *testing.T) {
	conn := &quicStreamPacketConn{incomingPackets: NewPackets()}
	probe := nettest.ProbeNetproxyPacketConn(conn)
	t.Logf("honoured=%v deadlineErr=%v alive=%v err=%v",
		probe.Honoured, probe.DeadlineError, probe.Alive, probe.Err)

	if !probe.Honoured {
		t.Fatal("read deadline ignored: a blocked ReadFrom never returned")
	}
	if !probe.DeadlineError {
		t.Fatalf("read deadline surfaced as %v, want a deadline expiry", probe.Err)
	}
	if !probe.Alive {
		t.Fatal("read deadline closed the association; it must only fail the read")
	}
}
