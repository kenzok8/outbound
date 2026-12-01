package client

import (
	"testing"

	"github.com/daeuniverse/outbound/netproxy/nettest"
	"github.com/daeuniverse/outbound/protocol/hysteria2/internal/frag"
	"github.com/daeuniverse/outbound/protocol/hysteria2/internal/protocol"
)

// Contract: a read deadline fails the pending read and leaves the session
// alive. Only a write deadline may end it, and that is declared separately by
// WriteDeadlineClosesSession.
func TestReadDeadlineConformance(t *testing.T) {
	conn := &udpConn{
		D:         &frag.Defragger{},
		ReceiveCh: make(chan *protocol.UDPMessage, 1),
		CloseFunc: func() {},
	}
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
		t.Fatal("read deadline destroyed the session; it must only fail the read")
	}
}
