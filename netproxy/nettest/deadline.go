// Package nettest provides behavioural conformance checks for the deadlines of
// outbound conns. Declarations describe intent; these probes measure what a
// conn actually does, so a declaration that drifts from behaviour is caught.
package nettest

import (
	"errors"
	"net"
	"os"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
)

// ReadDeadlineProbe is the observable outcome of arming a past read deadline.
type ReadDeadlineProbe struct {
	// Honoured reports that the blocked read returned within probeTimeout.
	// False means the deadline is ignored, which violates the net.Conn and
	// net.PacketConn contract rather than being a tolerated variant.
	Honoured bool
	// DeadlineError reports that the read failed with a deadline expiry
	// rather than an unrelated close, so a caller can tell "slow" from "gone".
	DeadlineError bool
	// Alive reports that a second read after the expiry still behaves like a
	// live conn (another deadline error) instead of reporting closure. This is
	// the non-destructiveness axis: expiring a read deadline must fail the
	// read, not end the session.
	Alive bool
	// Err is the first read error, for reporting.
	Err error
}

const probeTimeout = 2 * time.Second

// ProbeNetPacketConn probes a conn shaped like net.PacketConn: the shape
// quic-go drives and the shape udpHopPacketConn exposes.
func ProbeNetPacketConn(conn net.PacketConn) ReadDeadlineProbe {
	return probe(conn.SetReadDeadline, conn.Close, func(p []byte) (int, error) {
		n, _, err := conn.ReadFrom(p)
		return n, err
	})
}

// ProbeNetproxyPacketConn probes a conn in the repository's own netproxy shape,
// the shape dae's UDP endpoints and the Hysteria2/TUIC associations expose.
func ProbeNetproxyPacketConn(conn netproxy.PacketConn) ReadDeadlineProbe {
	return probe(conn.SetReadDeadline, conn.Close, func(p []byte) (int, error) {
		n, _, err := conn.ReadFrom(p)
		return n, err
	})
}

func probe(
	setReadDeadline func(time.Time) error,
	closeFn func() error,
	readFrom func([]byte) (int, error),
) ReadDeadlineProbe {
	var p ReadDeadlineProbe
	past := time.Unix(1, 0)

	if err := setReadDeadline(past); err != nil {
		p.Err = err
		return p
	}
	err, ok := readWithinDeadline(readFrom)
	p.Honoured = ok
	if !ok {
		_ = closeFn()
		return p
	}
	p.Err = err
	p.DeadlineError = isDeadline(err)
	if !p.DeadlineError {
		return p
	}

	// The session must survive its own read deadline. Re-arm and read again:
	// a live conn keeps reporting expiry, a destroyed one reports closure.
	if err := setReadDeadline(past); err != nil {
		return p
	}
	err, ok = readWithinDeadline(readFrom)
	p.Alive = ok && isDeadline(err)
	return p
}

func readWithinDeadline(readFrom func([]byte) (int, error)) (error, bool) {
	done := make(chan error, 1)
	go func() {
		_, err := readFrom(make([]byte, 2048))
		done <- err
	}()
	select {
	case err := <-done:
		return err, true
	case <-time.After(probeTimeout):
		return nil, false
	}
}

func isDeadline(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
