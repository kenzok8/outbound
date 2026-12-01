package netproxy

// Deadlines on netproxy conns have two independent properties, and conflating
// them is what produced the current defects:
//
//   - Honoured: arming a deadline makes a blocked call return. This is the
//     net.Conn/net.PacketConn contract; a conn that ignores it is broken, not
//     "different", and there is nothing to declare.
//   - Destructive: an independent expiry timer closes the session or
//     association even when nothing is blocked. That is a semantic variant, so
//     it must be declared in the direction it applies to.
//
// ReadDeadlineBehavior is the read-side mirror of WriteDeadlineBehavior. It
// exists because the same session-wide timer often serves both directions:
// Hysteria2 and TUIC UDP associations arm one timer from SetDeadline, so a
// caller bounding a bare read closes every flow multiplexed on the association.
// Callers that only read still need to know this before arming.
//
// An honoured, destructive deadline is a declared variant. An ignored deadline
// is a bug: report it against the implementation rather than declaring it here.
type ReadDeadlineBehavior interface {
	// ReadDeadlineClosesSession reports whether SetReadDeadline arms an
	// independent timer that closes the session or association on expiry,
	// rather than only failing pending and future reads.
	ReadDeadlineClosesSession() bool
}

// ReadDeadlineClosesSession checks the optional ReadDeadlineBehavior contract.
// It returns false for nil or undeclared connections, which is the ordinary
// (non-destructive) semantics.
func ReadDeadlineClosesSession(conn any) bool {
	behavior, ok := conn.(ReadDeadlineBehavior)
	return ok && behavior.ReadDeadlineClosesSession()
}
