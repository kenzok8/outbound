/*
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Per-packet obfuscation wrapper for net.PacketConn, ported from
 * github.com/apernet/hysteria (extras/obfs/conn.go), AGPL-3.0.
 */

package obfs

import (
	"errors"
	"io"
	"math"
	"net"
	"sync"
	"syscall"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/olicesx/quic-go"
	"golang.org/x/net/ipv4"
)

// udpBufferSize bounds one datagram on the wire: a QUIC packet plus the
// obfuscator's per-packet overhead. QUIC packets are at most 1500 bytes long,
// so 2k should be more than enough.
const udpBufferSize = 2048

var (
	errObfuscate = errors.New("obfs: obfuscator rejected the packet")
	errGSOSize   = errors.New("obfs: unusable UDP GSO segment size")
	// errMalformedOOB rejects ancillary data the kernel's layout cannot
	// explain, rather than guessing how the payload was segmented.
	errMalformedOOB = errors.New("obfs: malformed ancillary data")
)

// obfuscator wraps a per-packet, length-changing cipher.
// Obfuscate / Deobfuscate return the number of bytes written to out, or 0 if
// out is too small or the packet is not valid.
// Overhead is the number of bytes Obfuscate adds to every packet.
type obfuscator interface {
	Obfuscate(in, out []byte) int
	Deobfuscate(in, out []byte) int
	Overhead() int
}

var (
	_ net.PacketConn            = (*obfsPacketConn)(nil)
	_ quic.OOBCapablePacketConn = (*obfsPacketConnOOB)(nil)
)

type obfsPacketConn struct {
	Conn net.PacketConn
	Obfs obfuscator

	readBuf    []byte
	readMutex  sync.Mutex
	writeBuf   []byte
	writeMutex sync.Mutex
}

// udpLikePacketConn is the subset of *net.UDPConn methods that quic-go uses
// for UDP-specific socket configuration (DF/PMTU detection and recv/send
// buffer sizing). A wrapper that exposes them keeps those optimizations.
type udpLikePacketConn interface {
	net.PacketConn
	SyscallConn() (syscall.RawConn, error)
	SetReadBuffer(int) error
	SetWriteBuffer(int) error
}

// obfsPacketConnUDP wraps a UDP-flavored PacketConn that quic-go can only
// use as a basic conn (one syscall per packet), and passes the socket
// configuration methods through to it.
type obfsPacketConnUDP struct {
	*obfsPacketConn
	UDPConn udpLikePacketConn
}

// oobPacketConn is the subset of *net.UDPConn quic-go builds its OOB path on
// (quic.OOBCapablePacketConn): single datagrams with ancillary data.
// netproxy's FakeNetPacketConn satisfies it as well.
type oobPacketConn interface {
	udpLikePacketConn
	ReadMsgUDP(b, oob []byte) (n, oobn, flags int, addr *net.UDPAddr, err error)
	WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (n, oobn int, err error)
}

// batchConn is quic-go's batch reader interface, matched structurally: when
// a conn handed to quic-go has a ReadBatch method, quic-go reads through it
// instead of issuing recvmmsg on the raw fd itself.
type batchConn interface {
	ReadBatch(ms []ipv4.Message, flags int) (int, error)
}

// obfsPacketConnOOB wraps an OOB-capable conn so that quic-go runs its OOB
// path (recvmmsg batches, UDP GSO, ECN) on obfuscated traffic. The conn gets
// this wrapper only when it can be given a batch reader and quic-go can
// address its peer; see batchReaderFor and oobPeerIsAddressable.
//
// ReadBatch is what keeps this correct: quic-go grants the OOB path to any
// quic.OOBCapablePacketConn and reads its batches either through the conn's
// own ReadBatch or by calling recvmmsg on the fd behind SyscallConn. The
// latter never passes through this wrapper, so without ReadBatch every
// received datagram would skip deobfuscation.
type obfsPacketConnOOB struct {
	*obfsPacketConnUDP
	OOB   oobPacketConn
	batch batchConn

	// Guarded by readMutex together with the read buffer.
	wireBufs  [][]byte // wire-sized receive buffers, one per batch slot
	plainBufs [][]byte // the caller's buffers swapped out for wireBufs

	// Guarded by writeMutex.
	writeOOB []byte // control messages of the write in flight
}

// wrapPacketConn enables per-packet obfuscation on a net.PacketConn.
// The obfuscation is transparent to the caller - the n bytes returned by
// ReadFrom and WriteTo are the number of original bytes, not after
// obfuscation/deobfuscation.
func wrapPacketConn(conn net.PacketConn, ob obfuscator) net.PacketConn {
	opc := &obfsPacketConn{
		Conn:     conn,
		Obfs:     ob,
		readBuf:  make([]byte, udpBufferSize),
		writeBuf: make([]byte, udpBufferSize),
	}
	udpConn, ok := conn.(udpLikePacketConn)
	if !ok {
		return opc
	}
	opcUDP := &obfsPacketConnUDP{
		obfsPacketConn: opc,
		UDPConn:        udpConn,
	}
	if oobConn, ok := conn.(oobPacketConn); ok {
		batch := batchReaderFor(oobConn)
		if batch != nil && oobPeerIsAddressable(conn) {
			return &obfsPacketConnOOB{
				obfsPacketConnUDP: opcUDP,
				OOB:               oobConn,
				batch:             batch,
			}
		}
	}
	return opcUDP
}

// batchReaderFor picks the batch reader the OOB wrapper deobfuscates from.
// A conn that reads batches itself (UDP port hopping drains a queue shared
// by its sockets) keeps doing so; any other OOB conn is read through x/net,
// which requires a net.Conn. A conn that is neither cannot be given a batch
// reader, and must not be offered to quic-go as OOB-capable at all: quic-go
// would then recvmmsg on the raw fd behind SyscallConn and skip
// deobfuscation.
func batchReaderFor(conn oobPacketConn) batchConn {
	if bc, ok := conn.(batchConn); ok {
		return bc
	}
	// x/net's batch reader takes a net.Conn, not just a net.PacketConn.
	if pc, ok := conn.(interface {
		net.PacketConn
		net.Conn
	}); ok {
		return ipv4.NewPacketConn(pc)
	}
	return nil
}

// oobPeerIsAddressable reports whether quic-go's OOB path can send to the
// peer the conn reports. That path takes a *net.UDPAddr and nothing else:
// quic-go asserts the type on every send, from its send queue goroutine, so
// any other address type would take the process down. A client dials the
// conn's peer address whenever it has one, so a conn reporting a different
// type - a host name the dialer resolves on each send, a port-hopping range
// given as host names - must stay on a wrapper without RemoteAddr, which
// leaves the client its configured server address on the path that accepts
// it. So must a conn that does not report a peer at all: only the client
// knows what address it would use instead. A conn whose RemoteAddr is nil is
// a listening socket or a socket dialed without connecting; the hysteria2
// dialer wraps the latter in a conn that reports the requested address before
// a client sees it.
// isConsumedDatagramDrop reports whether err is the underlay's typed notice
// that it consumed a datagram the caller's buffer could not hold. Only the
// typed form counts: a bare io.ErrShortBuffer carries no promise that the
// datagram was consumed, and reading on could spin on it.
func isConsumedDatagramDrop(err error) bool {
	var dropped *netproxy.ErrDatagramDropped
	return errors.As(err, &dropped) && errors.Is(dropped.Cause, io.ErrShortBuffer)
}

func oobPeerIsAddressable(conn net.PacketConn) bool {
	peer, ok := conn.(interface{ RemoteAddr() net.Addr })
	if !ok {
		return false
	}
	addr := peer.RemoteAddr()
	_, isUDP := addr.(*net.UDPAddr)
	return addr == nil || isUDP
}

// ReadFrom receives one obfuscated datagram, deobfuscates it into p and
// returns the plaintext length. It is a QUIC underlay read only by quic-go,
// which supplies protocol.MaxPacketBufferSize (1452 bytes) and treats any
// read error as fatal to the whole transport (its listen loop closes on
// error). An oversized datagram must therefore stay an error on neither side
// of this wrapper. On output, a deobfuscated datagram that does not fit p is
// dropped without an error (Deobfuscate returns 0 and the loop reads on)
// rather than reported as netproxy.DatagramDropped: the typed drop is the
// contract of the proxy-level packet conns dae polls, not of this underlay.
// On input, the underlay is such a proxy-level conn (the direct dialer's),
// whose ReadFrom reports a datagram it could not hand out whole as a typed
// drop; that datagram is already consumed, so the loop reads on.
func (c *obfsPacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	for {
		c.readMutex.Lock()
		n, addr, err = c.Conn.ReadFrom(c.readBuf)
		if n <= 0 {
			c.readMutex.Unlock()
			if isConsumedDatagramDrop(err) {
				continue
			}
			return n, addr, err
		}
		n = c.Obfs.Deobfuscate(c.readBuf[:n], p)
		c.readMutex.Unlock()
		if n > 0 || err != nil {
			return n, addr, err
		}
		// Invalid packet, try again
	}
}

func (c *obfsPacketConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	c.writeMutex.Lock()
	wire, err := c.obfuscatePacket(p)
	if err != nil {
		c.writeMutex.Unlock()
		return 0, err
	}
	_, err = c.Conn.WriteTo(wire, addr)
	c.writeMutex.Unlock()
	if err == nil {
		n = len(p)
	}
	return n, err
}

// obfuscatePacket obfuscates p into the shared write buffer and returns the
// wire bytes, valid until the next write.
func (c *obfsPacketConn) obfuscatePacket(p []byte) ([]byte, error) {
	wire := c.writeBuffer(len(p) + c.Obfs.Overhead())
	if n := c.Obfs.Obfuscate(p, wire); n > 0 {
		return wire[:n], nil
	}
	return nil, errObfuscate
}

// writeBuffer returns a scratch slice of length n backed by the shared write
// buffer, growing it when needed.
func (c *obfsPacketConn) writeBuffer(n int) []byte {
	if cap(c.writeBuf) < n {
		c.writeBuf = make([]byte, n)
	}
	return c.writeBuf[:n]
}

func (c *obfsPacketConn) Close() error {
	return c.Conn.Close()
}

func (c *obfsPacketConn) LocalAddr() net.Addr {
	return c.Conn.LocalAddr()
}

func (c *obfsPacketConn) SetDeadline(t time.Time) error {
	return c.Conn.SetDeadline(t)
}

func (c *obfsPacketConn) SetReadDeadline(t time.Time) error {
	return c.Conn.SetReadDeadline(t)
}

func (c *obfsPacketConn) SetWriteDeadline(t time.Time) error {
	return c.Conn.SetWriteDeadline(t)
}

// WriteDeadlineClosesSession implements netproxy.WriteDeadlineBehavior by
// forwarding the declaration of the wrapped conn: SetWriteDeadline is
// delegated to the underlying PacketConn unchanged, so the semantics — and
// the declaration — belong to that conn. obfsPacketConnUDP embeds this type
// and inherits the forward.
func (c *obfsPacketConn) WriteDeadlineClosesSession() bool {
	return netproxy.WriteDeadlineClosesSession(c.Conn)
}

// UDP-specific methods below

func (c *obfsPacketConnUDP) SetReadBuffer(bytes int) error {
	return c.UDPConn.SetReadBuffer(bytes)
}

func (c *obfsPacketConnUDP) SetWriteBuffer(bytes int) error {
	return c.UDPConn.SetWriteBuffer(bytes)
}

func (c *obfsPacketConnUDP) SyscallConn() (syscall.RawConn, error) {
	return c.UDPConn.SyscallConn()
}

// OOB path below

// RemoteAddr exposes the peer address of the wrapped conn: the real server
// behind a fake-address wrapper, or the active hop of a UDP port-hopping conn.
// quic-go sends to the address it learned at dial time, which the client takes
// from the conn when it has one and otherwise from its configured server
// address, and the OOB path requires a *net.UDPAddr: a conn whose peer is one
// is on this wrapper precisely so that quic-go gets it instead of a
// port-hopping range. The other wrappers do not expose a peer and leave the
// configured address as quic-go's peer, as before.
func (c *obfsPacketConnOOB) RemoteAddr() net.Addr {
	if conn, ok := c.Conn.(interface{ RemoteAddr() net.Addr }); ok {
		return conn.RemoteAddr()
	}
	return nil
}

// ReadBatch receives one batch of datagrams and deobfuscates each in place of
// the caller's buffers.
//
// Wire datagrams land in private buffers: quic-go sizes its packet buffers
// for QUIC packets and has no room for the obfuscator's overhead, so reading
// straight into them would truncate every packet the overhead pushes past
// their end. Each datagram is then deobfuscated into the caller's buffer,
// which is handed back with N set to the plaintext length. A datagram too
// short for the obfuscator's overhead keeps its slot and returns with
// N == 0, which quic-go drops unread; anything longer is passed on for the
// QUIC layer to authenticate, as on the basic path.
func (c *obfsPacketConnOOB) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	c.readMutex.Lock()
	defer c.readMutex.Unlock()

	plainBufs := c.stageWireBuffers(ms)
	n, err := c.batch.ReadBatch(ms, flags)
	for i := range ms {
		if i < n && plainBufs[i] != nil {
			ms[i].N = c.Obfs.Deobfuscate(ms[i].Buffers[0][:ms[i].N], plainBufs[i])
		}
		if plainBufs[i] != nil {
			ms[i].Buffers[0] = plainBufs[i]
		}
	}
	return n, err
}

// stageWireBuffers points every message's buffer at a wire-sized scratch
// buffer and returns the buffers it replaced, in order. A message without a
// buffer is left alone and gets a nil entry.
func (c *obfsPacketConnOOB) stageWireBuffers(ms []ipv4.Message) [][]byte {
	if len(c.wireBufs) < len(ms) {
		wireBufs := make([][]byte, len(ms))
		copy(wireBufs, c.wireBufs)
		for i := len(c.wireBufs); i < len(wireBufs); i++ {
			wireBufs[i] = make([]byte, udpBufferSize)
		}
		c.wireBufs = wireBufs
		c.plainBufs = make([][]byte, len(ms))
	}
	plainBufs := c.plainBufs[:len(ms)]
	for i := range ms {
		if len(ms[i].Buffers) == 0 {
			plainBufs[i] = nil
			continue
		}
		plainBufs[i] = ms[i].Buffers[0]
		ms[i].Buffers[0] = c.wireBufs[i]
	}
	return plainBufs
}

// ReadMsgUDP completes quic.OOBCapablePacketConn. quic-go reads through
// ReadBatch, but any other caller of the OOB interface must see
// deobfuscated datagrams too.
func (c *obfsPacketConnOOB) ReadMsgUDP(b, oob []byte) (n, oobn, flags int, addr *net.UDPAddr, err error) {
	for {
		c.readMutex.Lock()
		n, oobn, flags, addr, err = c.OOB.ReadMsgUDP(c.readBuf, oob)
		if n <= 0 {
			c.readMutex.Unlock()
			return 0, oobn, flags, addr, err
		}
		n = c.Obfs.Deobfuscate(c.readBuf[:n], b)
		c.readMutex.Unlock()
		if n > 0 || err != nil {
			return n, oobn, flags, addr, err
		}
		// Invalid datagram, try again
	}
}

// WriteMsgUDP obfuscates b and sends it with the caller's ancillary data.
//
// A UDP GSO request (a UDP_SEGMENT control message) carries several QUIC
// packets as segments of one size, so each segment is obfuscated separately —
// every packet gets its own salt — and the segment size grows by the
// obfuscator's overhead, which keeps the kernel's splitting aligned. The
// control message is rewritten in a private copy. n counts the bytes of b,
// not the wire bytes.
func (c *obfsPacketConnOOB) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (n, oobn int, err error) {
	c.writeMutex.Lock()
	defer c.writeMutex.Unlock()

	var wire []byte
	segSize, segmented, err := udpSegmentSize(oob)
	if err != nil {
		return 0, 0, err
	}
	if segmented {
		// A zero size is rejected rather than treated as "no segmentation":
		// the kernel refuses it too, and dividing by it would panic.
		if segSize <= 0 || segSize > math.MaxUint16-c.Obfs.Overhead() {
			return 0, 0, errGSOSize
		}
		if wire, err = c.obfuscateSegments(b, segSize); err != nil {
			return 0, 0, err
		}
		if oob, err = c.withUDPSegmentSize(oob, uint16(segSize+c.Obfs.Overhead())); err != nil {
			return 0, 0, err
		}
	} else if wire, err = c.obfuscatePacket(b); err != nil {
		return 0, 0, err
	}
	n, oobn, err = c.OOB.WriteMsgUDP(wire, oob, addr)
	if err != nil {
		return n, oobn, err
	}
	return len(b), oobn, nil
}

// obfuscateSegments obfuscates b as a GSO batch of segSize-sized segments
// into the shared write buffer, laid out as segments of segSize plus the
// obfuscator's overhead.
func (c *obfsPacketConnOOB) obfuscateSegments(b []byte, segSize int) ([]byte, error) {
	overhead := c.Obfs.Overhead()
	segments := (len(b) + segSize - 1) / segSize
	wire := c.writeBuffer(len(b) + segments*overhead)
	src, dst := 0, 0
	for src < len(b) {
		end := min(src+segSize, len(b))
		n := c.Obfs.Obfuscate(b[src:end], wire[dst:])
		if n != end-src+overhead {
			return nil, errObfuscate
		}
		src, dst = end, dst+n
	}
	return wire[:dst], nil
}

// withUDPSegmentSize returns a copy of oob whose UDP_SEGMENT control message
// carries size. The copy is owned by the conn and valid until the next write.
func (c *obfsPacketConnOOB) withUDPSegmentSize(oob []byte, size uint16) ([]byte, error) {
	c.writeOOB = append(c.writeOOB[:0], oob...)
	if err := setUDPSegmentSize(c.writeOOB, size); err != nil {
		return nil, err
	}
	return c.writeOOB, nil
}
