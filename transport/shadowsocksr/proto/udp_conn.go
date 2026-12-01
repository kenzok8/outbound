package proto

import (
	"fmt"
	"io"
	"net/netip"
	"sync"

	"github.com/daeuniverse/outbound/ciphers"
	"github.com/daeuniverse/outbound/common"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/pool/bytes"
	"github.com/daeuniverse/outbound/protocol/infra/socks"
	"github.com/daeuniverse/outbound/protocol/shadowsocks_stream"
)

type PacketConn struct {
	netproxy.PacketConn
	Protocol  IProtocol
	tgt       string
	writeMu   sync.Mutex
	addrCache common.LastStringValue[socks.Addr]
}

var parseSocksAddr = socks.ParseAddr

func NewPacketConn(c netproxy.PacketConn, proto IProtocol, tgt string) (*PacketConn, error) {
	return &PacketConn{
		PacketConn: c,
		Protocol:   proto,
		tgt:        tgt,
	}, nil
}

// WriteDeadlineClosesSession implements netproxy.WriteDeadlineBehavior by
// forwarding the declaration of the wrapped transport: SetWriteDeadline is
// delegated to the underlying PacketConn unchanged, so the semantics — and
// the declaration — belong to that transport, not to this wrapper.
// Production wraps shadowsocks_stream.DialUdpTransport here, whose own
// forward would otherwise be erased by this outer layer.
// ReadDeadlineClosesSession implements netproxy.ReadDeadlineBehavior by
// delegating to the wrapped conn, mirroring WriteDeadlineClosesSession.
func (c *PacketConn) ReadDeadlineClosesSession() bool {
	return netproxy.ReadDeadlineClosesSession(c.PacketConn)
}

func (c *PacketConn) WriteDeadlineClosesSession() bool {
	return netproxy.WriteDeadlineClosesSession(c.PacketConn)
}

func (c *PacketConn) InnerCipher() *ciphers.StreamCipher {
	switch innerConn := c.PacketConn.(type) {
	case *shadowsocks_stream.UdpConn:
		return innerConn.Cipher()
	default:
		return nil
	}
}

func (c *PacketConn) Read(b []byte) (n int, err error) {
	n, _, err = c.ReadFrom(b)
	return n, err
}

func (c *PacketConn) Write(b []byte) (n int, err error) {
	return c.WriteTo(b, c.tgt)
}

func (c *PacketConn) ReadFrom(b []byte) (n int, from netip.AddrPort, err error) {
	n, err = c.PacketConn.Read(b)
	if err != nil {
		return n, netip.AddrPort{}, err
	}
	decoded, err := c.Protocol.DecodePkt(b[:n])
	if err != nil {
		return n, netip.AddrPort{}, err
	}
	defer decoded.Put()

	addr := socks.SplitAddr(decoded.Bytes())
	if addr == nil {
		return 0, netip.AddrPort{}, fmt.Errorf("no addr present")
	}

	from, ok := addr.AddrPort()
	if !ok {
		var err error
		from, err = netip.ParseAddrPort(addr.String())
		if err != nil {
			return 0, netip.AddrPort{}, fmt.Errorf("bad addr: %w", err)
		}
	}

	// The underlay's Read already reports a short caller buffer as the typed
	// datagram drop, and every decoder emits at most its input length, so this
	// is a local guard: the final copy must never hand back a cut payload.
	payload := decoded.Bytes()[len(addr):]
	if len(payload) > len(b) {
		return 0, from, netproxy.DatagramDropped(io.ErrShortBuffer)
	}
	n = copy(b, payload)
	return n, from, nil
}

func (c *PacketConn) WriteTo(b []byte, to string) (n int, err error) {
	addr, err := c.targetAddr(to)
	if err != nil {
		return 0, err
	}

	// Lock to protect concurrent writes.
	// Critical section is minimized to only protect the shared buffer and write operation.
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	pb := pool.Get(len(addr) + len(b))
	defer pool.Put(pb)

	copy(pb, addr)
	copy(pb[len(addr):], b)
	buf := bytes.NewBuffer(pb)
	if err = c.Protocol.EncodePkt(buf); err != nil {
		return 0, err
	}
	if _, err = c.PacketConn.Write(buf.Bytes()); err != nil {
		return 0, err
	}

	return len(b), nil
}

// WriteBatch implements netproxy.PacketBatchWriter: encode every datagram
// through the SSR protocol encoder (each packet gets its own obfs/auth
// envelope, so encoding stays per item) and hand the sealed batch to the
// wrapped transport's batched writer, or send the items sequentially when it
// has none. Addresses are resolved and packets encoded before the first
// send, so a failure reports n == 0. Without this forward the
// embedded-interface wrapper would hide the capability its inner conn
// exposes — the same erasure the WriteDeadlineClosesSession forward above
// guards against.
func (c *PacketConn) WriteBatch(items []netproxy.BatchItem) (int, error) {
	addrs := make([]socks.Addr, len(items))
	for i, item := range items {
		addr, err := c.targetAddr(item.Addr)
		if err != nil {
			return 0, err
		}
		addrs[i] = addr
	}

	c.writeMu.Lock()
	encoded := make([]pool.PB, len(items))
	for i, item := range items {
		pb := pool.Get(len(addrs[i]) + len(item.Data))
		copy(pb, addrs[i])
		copy(pb[len(addrs[i]):], item.Data)
		buf := bytes.NewBuffer(pb)
		if err := c.Protocol.EncodePkt(buf); err != nil {
			pool.Put(pb)
			for _, prev := range encoded[:i] {
				pool.Put(prev)
			}
			c.writeMu.Unlock()
			return 0, err
		}
		// EncodePkt may grow the buffer; own whatever it returned. pool.Put
		// ignores caps it does not manage, so releasing a grown slice is safe.
		encoded[i] = buf.Bytes()
	}
	c.writeMu.Unlock()

	if bw, ok := c.PacketConn.(netproxy.PacketBatchWriter); ok {
		defer func() {
			for _, pkt := range encoded {
				pool.Put(pkt)
			}
		}()
		enc := make([]netproxy.BatchItem, len(items))
		for i, pkt := range encoded {
			enc[i] = netproxy.BatchItem{Data: pkt}
		}
		return bw.WriteBatch(enc)
	}
	sent := 0
	for i := range items {
		_, err := c.PacketConn.Write(encoded[i])
		pool.Put(encoded[i])
		encoded[i] = nil
		if err != nil {
			return sent, err
		}
		sent++
	}
	return sent, nil
}

func (c *PacketConn) targetAddr(addr string) (socks.Addr, error) {
	if cached, ok := c.addrCache.Load(addr); ok {
		return cached, nil
	}
	target, err := parseSocksAddr(addr)
	if err != nil {
		return nil, err
	}
	target = append(socks.Addr(nil), target...)
	c.addrCache.Store(addr, target)
	return target, nil
}
