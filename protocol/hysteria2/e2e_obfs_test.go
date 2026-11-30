package hysteria2_test

// The salamander obfuscation wrapper hands quic-go its OOB path (recvmmsg
// batches, UDP GSO, ECN). These tests pin that down on the wire: the path is
// really taken, nothing on it skips obfuscation, and the UDP port-hopping
// conn, which supplies its own batch reader, still works underneath.

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
)

const obfsPassword = "s3cr3t-psk"

func obfsQuery() string {
	return "&obfs=salamander&obfs-password=" + url.QueryEscape(obfsPassword)
}

// pathCounter counts the per-packet ReadFrom/WriteTo calls that mark quic-go's
// basic conn path, and the WriteMsgUDP calls that mark its OOB path (quic-go
// reads that path through ReadBatch, so ReadMsgUDP is counted for
// completeness only). quic-go makes only the calls of the path it took.
type pathCounter struct {
	readFrom, writeTo       atomic.Int64
	readMsgUDP, writeMsgUDP atomic.Int64
}

func (p *pathCounter) basicPathCalls() (int64, int64) {
	return p.readFrom.Load(), p.writeTo.Load()
}

func (p *pathCounter) oobPathCalls() (int64, int64) {
	return p.readMsgUDP.Load(), p.writeMsgUDP.Load()
}

// countingServerConn is the server's *net.UDPConn with its basic-path calls
// counted; every other method is promoted unchanged.
type countingServerConn struct {
	*net.UDPConn
	counter *pathCounter
}

func (c *countingServerConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.counter.readFrom.Add(1)
	return c.UDPConn.ReadFrom(p)
}

func (c *countingServerConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.counter.writeTo.Add(1)
	return c.UDPConn.WriteTo(p, addr)
}

// countingDialer wraps the client's dialer so its UDP conn counts the
// basic-path calls.
type countingDialer struct {
	netproxy.Dialer
	counter *pathCounter
}

func (d *countingDialer) DialContext(ctx context.Context, network, addr string) (netproxy.Conn, error) {
	c, err := d.Dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	if network != "udp" {
		return c, nil
	}
	pc, ok := c.(netproxy.PacketConn)
	if !ok {
		return nil, fmt.Errorf("%s dial returned %T, want a PacketConn", network, c)
	}
	return &countingClientConn{PacketConn: pc, counter: d.counter}, nil
}

// udpOobConn is the method set by which the obfs wrapper and quic-go select
// the UDP-specific paths.
type udpOobConn interface {
	SyscallConn() (syscall.RawConn, error)
	SetReadBuffer(int) error
	SetWriteBuffer(int) error
	ReadMsgUDP(b, oob []byte) (n, oobn, flags int, addr *net.UDPAddr, err error)
	WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (n, oobn int, err error)
}

// countingClientConn counts the basic-path calls and forwards every method of
// the wrapped conn those paths are selected by, so counting does not by
// itself move the conn onto another path.
type countingClientConn struct {
	netproxy.PacketConn
	counter *pathCounter
}

func (c *countingClientConn) ReadFrom(p []byte) (int, netip.AddrPort, error) {
	c.counter.readFrom.Add(1)
	return c.PacketConn.ReadFrom(p)
}

func (c *countingClientConn) WriteTo(p []byte, addr string) (int, error) {
	c.counter.writeTo.Add(1)
	return c.PacketConn.WriteTo(p, addr)
}

func (c *countingClientConn) SyscallConn() (syscall.RawConn, error) {
	return c.PacketConn.(udpOobConn).SyscallConn()
}

func (c *countingClientConn) SetReadBuffer(bytes int) error {
	return c.PacketConn.(udpOobConn).SetReadBuffer(bytes)
}

func (c *countingClientConn) SetWriteBuffer(bytes int) error {
	return c.PacketConn.(udpOobConn).SetWriteBuffer(bytes)
}

func (c *countingClientConn) ReadMsgUDP(b, oob []byte) (n, oobn, flags int, addr *net.UDPAddr, err error) {
	c.counter.readMsgUDP.Add(1)
	return c.PacketConn.(udpOobConn).ReadMsgUDP(b, oob)
}

func (c *countingClientConn) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (n, oobn int, err error) {
	c.counter.writeMsgUDP.Add(1)
	return c.PacketConn.(udpOobConn).WriteMsgUDP(b, oob, addr)
}

// RemoteAddr reports the wrapped conn's peer as the dialer sees it, or nil
// when the conn has none, as the unconnected socket of a FullCone direct
// dialer does.
func (c *countingClientConn) RemoteAddr() net.Addr {
	if r, ok := c.PacketConn.(interface{ RemoteAddr() net.Addr }); ok {
		return r.RemoteAddr()
	}
	return nil
}

func assertBasicPathUnused(t *testing.T, side string, counter *pathCounter) {
	t.Helper()
	if readFrom, writeTo := counter.basicPathCalls(); readFrom != 0 || writeTo != 0 {
		t.Fatalf("%s took quic-go's basic path (%d ReadFrom, %d WriteTo); the OOB path was expected", side, readFrom, writeTo)
	}
}

// assertPathTaken checks which of quic-go's two paths a side took: at least
// one call of that path, and none of the other. On the OOB path the call
// counted is WriteMsgUDP.
func assertPathTaken(t *testing.T, side, want string, counter *pathCounter) {
	t.Helper()
	readFrom, writeTo := counter.basicPathCalls()
	readMsgUDP, writeMsgUDP := counter.oobPathCalls()
	basic, oob := readFrom+writeTo, readMsgUDP+writeMsgUDP
	if basic == 0 && oob == 0 {
		t.Fatalf("%s made no UDP calls on either path", side)
	}
	switch want {
	case "basic":
		if basic == 0 || oob != 0 {
			t.Fatalf("%s: %d basic-path calls and %d OOB-path calls; only the basic path was expected", side, basic, oob)
		}
	case "oob":
		if oob == 0 || basic != 0 {
			t.Fatalf("%s: %d basic-path calls and %d OOB-path calls; only the OOB path was expected", side, basic, oob)
		}
	default:
		t.Fatalf("unknown path %q", want)
	}
}

// relayTCPOneRoundTrip dials the TCP echo target through d and streams total
// bytes through it in both directions.
func relayTCPOneRoundTrip(t *testing.T, ctx context.Context, d netproxy.Dialer, echoAddr net.Addr, total int) {
	t.Helper()
	c, err := d.DialContext(ctx, "tcp", echoAddr.String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	verifyRelayRoundTrip(t, c, total)
}

// relayUDPOneSession exchanges a few datagrams with the UDP echo target
// through d.
func relayUDPOneSession(t *testing.T, ctx context.Context, d netproxy.Dialer, udpEcho net.Addr, tag string) {
	t.Helper()
	pc, err := d.DialContext(ctx, "udp", udpEcho.String())
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	packetConn, ok := pc.(netproxy.PacketConn)
	if !ok {
		t.Fatalf("DialContext(udp) returned %T, want a PacketConn", pc)
	}
	relay := newUDPRelaySession(t, packetConn)
	for i := 0; i < 4; i++ {
		payload := []byte(fmt.Sprintf("%s-%d", tag, i))
		relay.roundTrip(payload, udpEcho, fmt.Sprintf("%s #%d", tag, i))
	}
}

// TestE2EHysteria2ObfsSalamanderUsesOOBPath runs the obfuscated stack with
// the basic-path calls counted on both ends: quic-go must drive the obfs
// wrapper through its OOB methods, never one ReadFrom/WriteTo per packet.
func TestE2EHysteria2ObfsSalamanderUsesOOBPath(t *testing.T) {
	echoAddr := loopbackEchoTarget(t)
	udpEcho := startUDPEchoTarget(t)

	serverCounter := &pathCounter{}
	serverRaw, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	proxyAddr := startHysteria2Server(t, "user:pass",
		withObfs([]byte(obfsPassword)),
		withListen(func() (net.PacketConn, error) {
			return &countingServerConn{UDPConn: serverRaw, counter: serverCounter}, nil
		}),
	)

	clientCounter := &pathCounter{}
	direct, _ := dialer.NewDirectDialer(&dialer.ExtraOption{}, false)
	d := newHysteria2ClientDialerOver(t, &countingDialer{Dialer: direct, counter: clientCounter}, proxyAddr, "user", "pass", obfsQuery())

	ctx := deadlineCtx(t)
	relayTCPOneRoundTrip(t, ctx, d, echoAddr, 1<<20)
	relayUDPOneSession(t, ctx, d, udpEcho, "oob udp")

	assertBasicPathUnused(t, "client", clientCounter)
	assertBasicPathUnused(t, "server", serverCounter)
}

// TestE2EHysteria2ObfsSalamanderIsNotBypassed pins the hazard the OOB path
// could introduce: a salamander client must not complete a handshake with a
// server expecting plain QUIC, while provably being on the OOB path. A
// wrapper that let quic-go read or write the raw socket would connect here.
func TestE2EHysteria2ObfsSalamanderIsNotBypassed(t *testing.T) {
	proxyAddr := startHysteria2Server(t, "user:pass")

	clientCounter := &pathCounter{}
	direct, _ := dialer.NewDirectDialer(&dialer.ExtraOption{}, false)
	d := newHysteria2ClientDialerOver(t, &countingDialer{Dialer: direct, counter: clientCounter}, proxyAddr, "user", "pass", obfsQuery())

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c, err := d.DialContext(ctx, "tcp", "127.0.0.1:9")
	if err == nil {
		_ = c.Close()
		t.Fatal("a salamander client completed a handshake with a plain QUIC server: obfuscation is bypassed")
	}
	assertBasicPathUnused(t, "client", clientCounter)
}

// freeUDPPort returns a port that was free a moment ago, for tests that need
// to bind a consecutive range.
func freeUDPPort(t *testing.T) int {
	t.Helper()
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := c.LocalAddr().(*net.UDPAddr).Port
	_ = c.Close()
	return port
}

// TestE2EHysteria2ObfsSalamanderWithPortHopping covers the OOB tier's
// delegation: the UDP port-hopping conn is not a net.Conn and supplies its
// own batch reader, which the obfs wrapper must drain and deobfuscate while
// the underlying socket changes under it.
func TestE2EHysteria2ObfsSalamanderWithPortHopping(t *testing.T) {
	echoAddr := loopbackEchoTarget(t)
	udpEcho := startUDPEchoTarget(t)

	// Port hopping starts on a random port of the range and only moves on
	// after HopInterval, so every port must be live, as on a real
	// port-hopping server: one server instance per port.
	base := freeUDPPort(t)
	const hopPorts = 3
	for i := 0; i < hopPorts; i++ {
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(base+i))
		startHysteria2Server(t, "user:pass",
			withObfs([]byte(obfsPassword)),
			withListen(func() (net.PacketConn, error) { return net.ListenPacket("udp", addr) }),
		)
	}
	hopRange := fmt.Sprintf("127.0.0.1:%d-%d", base, base+hopPorts-1)
	d := newHysteria2ClientDialerFromLink(t, hopRange, "user", "pass", obfsQuery())

	ctx := deadlineCtx(t)
	relayTCPOneRoundTrip(t, ctx, d, echoAddr, 256<<10)
	relayUDPOneSession(t, ctx, d, udpEcho, "hop obfs udp")
}

// fullConeDirectDialer is the direct dialer dae configures by default. It
// dials UDP with an unconnected socket, so the conn reports no peer of its
// own and the hysteria2 dialer records the requested server address as the
// conn's peer instead.
func fullConeDirectDialer(t *testing.T) netproxy.Dialer {
	t.Helper()
	d, _ := dialer.NewDirectDialer(&dialer.ExtraOption{}, true)
	return d
}

// relayThroughObfs streams 1 MiB each way through the TCP relay of d.
func relayThroughObfs(t *testing.T, d netproxy.Dialer) {
	t.Helper()
	relayTCPOneRoundTrip(t, deadlineCtx(t), d, loopbackEchoTarget(t), 1<<20)
}

// TestE2EHysteria2ObfsSalamanderFullConeDialer covers dae's default direct
// dialer under salamander, where the peer the obfuscator sees is the server
// address exactly as the link spells it. A host name there is not a
// *net.UDPAddr, which quic-go's OOB send path asserts: such a conn must stay
// on the per-packet path it always used - a test process that survives the
// handshake is the point of the first case - while an IP literal takes the
// OOB path.
func TestE2EHysteria2ObfsSalamanderFullConeDialer(t *testing.T) {
	t.Run("hostname server stays on the per-packet path", func(t *testing.T) {
		// "localhost" resolves through the hosts file, without a nameserver.
		// The server listens on the wildcard so that whichever loopback
		// address the dialer picks for the name reaches it.
		port := freeUDPPort(t)
		startHysteria2Server(t, "user:pass",
			withObfs([]byte(obfsPassword)),
			withListen(func() (net.PacketConn, error) {
				return net.ListenPacket("udp", fmt.Sprintf(":%d", port))
			}),
		)
		counter := &pathCounter{}
		d := newHysteria2ClientDialerOver(t,
			&countingDialer{Dialer: fullConeDirectDialer(t), counter: counter},
			fmt.Sprintf("localhost:%d", port), "user", "pass", obfsQuery(),
		)
		relayThroughObfs(t, d)
		assertPathTaken(t, "client", "basic", counter)
	})

	t.Run("IP-literal server takes the OOB path", func(t *testing.T) {
		proxyAddr := startHysteria2Server(t, "user:pass", withObfs([]byte(obfsPassword)))
		if host, _, err := net.SplitHostPort(proxyAddr); err != nil || net.ParseIP(host) == nil {
			t.Fatalf("server address %q is not an IP literal", proxyAddr)
		}
		counter := &pathCounter{}
		d := newHysteria2ClientDialerOver(t,
			&countingDialer{Dialer: fullConeDirectDialer(t), counter: counter},
			proxyAddr, "user", "pass", obfsQuery(),
		)
		relayThroughObfs(t, d)
		assertPathTaken(t, "client", "oob", counter)
	})
}
