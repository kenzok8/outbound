//go:build linux

package direct

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/daeuniverse/outbound/netproxy"
	"golang.org/x/sys/unix"
)

// directReadState is the per-conn state of the truncation-aware polling read.
// It is created lazily on the first ReadFrom, so a socket served only by the
// push-mode receiver never pays for it.
type directReadState struct {
	once sync.Once
	st   *rawReadState
}

// rawReadState holds the cached syscall.RawConn and the scratch the fixed
// read callback writes into. mu serializes reads, which is exactly how the
// runtime already serializes concurrent reads on one socket, so the shared
// scratch is never touched by two readers at once and the hot path allocates
// nothing: the callback is created once and the raw address is parsed in
// place instead of through a Sockaddr interface value.
type rawReadState struct {
	mu   sync.Mutex
	raw  syscall.RawConn
	cb   func(fd uintptr) bool
	p    []byte // caller buffer of the read in flight
	n    int    // datagram length reported by the kernel
	err  error  // syscall error of the read in flight
	sa   unix.RawSockaddrAny
	zero [1]byte // stand-in destination for a zero-length caller buffer
}

func newRawReadState(c *directPacketConn) *rawReadState {
	st := &rawReadState{}
	if c.UDPConn != nil {
		// A nil UDPConn (or one without a descriptor) keeps raw == nil and
		// falls back to Go's own path, which reports the same error as before.
		st.raw, _ = c.UDPConn.SyscallConn()
	}
	st.cb = st.readFD
	return st
}

// recvfromTrunc mirrors x/sys unix.Recvfrom with the Linux-only MSG_TRUNC
// input flag: the kernel copies at most len(p) bytes but returns the real
// datagram length, so n > len(p) is an exact truncation signal, and the
// datagram is consumed either way.
//
// The uintptr arguments keep nothing alive by themselves: unix.Syscall6
// carries no uintptr-keepalive pragma. The buffer stays reachable through
// st.p, since st is used again once the call returns, and addrlen is a
// local of the frame, which cannot move while the goroutine is in a syscall.
func (st *rawReadState) recvfromTrunc(fd int) (n int, errno unix.Errno) {
	buf := unsafe.Pointer(&st.zero[0])
	if len(st.p) > 0 {
		buf = unsafe.Pointer(unsafe.SliceData(st.p))
	}
	addrlen := uint32(unix.SizeofSockaddrAny)
	nr, _, errno := unix.Syscall6(unix.SYS_RECVFROM, uintptr(fd), uintptr(buf), uintptr(len(st.p)),
		uintptr(unix.MSG_TRUNC|unix.MSG_DONTWAIT), uintptr(unsafe.Pointer(&st.sa)), uintptr(unsafe.Pointer(&addrlen)))
	return int(nr), errno
}

// readFD is the fixed RawConn callback: EAGAIN hands the wait back to
// RawConn.Read (which honors read deadlines and Close), any other outcome is
// recorded on st.
func (st *rawReadState) readFD(fd uintptr) bool {
	for {
		n, errno := st.recvfromTrunc(int(fd))
		switch errno {
		case 0:
			st.n = n
			return true
		case unix.EINTR:
			continue
		case unix.EAGAIN: // EWOULDBLOCK has the same value on Linux
			return false
		default:
			st.n, st.err = 0, errno
			return true
		}
	}
}

// addrPort parses the raw source address of the last read in place. Address
// reporting matches ReadFromUDPAddrPort: an IPv4-mapped peer on a dual-stack
// socket stays in its mapped form, and an IPv6 link-local scope id becomes a
// zone.
// be16 decodes a big-endian (network byte order) uint16 the way x/sys does,
// without assuming the host byte order.
func be16(b *uint16) uint16 {
	p := (*[2]byte)(unsafe.Pointer(b))
	return uint16(p[0])<<8 | uint16(p[1])
}

func (st *rawReadState) addrPort() netip.AddrPort {
	switch st.sa.Addr.Family {
	case unix.AF_INET:
		pp := (*unix.RawSockaddrInet4)(unsafe.Pointer(&st.sa))
		return netip.AddrPortFrom(netip.AddrFrom4(pp.Addr), be16(&pp.Port))
	case unix.AF_INET6:
		pp := (*unix.RawSockaddrInet6)(unsafe.Pointer(&st.sa))
		addr := netip.AddrFrom16(pp.Addr)
		if pp.Scope_id != 0 {
			addr = addr.WithZone(zoneNames.name(int(pp.Scope_id)))
		}
		return netip.AddrPortFrom(addr, be16(&pp.Port))
	}
	return netip.AddrPort{}
}

// zoneNames renders a scope id as the interface name the way
// ReadFromUDPAddrPort does (net's zoneCache): a link-local peer's zone is
// part of the address callers compare, and a netlink dump per datagram
// would cost more than the read itself.
var zoneNames zoneNameCache

// zoneNameCache caches interface names by index for one minute, as net's
// zoneCache does.
type zoneNameCache struct {
	mu      sync.Mutex
	fetched time.Time
	names   map[int]string
}

// name returns the name of the interface with the given index, or its number
// when no interface has that index.
func (z *zoneNameCache) name(index int) string {
	z.mu.Lock()
	if z.fetched.IsZero() || time.Since(z.fetched) > time.Minute {
		// Stamp before the attempt, as net's zoneCache does: while netlink is
		// down the previous names serve and the next dump waits a minute.
		z.fetched = time.Now()
		if ifcs, err := net.Interfaces(); err == nil {
			names := make(map[int]string, len(ifcs))
			for _, ifc := range ifcs {
				names[ifc.Index] = ifc.Name
			}
			z.names = names
		}
	}
	name := z.names[index]
	z.mu.Unlock()
	if name == "" {
		name = strconv.Itoa(index)
	}
	return name
}

// asReadOpError restores Go's own read error shape ("read udp ...") for the
// raw path, whose RawConn.Read reports "raw-read" and whose recvfrom errno
// has no OpError wrapper yet.
func asReadOpError(c *directPacketConn, err error, syscallName string) error {
	if err == nil {
		return nil
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "raw-read" {
		opErr.Op = "read"
		return opErr
	}
	return &net.OpError{Op: "read", Net: "udp", Source: c.LocalAddr(), Err: os.NewSyscallError(syscallName, err)}
}

// readFromTruncationAware receives one datagram and reports one that did not
// fit in p as the typed datagram drop instead of silently truncating it: Go's
// plain ReadFromUDPAddrPort hides MSG_TRUNC.
func (c *directPacketConn) readFromTruncationAware(p []byte) (int, netip.AddrPort, error) {
	c.once.Do(func() { c.st = newRawReadState(c) })
	st := c.st
	if st.raw == nil {
		return c.ReadFromUDPAddrPort(p)
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	st.p, st.n, st.err = p, 0, nil
	// The caller's buffer is reachable from st only for the duration of the
	// read, so an idle conn does not pin it.
	defer func() { st.p = nil }()
	if err := st.raw.Read(st.cb); err != nil {
		return 0, netip.AddrPort{}, asReadOpError(c, err, "recvfrom")
	}
	if st.err != nil {
		return 0, netip.AddrPort{}, asReadOpError(c, st.err, "recvfrom")
	}
	addr := st.addrPort()
	if st.n > len(p) {
		// The oversized datagram was consumed; the next ReadFrom sees the
		// next one.
		return 0, addr, netproxy.DatagramDropped(io.ErrShortBuffer)
	}
	return st.n, addr, nil
}
