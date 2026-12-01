package vmess_test

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
)

// Loopback bulk harness for the VMess read path over raw TCP. The client is
// the production stack end to end (direct dialer -> vmess dialer, which wraps
// the socket in netproxy.NewBufferedReaderConn); the server is a minimal
// in-test peer that reads through netproxy.NewBufferedReaderConn as well, the
// way a buffering server does. Both underlays count the reads that return
// data (or an error), which on a TCP socket are one syscall each, so the
// reader side's syscalls per 16 KiB of plaintext can be reported next to
// throughput and allocations. A reader that reads through the socket's
// RawConn instead of Read is counted the same way: its RawConn callback is
// one socket read whenever it returns true.

// readCounter counts the underlay reads of one side of a session.
type readCounter struct {
	reads atomic.Int64
	bytes atomic.Int64
}

// readCountingConn is a netproxy.Conn that counts its underlay reads.
type readCountingConn struct {
	netproxy.Conn
	counter *readCounter
}

func (c *readCountingConn) Read(p []byte) (int, error) {
	c.counter.reads.Add(1)
	n, err := c.Conn.Read(p)
	c.counter.bytes.Add(int64(n))
	return n, err
}

// SyscallConn keeps the socket reachable for a buffered reader that reads
// through it; the RawConn returned counts like Read does.
func (c *readCountingConn) SyscallConn() (syscall.RawConn, error) {
	sc, ok := c.Conn.(syscall.Conn)
	if !ok {
		return nil, syscall.ENOTSUP
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return nil, err
	}
	r := &readCountingRawConn{RawConn: raw, counter: c.counter}
	// One wrapper for the conn's lifetime: a closure per Read would add an
	// allocation per socket read to the measurement.
	r.step = func(fd uintptr) bool {
		done := r.inner(fd)
		if done {
			r.counter.reads.Add(1)
		}
		return done
	}
	return r, nil
}

type readCountingRawConn struct {
	syscall.RawConn
	counter *readCounter
	inner   func(uintptr) bool
	step    func(uintptr) bool
}

func (r *readCountingRawConn) Read(f func(uintptr) bool) error {
	r.inner = f
	return r.RawConn.Read(r.step)
}

// countingDialer wraps every conn it dials in readCountingConn, so the
// production vmess dial path buffers reads over the counted socket.
type countingDialer struct {
	netproxy.Dialer
	counter *readCounter
}

func (d *countingDialer) DialContext(ctx context.Context, network, addr string) (netproxy.Conn, error) {
	c, err := d.Dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return &readCountingConn{Conn: c, counter: d.counter}, nil
}

// vmessBenchChunkPayload matches protocol/vmess.MaxChunkSize minus the AEAD
// tag, the size field and the maximum padding: the payload the production
// writer puts in a full chunk.
const vmessBenchChunkPayload = 1<<14 - 16 - 2 - 64

// vmessBenchPeer is the server end of one session. It reuses the e2e
// harness's header helpers and body codec, but moves chunks through reusable
// buffers so the peer itself does not allocate per chunk.
type vmessBenchPeer struct {
	conn        netproxy.Conn
	clientCodec *vmessChunkCodec
	serverCodec *vmessChunkCodec
	overhead    int
	frame       []byte
	sizeBuf     [2]byte
}

// acceptVMessBenchPeer accepts one session, performs the server side of the
// VMess header exchange and returns the peer. Its reads go through a
// netproxy.NewBufferedReaderConn over the counted socket.
func acceptVMessBenchPeer(ln net.Listener, cmdKey []byte, counter *readCounter) (*vmessBenchPeer, error) {
	raw, err := ln.Accept()
	if err != nil {
		return nil, err
	}
	conn := netproxy.NewBufferedReaderConn(&readCountingConn{Conn: raw, counter: counter}, 0)

	authID := make([]byte, 16)
	if _, err := io.ReadFull(conn, authID); err != nil {
		return nil, err
	}
	if err := vmessCheckAuthID(cmdKey, authID); err != nil {
		return nil, err
	}
	head := make([]byte, 18)
	if _, err := io.ReadFull(conn, head); err != nil {
		return nil, err
	}
	connNonce := make([]byte, 8)
	if _, err := io.ReadFull(conn, connNonce); err != nil {
		return nil, err
	}
	lenPlain, err := vmessOpenHeaderBlock(cmdKey, authID, connNonce, vmessKDFSaltHdrLenKey, vmessKDFSaltHdrLenIV, head)
	if err != nil {
		return nil, err
	}
	instrSealed := make([]byte, int(binary.BigEndian.Uint16(lenPlain))+16)
	if _, err := io.ReadFull(conn, instrSealed); err != nil {
		return nil, err
	}
	instr, err := vmessOpenHeaderBlock(cmdKey, authID, connNonce, vmessKDFSaltHdrPayKey, vmessKDFSaltHdrPayIV, instrSealed)
	if err != nil {
		return nil, err
	}
	req, err := vmessParseInstruction(instr)
	if err != nil {
		return nil, err
	}
	respKey := sha256.Sum256(req.key[:])
	respIV := sha256.Sum256(req.iv[:])
	if err := vmessWriteResponseHeader(conn, respKey[:16], respIV[:16], req.v, 0); err != nil {
		return nil, err
	}
	padded := req.options&vmessOptionGlobalPadding != 0
	clientCodec, err := newVMessChunkCodec(req.security, req.key[:], req.iv[:], padded)
	if err != nil {
		return nil, err
	}
	serverCodec, err := newVMessChunkCodec(req.security, respKey[:16], respIV[:16], padded)
	if err != nil {
		return nil, err
	}
	return &vmessBenchPeer{
		conn:        conn,
		clientCodec: clientCodec,
		serverCodec: serverCodec,
		overhead:    clientCodec.aead.Overhead(),
		frame:       make([]byte, 2+vmessBenchChunkPayload+clientCodec.aead.Overhead()+64),
	}, nil
}

// sendChunk seals payload into the reusable frame and writes it with one
// Write: the shape of the production writeStream.
func (p *vmessBenchPeer) sendChunk(payload []byte) error {
	padding := p.serverCodec.nextPadding()
	size := len(payload) + p.overhead + padding
	if cap(p.frame) < 2+size {
		p.frame = make([]byte, 2+size)
	}
	frame := p.frame[:2+size]
	binary.BigEndian.PutUint16(frame, uint16(size)^p.serverCodec.draw())
	p.serverCodec.aead.Seal(frame[2:2], p.serverCodec.nonce(), payload, nil)
	_, err := p.conn.Write(frame)
	return err
}

// recvChunk decodes the client's next chunk into the reusable frame with the
// same two io.ReadFull calls the production reader issues.
func (p *vmessBenchPeer) recvChunk() ([]byte, error) {
	padding := p.clientCodec.nextPadding()
	if _, err := io.ReadFull(p.conn, p.sizeBuf[:]); err != nil {
		return nil, err
	}
	size := int(binary.BigEndian.Uint16(p.sizeBuf[:]) ^ p.clientCodec.draw())
	if size == p.overhead+padding {
		return nil, io.EOF
	}
	if size < p.overhead+padding {
		return nil, fmt.Errorf("invalid chunk size %d (padding %d)", size, padding)
	}
	if cap(p.frame) < size {
		p.frame = make([]byte, size)
	}
	frame := p.frame[:size]
	if _, err := io.ReadFull(p.conn, frame); err != nil {
		return nil, err
	}
	return p.clientCodec.aead.Open(frame[:0], p.clientCodec.nonce(), frame[:size-padding], nil)
}

// vmessBenchSession is one established client/server pair over loopback.
type vmessBenchSession struct {
	client     netproxy.Conn
	clientRead *readCounter
	peerRead   *readCounter
	send       chan int
	expect     chan int
	received   chan struct{}
	errs       chan error
}

// vmessBenchPace is the per-chunk delay of the paced variants: about
// 320 MB/s, slow enough that the reader always waits for the sender.
const vmessBenchPace = 50 * time.Microsecond

// startVMessBenchSession dials the production vmess client at an in-test
// server over a real loopback TCP socket. When paced, the sender of each
// direction sleeps vmessBenchPace per chunk so the reader is the faster side.
func startVMessBenchSession(tb testing.TB, paced bool) *vmessBenchSession {
	tb.Helper()
	cmdKey, err := vmessCmdKey(e2eVMessUUID)
	if err != nil {
		tb.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	s := &vmessBenchSession{
		clientRead: &readCounter{},
		peerRead:   &readCounter{},
		send:       make(chan int),
		expect:     make(chan int),
		received:   make(chan struct{}),
		errs:       make(chan error, 4),
	}
	go func() {
		peer, err := acceptVMessBenchPeer(ln, cmdKey, s.peerRead)
		_ = ln.Close()
		if err != nil {
			s.errs <- err
			return
		}
		go func() {
			// Download: send what is asked for, one chunk per Write.
			payload := make([]byte, vmessBenchChunkPayload)
			for n := range s.send {
				for sent := 0; sent < n; sent += len(payload) {
					if paced {
						time.Sleep(vmessBenchPace)
					}
					if err := peer.sendChunk(payload[:min(len(payload), n-sent)]); err != nil {
						s.errs <- err
						return
					}
				}
			}
		}()
		for n := range s.expect {
			// Upload: decode chunks until n plaintext bytes arrived.
			for got := 0; got < n; {
				chunk, err := peer.recvChunk()
				if err != nil {
					s.errs <- fmt.Errorf("peer recv: %w", err)
					return
				}
				got += len(chunk)
			}
			s.received <- struct{}{}
		}
	}()

	direct, _ := dialer.NewDirectDialer(&dialer.ExtraOption{}, false)
	d, err := protocol.NewDialer("vmess", &countingDialer{Dialer: direct, counter: s.clientRead}, protocol.Header{
		IsClient:     true,
		ProxyAddress: ln.Addr().String(),
		Password:     e2eVMessUUID,
		Cipher:       "aes-128-gcm",
		Feature1:     "",
	})
	if err != nil {
		tb.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	client, err := d.DialContext(ctx, "tcp", "example.com:443")
	cancel()
	if err != nil {
		tb.Fatal(err)
	}
	s.client = client
	tb.Cleanup(func() { _ = client.Close() })
	// The first download completes the header exchange with the peer and
	// is excluded from every measurement.
	if _, err := s.download(32<<10, false); err != nil {
		tb.Fatal(err)
	}
	return s
}

// download carries n bytes from the peer to the client and reports the
// reader-side (client) underlay reads it took.
func (s *vmessBenchSession) download(n int, paced bool) (int64, error) {
	select {
	case err := <-s.errs:
		return 0, err
	default:
	}
	reads := s.clientRead.reads.Load()
	s.send <- n
	buf := make([]byte, 32<<10)
	for got := 0; got < n; {
		r, err := s.client.Read(buf)
		if r > 0 {
			got += r
		}
		if err != nil {
			return 0, err
		}
	}
	return s.clientRead.reads.Load() - reads, nil
}

// upload carries n bytes from the client to the peer and reports the
// reader-side (peer) underlay reads it took.
func (s *vmessBenchSession) upload(n int, paced bool) (int64, error) {
	select {
	case err := <-s.errs:
		return 0, err
	default:
	}
	reads := s.peerRead.reads.Load()
	s.expect <- n
	buf := make([]byte, 32<<10)
	for sent := 0; sent < n; sent += len(buf) {
		if paced {
			time.Sleep(2 * vmessBenchPace)
		}
		if _, err := s.client.Write(buf); err != nil {
			return 0, err
		}
	}
	select {
	case err := <-s.errs:
		return 0, err
	case <-s.received:
	}
	return s.peerRead.reads.Load() - reads, nil
}

const vmessBenchTransfer = 16 << 20

// BenchmarkVMessLoopbackBulk moves 16 MiB per iteration over one VMess
// session on a real loopback TCP socket, in each direction, and reports the
// reader side's underlay reads per 16 KiB of plaintext (reads/chunk) next to
// throughput and allocations. The paced sub-benchmarks throttle the sender to
// about 320 MB/s so the reader waits for data, the shape of a network-bound
// download; their MB/s is the pacing, only reads/chunk is meaningful there.
func BenchmarkVMessLoopbackBulk(b *testing.B) {
	for _, dir := range []string{"download", "upload"} {
		for _, paced := range []bool{false, true} {
			name := dir
			if paced {
				name += "-paced"
			}
			b.Run(name, func(b *testing.B) {
				s := startVMessBenchSession(b, paced)
				var transfer func(int, bool) (int64, error)
				if dir == "download" {
					transfer = s.download
				} else {
					transfer = s.upload
				}
				var reads int64
				b.SetBytes(vmessBenchTransfer)
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					n, err := transfer(vmessBenchTransfer, paced)
					if err != nil {
						b.Fatal(err)
					}
					reads += n
				}
				b.StopTimer()
				chunks := int64(b.N) * (vmessBenchTransfer >> 14)
				b.ReportMetric(float64(reads)/float64(chunks), "reads/chunk")
			})
		}
	}
}

// TestVMessLoopbackFixedTransfer is the strace target: exactly one 64 MiB
// transfer in the named direction, so strace -c's read/write counts over the
// test binary are the transfer's own plus a fixed handful of runtime startup
// calls. Run one subtest at a time under strace -f -c.
func TestVMessLoopbackFixedTransfer(t *testing.T) {
	for _, dir := range []string{"download", "upload"} {
		t.Run(dir, func(t *testing.T) {
			s := startVMessBenchSession(t, false)
			const n = 64 << 20
			var reads int64
			var err error
			if dir == "download" {
				reads, err = s.download(n, false)
			} else {
				reads, err = s.upload(n, false)
			}
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("%s: %d MiB, reader underlay reads=%d (%.3f per 16 KiB)", dir, n>>20, reads, float64(reads)/float64(n>>14))
		})
	}
}
