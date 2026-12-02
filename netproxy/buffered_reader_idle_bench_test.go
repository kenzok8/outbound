package netproxy

import (
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
)

// parkProbeConn is a real TCP conn that reports the read a buffered reader
// parks in. entered carries one signal per underlay read (plain path) or per
// park, that is per RawConn callback that returned false (socket path), so a
// harness can wait for the parked read. A park announced with holdNextPark
// waits for release, so the reader's state can be inspected without racing
// its wake-up. offeredCap is the capacity of the array the reader handed a
// plain read; socketReads counts the socket path's callbacks (reads, EAGAIN
// ones included). A reader that reads through SyscallConn hands no array to
// the connection at all, and the memory it holds while parked is asked from
// the reader instead.
type parkProbeConn struct {
	*net.TCPConn
	offeredCap  atomic.Int64
	socketReads atomic.Int64

	// mu makes a park's signal and its "held" decision one event, and
	// holdNextPark's disposal of earlier signals the other: a park is held
	// exactly when it publishes the signal the harness waits for, whatever
	// parked before.
	mu      sync.Mutex
	armed   bool
	entered chan struct{}
	resume  chan struct{}
}

func newParkProbeConn(c *net.TCPConn) *parkProbeConn {
	return &parkProbeConn{TCPConn: c, entered: make(chan struct{}, 1), resume: make(chan struct{})}
}

func (p *parkProbeConn) Read(b []byte) (int, error) {
	p.offeredCap.Store(int64(cap(b)))
	select {
	case p.entered <- struct{}{}:
	default:
	}
	return p.TCPConn.Read(b)
}

// SyscallConn exposes the socket behind the conn; the RawConn it returns
// reports every park to the harness.
func (p *parkProbeConn) SyscallConn() (syscall.RawConn, error) {
	raw, err := p.TCPConn.SyscallConn()
	if err != nil {
		return nil, err
	}
	return &parkProbeRawConn{RawConn: raw, probe: p}, nil
}

type parkProbeRawConn struct {
	syscall.RawConn
	probe *parkProbeConn
}

func (r *parkProbeRawConn) Read(f func(uintptr) bool) error {
	return r.RawConn.Read(func(fd uintptr) bool {
		r.probe.socketReads.Add(1)
		done := f(fd)
		if !done {
			p := r.probe
			p.mu.Lock()
			held := p.armed
			p.armed = false
			select {
			case <-p.entered:
			default:
			}
			p.entered <- struct{}{}
			p.mu.Unlock()
			if held {
				<-p.resume
			}
		}
		return done
	})
}

// holdNextPark makes the next park wait for release and discards the signals
// of earlier reads, so the harness waits for that park and no other.
func (p *parkProbeConn) holdNextPark() {
	p.mu.Lock()
	p.armed = true
	select {
	case <-p.entered:
	default:
	}
	p.mu.Unlock()
}

// release lets a held park proceed.
func (p *parkProbeConn) release() { p.resume <- struct{}{} }

// parkedBytes reports the pooled window the reader of c holds while parked.
func parkedBytes(c *BufferedReaderConn, probe *parkProbeConn) int64 {
	if offered := probe.offeredCap.Load(); offered != 0 {
		return offered
	}
	return int64(c.reader.HeldBytes())
}

const (
	idleParkConns    = 512
	idleParkTransfer = 64 << 10
)

// idleParkSample is one measurement of the idle-park harness: the mean
// capacity of the arrays the parked reads hold, and the mean heap bytes the
// parked connections keep alive after two collections.
type idleParkSample struct {
	parkedPerConn float64
	heapPerConn   float64
}

// measureIdlePark carries idleParkTransfer bytes through idleParkConns real
// loopback TCP pairs, each read through its own BufferedReaderConn the way a
// chunked protocol reads (16 KiB io.ReadFull calls), then parks every
// connection inside Read with no more data coming.
func measureIdlePark(b testing.TB) idleParkSample {
	b.Helper()
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	payload := make([]byte, idleParkTransfer)
	transfer := make([]byte, 16<<10)
	peers := make([]net.Conn, 0, idleParkConns)
	var parkedCap int64
	var parked sync.WaitGroup
	parked.Add(idleParkConns)
	for i := 0; i < idleParkConns; i++ {
		client, server := tcpPair(b)
		probe := newParkProbeConn(client)
		c := ForceBufferedReaderConn(probe, 0)

		go func() { _, _ = server.Write(payload) }()
		for done := 0; done < idleParkTransfer; done += len(transfer) {
			if _, err := io.ReadFull(c, transfer); err != nil {
				b.Fatal(err)
			}
		}
		// Idle: a read that can only return once the peer sends again.
		select { // drop the signal left by the transfer's last underlay read
		case <-probe.entered:
		default:
		}
		scratch := make([]byte, 8)
		probe.holdNextPark()
		go func() {
			_, _ = c.Read(scratch)
			parked.Done()
		}()
		<-probe.entered
		held := parkedBytes(c, probe) // the reader is held right after its park began
		probe.release()
		parkedCap += held
		_ = probe
		peers = append(peers, server)
	}

	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&after)

	for _, peer := range peers {
		_ = peer.Close()
	}
	parked.Wait()
	runtime.GC()
	return idleParkSample{
		parkedPerConn: float64(parkedCap) / idleParkConns,
		heapPerConn:   float64(after.HeapAlloc-before.HeapAlloc) / idleParkConns,
	}
}

// BenchmarkBufferedReaderIdlePark reports, per connection that carried a
// 64 KiB transfer and then went idle inside Read, the buffer its parked read
// holds (parked-B/conn) and the heap it keeps alive after two GCs
// (heap-B/conn). Run with -benchtime=1x; the iteration time is not the
// measurement.
func BenchmarkBufferedReaderIdlePark(b *testing.B) {
	for i := 0; i < b.N; i++ {
		s := measureIdlePark(b)
		b.ReportMetric(s.parkedPerConn, "parked-B/conn")
		b.ReportMetric(s.heapPerConn, "heap-B/conn")
	}
}
