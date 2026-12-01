package vmess

import (
	"bytes"
	"crypto/cipher"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
)

// rbScript is a scripted underlay for the ReadBuffered tests: Read hands out
// the script in order and counts the calls. Once frozen, Read fails with
// errRbFrozen instead of touching the script, which turns "this Read must be
// served from userspace memory" into an observable error rather than a bare
// count.
type rbScript struct {
	script []byte
	reads  int
	frozen bool
}

var errRbFrozen = errors.New("read_buffered_test: underlay read while frozen")

func (s *rbScript) Read(p []byte) (int, error) {
	s.reads++
	if s.frozen {
		return 0, errRbFrozen
	}
	if len(s.script) == 0 {
		return 0, io.EOF
	}
	n := copy(p, s.script)
	s.script = s.script[n:]
	return n, nil
}
func (s *rbScript) Write(p []byte) (int, error)      { return len(p), nil }
func (s *rbScript) Close() error                     { return nil }
func (s *rbScript) LocalAddr() net.Addr              { return nil }
func (s *rbScript) RemoteAddr() net.Addr             { return nil }
func (s *rbScript) SetDeadline(time.Time) error      { return nil }
func (s *rbScript) SetReadDeadline(time.Time) error  { return nil }
func (s *rbScript) SetWriteDeadline(time.Time) error { return nil }

// rbParkScript behaves like rbScript but, once its script is spent, parks
// every further Read until release is closed and then reports EOF. entered
// receives a value when a Read parks.
type rbParkScript struct {
	rbScript
	entered chan struct{}
	release chan struct{}
}

func newRbParkScript(script []byte) *rbParkScript {
	return &rbParkScript{
		rbScript: rbScript{script: script},
		entered:  make(chan struct{}, 1),
		release:  make(chan struct{}),
	}
}

func (s *rbParkScript) Read(p []byte) (int, error) {
	s.reads++
	if len(s.script) > 0 {
		n := copy(p, s.script)
		s.script = s.script[n:]
		return n, nil
	}
	select {
	case s.entered <- struct{}{}:
	default:
	}
	<-s.release
	return 0, io.EOF
}

func rbChunk(fill byte, n int) []byte {
	return bytes.Repeat([]byte{fill}, n)
}

// rbVMessWire encodes plaintext chunks as the plain (unmasked, unpadded)
// VMess chunk stream the steady-state reader consumes.
func rbVMessWire(aead cipher.AEAD, nonceGen BytesGenerator, chunks ...[]byte) []byte {
	var wire bytes.Buffer
	parser := PlainChunkSizeParser{}
	for _, chunk := range chunks {
		var size [2]byte
		parser.Encode(uint16(len(chunk)+aead.Overhead()), size[:])
		wire.Write(size[:])
		wire.Write(aead.Seal(nil, nonceGen(), chunk, nil))
	}
	return wire.Bytes()
}

// rbVMessConn builds a client-side Conn whose read side is already past the
// response header, so Read goes straight to the chunk stream.
func rbVMessConn(underlay netproxy.Conn, aead cipher.AEAD, iv []byte) *Conn {
	c := &Conn{
		Conn:                 underlay,
		readBodyCipher:       aead,
		readNonceGenerator:   GenerateChunkNonce(iv, uint32(aead.NonceSize())),
		readChunkSizeParser:  PlainChunkSizeParser{},
		readPaddingGenerator: PlainPaddingGenerator{},
	}
	c.initRead.Do(func() {})
	return c
}

func rbCheckBuffered(t *testing.T, step string, conn *Conn, want int) {
	t.Helper()
	if got := conn.ReadBuffered(); got != want {
		t.Fatalf("%s: ReadBuffered() = %d, want %d", step, got, want)
	}
	if got := netproxy.ReadBuffered(conn); got != want {
		t.Fatalf("%s: netproxy.ReadBuffered(conn) = %d, want %d", step, got, want)
	}
}

func rbRead(t *testing.T, conn *Conn, p []byte) int {
	t.Helper()
	n, err := conn.Read(p)
	if err != nil {
		t.Fatalf("Read(%d bytes) = %d, %v", len(p), n, err)
	}
	return n
}

// TestConnReadBufferedReportsChunkRemainder drives a partial read of every
// chunk and requires ReadBuffered to equal exactly the decrypted plaintext
// this conn still holds, with a following Read of that many bytes served
// without touching the underlay.
func TestConnReadBufferedReportsChunkRemainder(t *testing.T) {
	const c1, c2, c3 = 1000, 500, 300
	key := make([]byte, 16)
	aead, err := NewAesGcm(key)
	if err != nil {
		t.Fatal(err)
	}
	iv := make([]byte, 16)
	want := bytes.Join([][]byte{rbChunk('A', c1), rbChunk('B', c2), rbChunk('C', c3)}, nil)
	under := &rbScript{script: rbVMessWire(aead, GenerateChunkNonce(iv, uint32(aead.NonceSize())),
		rbChunk('A', c1), rbChunk('B', c2), rbChunk('C', c3))}
	conn := rbVMessConn(under, aead, iv)
	buf := make([]byte, 4096)
	var got []byte

	rbCheckBuffered(t, "before the first Read", conn, 0)
	if under.reads != 0 {
		t.Fatalf("ReadBuffered touched the underlay: reads = %d", under.reads)
	}

	// Chunk 1: a partial Read leaves the rest decrypted in the conn.
	got = append(got, buf[:rbRead(t, conn, buf[:100])]...)
	rbCheckBuffered(t, "after 100 of 1000", conn, c1-100)
	reads := under.reads
	under.frozen = true
	got = append(got, buf[:rbRead(t, conn, buf[:conn.ReadBuffered()])]...)
	rbCheckBuffered(t, "after draining chunk 1", conn, 0)
	if under.reads != reads {
		t.Fatalf("draining the remainder read the underlay: reads = %d, want %d", under.reads, reads)
	}
	under.frozen = false

	// Chunk 2 is pulled on demand, then served from memory the same way.
	reads = under.reads
	got = append(got, buf[:rbRead(t, conn, buf[:1])]...)
	if under.reads != reads+2 {
		t.Fatalf("first byte of chunk 2: underlay reads = %d, want %d (size + frame)", under.reads, reads+2)
	}
	rbCheckBuffered(t, "after 1 of 500", conn, c2-1)
	reads = under.reads
	under.frozen = true
	got = append(got, buf[:rbRead(t, conn, buf[:conn.ReadBuffered()])]...)
	rbCheckBuffered(t, "after draining chunk 2", conn, 0)
	if under.reads != reads {
		t.Fatalf("draining chunk 2 read the underlay: reads = %d, want %d", under.reads, reads)
	}
	under.frozen = false

	// Chunk 3 consumed by one Read leaves nothing buffered.
	got = append(got, buf[:rbRead(t, conn, buf[:c3])]...)
	rbCheckBuffered(t, "after consuming chunk 3 whole", conn, 0)
	if n, err := conn.Read(buf[:1]); n != 0 || err != io.EOF {
		t.Fatalf("Read past the end = %d, %v, want 0, EOF", n, err)
	}
	rbCheckBuffered(t, "after EOF", conn, 0)

	if !bytes.Equal(got, want) {
		t.Fatalf("plaintext mismatch: got %d bytes, want %d", len(got), len(want))
	}
}

// TestConnReadBufferedAddsUnderlayBehindBufferedReader composes the conn's
// own remainder with the bufio layer the dialer installs beneath it, in the
// shape the relay sees: ReadBuffered must never drop below the conn's own
// share, and a relay-style loop that reads while the hint is positive must
// drain the whole stream without one extra underlay read.
func TestConnReadBufferedAddsUnderlayBehindBufferedReader(t *testing.T) {
	const c1, c2, c3 = 1000, 500, 300
	key := make([]byte, 16)
	aead, err := NewAesGcm(key)
	if err != nil {
		t.Fatal(err)
	}
	iv := make([]byte, 16)
	want := bytes.Join([][]byte{rbChunk('A', c1), rbChunk('B', c2), rbChunk('C', c3)}, nil)
	under := &rbScript{script: rbVMessWire(aead, GenerateChunkNonce(iv, uint32(aead.NonceSize())),
		rbChunk('A', c1), rbChunk('B', c2), rbChunk('C', c3))}
	buffered := netproxy.ForceBufferedReaderConn(under, 32<<10)
	conn := rbVMessConn(buffered, aead, iv)
	buf := make([]byte, 4096)
	var got []byte

	got = append(got, buf[:rbRead(t, conn, buf[:100])]...)
	if under.reads != 1 {
		t.Fatalf("first Read: underlay reads = %d, want 1 (bufio pulled the stream)", under.reads)
	}
	own := c1 - 100
	if got := buffered.ReadBuffered(); got == 0 {
		t.Fatal("bufio layer reports nothing buffered; the test needs a pre-filled buffer")
	}
	if want := own + buffered.ReadBuffered(); conn.ReadBuffered() != want {
		t.Fatalf("ReadBuffered() = %d, want own %d + underlay %d", conn.ReadBuffered(), own, buffered.ReadBuffered())
	}

	under.frozen = true
	reads := 0
	for conn.ReadBuffered() > 0 {
		reads++
		if reads > 100 {
			t.Fatal("the hint never dropped to zero")
		}
		n := min(len(buf), conn.ReadBuffered())
		got = append(got, buf[:rbRead(t, conn, buf[:n])]...)
	}
	if len(got) != len(want) {
		t.Fatalf("relayed %d bytes while the hint stayed positive, want %d", len(got), len(want))
	}
	if !bytes.Equal(got, want) {
		t.Fatal("plaintext mismatch after the relay loop")
	}
	rbCheckBuffered(t, "after the relay loop", conn, 0)
	if buffered.ReadBuffered() != 0 {
		t.Fatalf("bufio layer still reports %d bytes", buffered.ReadBuffered())
	}
	if under.reads != 1 {
		t.Fatalf("relay loop read the underlay: reads = %d, want 1", under.reads)
	}
}

// TestConnReadBufferedDoesNotWaitBehindInFlightRead parks a Read in the
// underlay (which holds readMutex for its whole duration) and requires
// ReadBuffered to return at all, and to return zero: an observational probe
// that blocked on the reader would hang the caller instead of hinting it.
func TestConnReadBufferedDoesNotWaitBehindInFlightRead(t *testing.T) {
	for _, tc := range []struct {
		name    string
		wrapped bool
	}{
		{"plain underlay", false},
		{"buffered underlay", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := make([]byte, 16)
			aead, err := NewAesGcm(key)
			if err != nil {
				t.Fatal(err)
			}
			iv := make([]byte, 16)
			park := newRbParkScript(rbVMessWire(aead, GenerateChunkNonce(iv, uint32(aead.NonceSize())), rbChunk('A', 64)))
			var conn *Conn
			if tc.wrapped {
				conn = rbVMessConn(netproxy.ForceBufferedReaderConn(park, 32<<10), aead, iv)
			} else {
				conn = rbVMessConn(park, aead, iv)
			}
			buf := make([]byte, 128)
			if n := rbRead(t, conn, buf[:64]); n != 64 {
				t.Fatalf("first Read = %d, want 64", n)
			}
			rbCheckBuffered(t, "with chunk 1 drained", conn, 0)

			done := make(chan error, 1)
			go func() {
				n, err := conn.Read(buf[:8])
				if err == nil && n != 8 {
					err = io.ErrUnexpectedEOF
				}
				done <- err
			}()
			select {
			case <-park.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("the reader never reached the underlay")
			}

			hint := make(chan int, 1)
			go func() { hint <- conn.ReadBuffered() }()
			select {
			case n := <-hint:
				if n != 0 {
					t.Fatalf("ReadBuffered() during an in-flight Read = %d, want 0", n)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("ReadBuffered blocked behind the in-flight Read")
			}

			close(park.release)
			select {
			case err := <-done:
				if err != io.EOF {
					t.Fatalf("parked Read = %v, want EOF", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("parked Read never returned")
			}
			rbCheckBuffered(t, "after the parked Read returned", conn, 0)
		})
	}
}
