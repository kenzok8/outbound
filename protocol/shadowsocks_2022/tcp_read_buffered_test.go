package shadowsocks_2022

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/ciphers"
	"github.com/daeuniverse/outbound/common"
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

func rbChunk(fill byte, n int) []byte {
	return bytes.Repeat([]byte{fill}, n)
}

// rbClientConn builds the client side of a Shadowsocks 2022 stream over
// underlay, together with the server-to-client wire the underlay must serve
// and the plaintext it carries: the first chunk (the request's variable
// header: address, length and the initial payload) followed by the plain
// payload chunks. The response header echoes the request salt the client
// sent, as SIP022 requires the client to check.
func rbClientConn(t *testing.T, underlay net.Conn, initialPayload []byte, chunks ...[]byte) (*TCPConn, []byte, [][]byte) {
	t.Helper()
	conf := ciphers.Aead2022CiphersConf["2022-blake3-aes-128-gcm"]
	psk := analysisPSKList(1, conf.KeyLen)
	core, err := NewSS2022Core(conf, psk, psk[0])
	if err != nil {
		t.Fatal(err)
	}
	// The client records the salt it sent with its request and rejects a
	// response whose header does not echo it.
	requestSalt := bytes.Repeat([]byte{0xa5}, conf.SaltLen)
	conn := &TCPConn{
		SS2022Core:  core,
		Conn:        underlay,
		nonceRead:   make([]byte, conf.NonceLen),
		nonceWrite:  make([]byte, conf.NonceLen),
		requestSalt: requestSalt,
	}

	salt := bytes.Repeat([]byte{0x5a}, conf.SaltLen)
	aead, err := CreateCipher(core.UPSK(), salt, conf)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, conf.NonceLen)
	varHeader := make([]byte, 0, 9+len(initialPayload))
	varHeader = append(varHeader, 0x01, 127, 0, 0, 1, 0x1f, 0x90) // IPv4 127.0.0.1:8080
	varHeader = binary.BigEndian.AppendUint16(varHeader, uint16(len(initialPayload)))
	varHeader = append(varHeader, initialPayload...)
	header := make([]byte, 11+conf.SaltLen)
	header[0] = HeaderTypeServerStream
	binary.BigEndian.PutUint64(header[1:9], uint64(time.Now().Unix()))
	copy(header[9:], requestSalt)
	binary.BigEndian.PutUint16(header[len(header)-2:], uint16(len(varHeader)))
	wire := append([]byte(nil), salt...)
	wire = aead.Seal(wire, nonce, header, nil)
	common.BytesIncLittleEndian(nonce)
	wire = aead.Seal(wire, nonce, varHeader, nil)
	common.BytesIncLittleEndian(nonce)
	plaintext := [][]byte{varHeader}
	for _, chunk := range chunks {
		wire = aead.Seal(wire, nonce, binary.BigEndian.AppendUint16(nil, uint16(len(chunk))), nil)
		common.BytesIncLittleEndian(nonce)
		wire = aead.Seal(wire, nonce, chunk, nil)
		common.BytesIncLittleEndian(nonce)
		plaintext = append(plaintext, chunk)
	}
	return conn, wire, plaintext
}

func rbCheckBuffered(t *testing.T, step string, conn *TCPConn, want int) {
	t.Helper()
	if got := conn.ReadBuffered(); got != want {
		t.Fatalf("%s: ReadBuffered() = %d, want %d", step, got, want)
	}
	if got := netproxy.ReadBuffered(conn); got != want {
		t.Fatalf("%s: netproxy.ReadBuffered(conn) = %d, want %d", step, got, want)
	}
}

func rbRead(t *testing.T, conn *TCPConn, p []byte) int {
	t.Helper()
	n, err := conn.Read(p)
	if err != nil {
		t.Fatalf("Read(%d bytes) = %d, %v", len(p), n, err)
	}
	return n
}

// TestTCPConnReadBufferedReportsChunkRemainder drives a partial read of
// every chunk and requires ReadBuffered to equal exactly the decrypted
// plaintext this conn still holds, with a following Read of that many bytes
// served without touching the underlay.
func TestTCPConnReadBufferedReportsChunkRemainder(t *testing.T) {
	const c1, c2, c3 = 3000, 5000, 300
	under := &rbScript{}
	conn, wire, plaintext := rbClientConn(t, under, rbChunk('A', c1), rbChunk('B', c2), rbChunk('C', c3))
	under.script = wire
	first := plaintext[0]
	want := bytes.Join(plaintext, nil)
	buf := make([]byte, 8192)
	var got []byte

	rbCheckBuffered(t, "before the first Read", conn, 0)
	if under.reads != 0 {
		t.Fatalf("ReadBuffered touched the underlay: reads = %d", under.reads)
	}

	// Chunk 1 (the variable header) arrives with the response header, then a
	// partial Read leaves the rest decrypted in the conn.
	got = append(got, buf[:rbRead(t, conn, buf[:100])]...)
	if under.reads != 3 {
		t.Fatalf("first Read: underlay reads = %d, want 3 (salt, header, payload)", under.reads)
	}
	rbCheckBuffered(t, "after 100 of the first chunk", conn, len(first)-100)
	reads := under.reads
	under.frozen = true
	got = append(got, buf[:rbRead(t, conn, buf[:conn.ReadBuffered()])]...)
	rbCheckBuffered(t, "after draining the first chunk", conn, 0)
	if under.reads != reads {
		t.Fatalf("draining the first chunk read the underlay: reads = %d, want %d", under.reads, reads)
	}
	under.frozen = false

	// Chunk 2 is pulled on demand, then served from memory the same way.
	got = append(got, buf[:rbRead(t, conn, buf[:1])]...)
	if under.reads != reads+2 {
		t.Fatalf("first byte of chunk 2: underlay reads = %d, want %d (length block + payload block)", under.reads, reads+2)
	}
	rbCheckBuffered(t, "after 1 of 5000", conn, c2-1)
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

// TestTCPConnReadBufferedAddsUnderlayBehindBufferedReader composes the
// conn's own remainder with the bufio layer the dialer installs beneath it,
// in the shape the relay sees: a relay-style loop that reads while the hint
// is positive must drain the whole stream without one extra underlay read.
func TestTCPConnReadBufferedAddsUnderlayBehindBufferedReader(t *testing.T) {
	const c1, c2 = 3000, 5000
	under := &rbScript{}
	buffered := netproxy.ForceBufferedReaderConn(under, 32<<10)
	conn, wire, plaintext := rbClientConn(t, buffered, rbChunk('A', c1), rbChunk('B', c2))
	under.script = wire
	want := bytes.Join(plaintext, nil)
	buf := make([]byte, 8192)
	var got []byte

	got = append(got, buf[:rbRead(t, conn, buf[:100])]...)
	if under.reads != 1 {
		t.Fatalf("first Read: underlay reads = %d, want 1 (bufio pulled the stream)", under.reads)
	}
	own := len(plaintext[0]) - 100
	if bufferedHint := buffered.ReadBuffered(); bufferedHint == 0 || conn.ReadBuffered() != own+bufferedHint {
		t.Fatalf("ReadBuffered() = %d, want own %d + underlay %d", conn.ReadBuffered(), own, bufferedHint)
	}

	under.frozen = true
	for conn.ReadBuffered() > 0 {
		n := min(len(buf), conn.ReadBuffered())
		got = append(got, buf[:rbRead(t, conn, buf[:n])]...)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("relayed %d bytes while the hint stayed positive, want %d", len(got), len(want))
	}
	rbCheckBuffered(t, "after the relay loop", conn, 0)
	if buffered.ReadBuffered() != 0 {
		t.Fatalf("bufio layer still reports %d bytes", buffered.ReadBuffered())
	}
	if under.reads != 1 {
		t.Fatalf("relay loop read the underlay: reads = %d, want 1", under.reads)
	}
}
