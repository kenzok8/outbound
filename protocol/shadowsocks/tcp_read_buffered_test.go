package shadowsocks

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/ciphers"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
)

// rbScript is a scripted underlay for the ReadBuffered tests: Read hands out
// the script in order and counts the calls, Write captures what the conn
// under test sends. Once frozen, Read fails with errRbFrozen instead of
// touching the script, which turns "this Read must be served from userspace
// memory" into an observable error rather than a bare count.
type rbScript struct {
	script   []byte
	reads    int
	frozen   bool
	captured bytes.Buffer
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
func (s *rbScript) Write(p []byte) (int, error)      { return s.captured.Write(p) }
func (s *rbScript) Close() error                     { return nil }
func (s *rbScript) LocalAddr() net.Addr              { return nil }
func (s *rbScript) RemoteAddr() net.Addr             { return nil }
func (s *rbScript) SetDeadline(time.Time) error      { return nil }
func (s *rbScript) SetReadDeadline(time.Time) error  { return nil }
func (s *rbScript) SetWriteDeadline(time.Time) error { return nil }

func rbChunk(fill byte, n int) []byte {
	return bytes.Repeat([]byte{fill}, n)
}

// rbServerConn produces the server side of a Shadowsocks AEAD stream whose
// client wrote payloads... as successive writes, over a scripted underlay.
// The reader's cipher side is initialised by its first Read (salt + HKDF).
func rbServerConn(t *testing.T, payloads ...[]byte) (*TCPConn, *rbScript, []byte) {
	t.Helper()
	conf := ciphers.AeadCiphersConf["aes-256-gcm"]
	masterKey := make([]byte, conf.KeyLen)
	for i := range masterKey {
		masterKey[i] = byte(i)
	}
	metadata := protocol.Metadata{
		Cipher:   "aes-256-gcm",
		Type:     protocol.MetadataTypeIPv4,
		Hostname: "127.0.0.1",
		Port:     8080,
	}
	// IsClient is flipped after construction: NewTCPConn arms the client's
	// 100ms header flush only when the flag is already set, and the timer's
	// extra Write would land in the capture.
	clientWire := &rbScript{}
	client, err := NewTCPConn(clientWire, metadata, masterKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	client.metadata.IsClient = true
	for _, p := range payloads {
		if n, err := client.Write(p); err != nil || n != len(p) {
			t.Fatalf("client.Write(%d) = %d, %v", len(p), n, err)
		}
	}
	serverWire := &rbScript{script: bytes.Clone(clientWire.captured.Bytes())}
	server, err := NewTCPConn(serverWire, metadata, masterKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	return server, serverWire, clientWire.captured.Bytes()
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
	// The client prepends the target address to the first chunk, and the
	// server consumes it through ReadMetadata, which is itself a partial
	// read of that chunk.
	want := bytes.Join([][]byte{rbChunk('A', c1), rbChunk('B', c2), rbChunk('C', c3)}, nil)
	server, under, _ := rbServerConn(t, rbChunk('A', c1), rbChunk('B', c2), rbChunk('C', c3))
	buf := make([]byte, 8192)
	var got []byte

	rbCheckBuffered(t, "before the first Read", server, 0)
	if under.reads != 0 {
		t.Fatalf("ReadBuffered touched the underlay: reads = %d", under.reads)
	}
	metadata, err := server.ReadMetadata()
	if err != nil {
		t.Fatalf("ReadMetadata: %v", err)
	}
	if metadata.IP.String() != "127.0.0.1" || metadata.Port != 8080 {
		t.Fatalf("ReadMetadata = %+v", metadata.Metadata)
	}
	reads := under.reads
	rbCheckBuffered(t, "after ReadMetadata", server, c1)

	// Chunk 1: the address header was consumed, the payload is pending here.
	under.frozen = true
	got = append(got, buf[:rbRead(t, server, buf[:1000])]...)
	rbCheckBuffered(t, "after 1000 more of chunk 1", server, c1-1000)
	got = append(got, buf[:rbRead(t, server, buf[:server.ReadBuffered()])]...)
	rbCheckBuffered(t, "after draining chunk 1", server, 0)
	if under.reads != reads {
		t.Fatalf("draining chunk 1 read the underlay: reads = %d, want %d", under.reads, reads)
	}
	under.frozen = false

	// Chunk 2 is pulled on demand, then served from memory the same way.
	got = append(got, buf[:rbRead(t, server, buf[:1])]...)
	if under.reads != reads+2 {
		t.Fatalf("first byte of chunk 2: underlay reads = %d, want %d (length frame + cipher frame)", under.reads, reads+2)
	}
	rbCheckBuffered(t, "after 1 of 5000", server, c2-1)
	reads = under.reads
	under.frozen = true
	got = append(got, buf[:rbRead(t, server, buf[:server.ReadBuffered()])]...)
	rbCheckBuffered(t, "after draining chunk 2", server, 0)
	if under.reads != reads {
		t.Fatalf("draining chunk 2 read the underlay: reads = %d, want %d", under.reads, reads)
	}
	under.frozen = false

	// Chunk 3 consumed by one Read leaves nothing buffered.
	got = append(got, buf[:rbRead(t, server, buf[:c3])]...)
	rbCheckBuffered(t, "after consuming chunk 3 whole", server, 0)
	if n, err := server.Read(buf[:1]); n != 0 || err != io.EOF {
		t.Fatalf("Read past the end = %d, %v, want 0, EOF", n, err)
	}
	rbCheckBuffered(t, "after EOF", server, 0)

	if !bytes.Equal(got, want) {
		t.Fatalf("plaintext mismatch: got %d bytes, want %d", len(got), len(want))
	}
}

// TestTCPConnReadBufferedAddsUnderlayBehindBufferedReader composes the
// conn's own remainder with the bufio layer the dialer installs beneath it,
// in the shape the relay sees: ReadBuffered must never drop below the conn's
// own share, and a relay-style loop that reads while the hint is positive
// must drain the whole stream without one extra underlay read.
func TestTCPConnReadBufferedAddsUnderlayBehindBufferedReader(t *testing.T) {
	const c1, c2 = 3000, 5000
	_, under, _ := rbServerConn(t, rbChunk('A', c1), rbChunk('B', c2))
	conf := ciphers.AeadCiphersConf["aes-256-gcm"]
	masterKey := make([]byte, conf.KeyLen)
	for i := range masterKey {
		masterKey[i] = byte(i)
	}
	metadata := protocol.Metadata{Cipher: "aes-256-gcm", Type: protocol.MetadataTypeIPv4}
	buffered := netproxy.ForceBufferedReaderConn(under, 32<<10)
	server, err := NewTCPConn(buffered, metadata, masterKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 8192)

	if _, err := server.ReadMetadata(); err != nil {
		t.Fatalf("ReadMetadata: %v", err)
	}
	if under.reads != 1 {
		t.Fatalf("underlay reads = %d, want 1 (bufio pulled the stream)", under.reads)
	}
	own := c1
	if bufferedHint := buffered.ReadBuffered(); bufferedHint == 0 || server.ReadBuffered() != own+bufferedHint {
		t.Fatalf("ReadBuffered() = %d, want own %d + underlay %d", server.ReadBuffered(), own, bufferedHint)
	}

	under.frozen = true
	var got []byte
	got = append(got, buf[:rbRead(t, server, buf[:1000])]...)
	for server.ReadBuffered() > 0 {
		n := min(len(buf), server.ReadBuffered())
		got = append(got, buf[:rbRead(t, server, buf[:n])]...)
	}
	if len(got) != c1+c2 {
		t.Fatalf("relayed %d bytes while the hint stayed positive, want %d", len(got), c1+c2)
	}
	rbCheckBuffered(t, "after the relay loop", server, 0)
	if buffered.ReadBuffered() != 0 {
		t.Fatalf("bufio layer still reports %d bytes", buffered.ReadBuffered())
	}
	if under.reads != 1 {
		t.Fatalf("relay loop read the underlay: reads = %d, want 1", under.reads)
	}
}
