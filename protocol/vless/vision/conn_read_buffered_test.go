package vision

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"
	"unsafe"

	"github.com/daeuniverse/outbound/netproxy"
)

// rbScript is a scripted conn for the ReadBuffered tests: Read hands out the
// script in order and counts the calls. Once frozen, Read fails with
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

// rbFrame appends one Vision frame: [command][contentLen][paddingLen]
// followed by content and padding. The first frame of a stream also carries
// the user UUID.
func rbFrame(wire *bytes.Buffer, uuid []byte, command byte, content, padding []byte) {
	if uuid != nil {
		wire.Write(uuid)
	}
	wire.WriteByte(command)
	wire.Write(binary.BigEndian.AppendUint16(nil, uint16(len(content))))
	wire.Write(binary.BigEndian.AppendUint16(nil, uint16(len(padding))))
	wire.Write(content)
	wire.Write(padding)
}

var rbUUID = bytes.Repeat([]byte{1}, 16)

func rbVisionConn(overlay netproxy.Conn, underlay net.Conn, input, rawInput string) *Conn {
	vc := &Conn{
		Conn:           underlay,
		overlayConn:    overlay,
		userUUID:       rbUUID,
		readFilterUUID: true,
	}
	if input != "" {
		vc.input = bytes.NewReader([]byte(input))
	}
	if rawInput != "" {
		vc.rawInput = visionTLSRawInput{addr: unsafe.Pointer(bytes.NewBufferString(rawInput))}
	}
	vc.reader = &readWrapper{vision: vc}
	return vc
}

func rbCheckBuffered(t *testing.T, step string, vc *Conn, want int) {
	t.Helper()
	if got := vc.ReadBuffered(); got != want {
		t.Fatalf("%s: ReadBuffered() = %d, want %d", step, got, want)
	}
	// The relay reaches the stream through the generic walk, on the PacketConn
	// the dialer returns; neither may stop at this layer.
	if got := netproxy.ReadBuffered(vc); got != want {
		t.Fatalf("%s: netproxy.ReadBuffered(*Conn) = %d, want %d", step, got, want)
	}
	pc := &PacketConn{Conn: vc}
	if got := netproxy.ReadBuffered(pc); got != want {
		t.Fatalf("%s: netproxy.ReadBuffered(*PacketConn) = %d, want %d", step, got, want)
	}
}

func rbRead(t *testing.T, vc *Conn, p []byte) int {
	t.Helper()
	n, err := vc.Read(p)
	if err != nil {
		t.Fatalf("Read(%d bytes) = %d, %v", len(p), n, err)
	}
	return n
}

// TestConnReadBufferedCountsTlsBuffersAfterDirectHandoff covers the only
// state in which this layer holds plaintext between Reads: after a
// commandPaddingDirect frame the outer TLS conn's record buffers (input and
// rawInput) are drained through Read, and a small Read leaves the rest of
// them pending here. The hint must equal exactly those bytes, and a Read of
// that many bytes must be served without touching the overlay.
func TestConnReadBufferedCountsTlsBuffersAfterDirectHandoff(t *testing.T) {
	var wire bytes.Buffer
	rbFrame(&wire, rbUUID, commandPaddingContinue, nil, []byte{7, 8})
	rbFrame(&wire, nil, commandPaddingDirect, []byte("framed"), []byte{9})
	overlay := &rbScript{script: bytes.Clone(wire.Bytes())}
	underlay := &rbScript{script: []byte("underlay")}
	vc := rbVisionConn(overlay, underlay, "tlsbuffer", "rawbuffer")
	buf := make([]byte, 64)
	var got []byte

	rbCheckBuffered(t, "before the first Read", vc, len("tlsbuffer")+len("rawbuffer"))
	if overlay.reads != 0 || underlay.reads != 0 {
		t.Fatalf("ReadBuffered touched a conn: overlay reads = %d, underlay reads = %d", overlay.reads, underlay.reads)
	}

	got = append(got, buf[:rbRead(t, vc, buf[:4])]...)
	if string(got) != "fram" {
		t.Fatalf("first Read = %q, want fram", got)
	}
	reads := overlay.reads
	overlay.frozen = true
	rbCheckBuffered(t, "after 4 of the framed content", vc, len("tlsbuffer")+len("rawbuffer"))
	if overlay.reads != reads {
		t.Fatalf("ReadBuffered read the overlay: reads = %d, want %d", overlay.reads, reads)
	}
	overlay.frozen = false

	// Finish the frame's content and skip its padding; the TLS buffers stay
	// pending throughout.
	overlay.frozen = false
	got = append(got, buf[:rbRead(t, vc, buf[:3])]...)
	if string(got) != "framed" {
		t.Fatalf("after the frame content = %q, want framed", got)
	}
	rbCheckBuffered(t, "after the frame content", vc, len("tlsbuffer")+len("rawbuffer"))

	// A zero-length Read steps over the frame's trailing padding (one
	// overlay read) without drawing from the TLS buffers, so the hint is
	// unchanged and everything it counts is now served from memory.
	reads = overlay.reads
	if n, err := vc.Read(buf[:0]); n != 0 || err != nil {
		t.Fatalf("zero-length Read = %d, %v, want 0, nil", n, err)
	}
	if overlay.reads != reads+1 {
		t.Fatalf("zero-length Read: overlay reads = %d, want %d (the padding byte only)", overlay.reads, reads+1)
	}
	rbCheckBuffered(t, "after the frame padding", vc, len("tlsbuffer")+len("rawbuffer"))

	overlay.frozen = true
	underlay.frozen = true
	reads = overlay.reads
	got = append(got, buf[:rbRead(t, vc, buf[:vc.ReadBuffered()])]...)
	if string(got) != "framedtlsbufferrawbuffer" {
		t.Fatalf("after draining the TLS buffers = %q", got)
	}
	if overlay.reads != reads || underlay.reads != 0 {
		t.Fatalf("draining the TLS buffers touched a conn: overlay reads = %d, underlay reads = %d", overlay.reads, underlay.reads)
	}
	rbCheckBuffered(t, "after the TLS buffers are drained", vc, 0)
	underlay.frozen = false

	// Reads now go direct; the raw underlay is a plain conn with no
	// userspace buffer of its own, so it contributes nothing to the hint.
	got = append(got, buf[:rbRead(t, vc, buf[:len("underlay")])]...)
	if string(got) != "framedtlsbufferrawbufferunderlay" {
		t.Fatalf("after the direct read = %q", got)
	}
	if underlay.reads != 1 {
		t.Fatalf("direct Read: underlay reads = %d, want 1", underlay.reads)
	}
	if !vc.reader.directRead {
		t.Fatal("reads did not switch to the raw underlay")
	}
	rbCheckBuffered(t, "after the direct read", vc, 0)
	if n, err := vc.Read(buf[:1]); n != 0 || err != io.EOF {
		t.Fatalf("Read past the end = %d, %v, want 0, EOF", n, err)
	}
}

// TestConnReadBufferedAddsOverlayBehindBufferedReader composes the conn's
// own TLS buffers with the bufio layer under the VLESS overlay, in the shape
// the relay sees, and drains a whole stream on a positive hint without one
// extra read of the raw underlay.
func TestConnReadBufferedAddsOverlayBehindBufferedReader(t *testing.T) {
	var wire bytes.Buffer
	rbFrame(&wire, rbUUID, commandPaddingContinue, nil, []byte{7, 8})
	rbFrame(&wire, nil, commandPaddingDirect, []byte("framed"), []byte{9})
	under := &rbScript{script: wire.Bytes()}
	buffered := netproxy.ForceBufferedReaderConn(under, 32<<10)
	underlay := &rbScript{script: []byte("underlay")}
	vc := rbVisionConn(buffered, underlay, "tlsbuffer", "rawbuffer")
	buf := make([]byte, 64)
	var got []byte

	got = append(got, buf[:rbRead(t, vc, buf[:4])]...)
	if under.reads != 1 {
		t.Fatalf("first Read: underlay reads = %d, want 1 (bufio pulled the stream)", under.reads)
	}
	own := len("tlsbuffer") + len("rawbuffer")
	if overlayHint := buffered.ReadBuffered(); overlayHint == 0 || vc.ReadBuffered() != own+overlayHint {
		t.Fatalf("ReadBuffered() = %d, want own %d + overlay %d", vc.ReadBuffered(), own, overlayHint)
	}

	under.frozen = true
	for vc.ReadBuffered() > 0 {
		n := min(len(buf), vc.ReadBuffered())
		got = append(got, buf[:rbRead(t, vc, buf[:n])]...)
	}
	if string(got) != "framedtlsbufferrawbuffer" {
		t.Fatalf("relayed %q while the hint stayed positive", got)
	}
	rbCheckBuffered(t, "after the relay loop", vc, 0)
	if buffered.ReadBuffered() != 0 {
		t.Fatalf("bufio layer still reports %d bytes", buffered.ReadBuffered())
	}
	if under.reads != 1 || underlay.reads != 0 {
		t.Fatalf("relay loop read a raw conn: underlay reads = %d, overlay underlay reads = %d", underlay.reads, under.reads)
	}
}

// TestConnReadBufferedFollowsOverlayUntilHandoff covers the plain framed
// phase (no TLS buffers involved): the hint is exactly what the overlay's
// buffered layer holds, through the commandPaddingEnd handoff.
func TestConnReadBufferedFollowsOverlayUntilHandoff(t *testing.T) {
	var wire bytes.Buffer
	rbFrame(&wire, rbUUID, commandPaddingContinue, nil, []byte{7, 8})
	rbFrame(&wire, nil, commandPaddingEnd, []byte("framed"), []byte{9})
	wire.WriteString("overlay")
	under := &rbScript{script: wire.Bytes()}
	buffered := netproxy.ForceBufferedReaderConn(under, 32<<10)
	vc := rbVisionConn(buffered, nil, "", "")
	buf := make([]byte, 64)
	var got []byte

	rbCheckBuffered(t, "before the first Read", vc, 0)
	got = append(got, buf[:rbRead(t, vc, buf[:3])]...)
	if under.reads != 1 {
		t.Fatalf("first Read: underlay reads = %d, want 1 (bufio pulled the stream)", under.reads)
	}
	if overlayHint := buffered.ReadBuffered(); overlayHint == 0 || vc.ReadBuffered() != overlayHint {
		t.Fatalf("ReadBuffered() = %d, want the overlay's %d", vc.ReadBuffered(), overlayHint)
	}

	under.frozen = true
	for vc.ReadBuffered() > 0 {
		n := min(4, vc.ReadBuffered())
		got = append(got, buf[:rbRead(t, vc, buf[:n])]...)
	}
	if string(got) != "framedoverlay" {
		t.Fatalf("relayed %q while the hint stayed positive, want framedoverlay", got)
	}
	rbCheckBuffered(t, "after the relay loop", vc, 0)
	if under.reads != 1 {
		t.Fatalf("relay loop read the underlay: reads = %d, want 1", under.reads)
	}
}

// TestConnReadBufferedDoesNotWaitBehindInFlightRead parks a Read in the
// overlay (which holds muRead for its whole duration) and requires
// ReadBuffered to return at all, and to return zero: an observational probe
// that blocked on the reader would hang the caller instead of hinting it.
func TestConnReadBufferedDoesNotWaitBehindInFlightRead(t *testing.T) {
	var wire bytes.Buffer
	rbFrame(&wire, rbUUID, commandPaddingContinue, nil, nil)
	overlay := newRbParkScript(wire.Bytes())
	vc := rbVisionConn(overlay, nil, "tlsbuffer", "rawbuffer")
	buf := make([]byte, 64)

	done := make(chan error, 1)
	go func() {
		n, err := vc.Read(buf[:4])
		if err == nil && n != 4 {
			err = io.ErrUnexpectedEOF
		}
		done <- err
	}()
	select {
	case <-overlay.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the reader never parked in the overlay")
	}

	hint := make(chan int, 1)
	go func() { hint <- vc.ReadBuffered() }()
	select {
	case n := <-hint:
		if n != 0 {
			t.Fatalf("ReadBuffered() during an in-flight Read = %d, want 0", n)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ReadBuffered blocked behind the in-flight Read")
	}

	close(overlay.release)
	select {
	case err := <-done:
		if err != io.EOF {
			t.Fatalf("parked Read = %v, want EOF", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("parked Read never returned")
	}
	rbCheckBuffered(t, "after the parked Read returned", vc, len("tlsbuffer")+len("rawbuffer"))
}
