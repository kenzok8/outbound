package vision

import (
	"bytes"
	"io"
	"reflect"
	"testing"
	"unsafe"
)

func TestReadPreservesFramingAcrossPaddingAndHandoff(t *testing.T) {
	for _, tc := range []struct {
		name    string
		command byte
		want    string
	}{
		{"end", commandPaddingEnd, "framedoverlay"},
		{"direct", commandPaddingDirect, "framedtlsbufferrawbufferunderlay"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := bytes.Repeat([]byte{1}, 16)
			var wire bytes.Buffer
			wire.Write(id)
			wire.Write([]byte{commandPaddingContinue, 0, 0, 0, 2, 7, 8})
			wire.Write([]byte{tc.command, 0, 6, 0, 1})
			wire.WriteString("framed")
			wire.WriteByte(9)
			wire.WriteString("overlay")
			vc := &Conn{Conn: &memConn{reader: bytes.NewReader([]byte("underlay"))}, overlayConn: &memConn{reader: bytes.NewReader(wire.Bytes())}, userUUID: id, readFilterUUID: true}
			vc.reader = &readWrapper{vision: vc}
			if tc.command == commandPaddingDirect {
				vc.input = bytes.NewReader([]byte("tlsbuffer"))
				vc.rawInput = visionTLSRawInput{addr: unsafe.Pointer(bytes.NewBufferString("rawbuffer"))}
			}
			var got bytes.Buffer
			b := make([]byte, 3)
			for {
				n, err := vc.Read(b)
				got.Write(b[:n])
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			if got.String() != tc.want {
				t.Fatalf("Read delivered %q, want %q", got.String(), tc.want)
			}
		})
	}
}

// TestReadFollowsRepooledRawInput covers the pooled layout of rawInput (Go
// 1.28 crypto/tls, the olicesx/utls fork): between NewConn and the
// commandPaddingDirect handoff the TLS connection re-points its rawInput on
// every record read (nil while idle, a small buffer for short records, a
// pooled record buffer otherwise), and the handoff must drain the buffer the
// connection holds then, not the one it held at NewConn time.
func TestReadFollowsRepooledRawInput(t *testing.T) {
	type pooledTLSConn struct {
		input    bytes.Reader
		rawInput *bytes.Buffer
	}
	tlsConn := &pooledTLSConn{rawInput: bytes.NewBufferString("buffer NewConn saw")}
	buffers, err := visionTLSReadBuffersFor(reflect.TypeOf(tlsConn).Elem(), unsafe.Pointer(tlsConn))
	if err != nil {
		t.Fatal(err)
	}
	stale := tlsConn.rawInput

	id := bytes.Repeat([]byte{1}, 16)
	var wire bytes.Buffer
	wire.Write(id)
	wire.Write([]byte{commandPaddingContinue, 0, 0, 0, 2, 7, 8})
	wire.Write([]byte{commandPaddingDirect, 0, 0, 0, 0})
	vc := &Conn{Conn: &memConn{reader: bytes.NewReader([]byte("underlay"))}, overlayConn: &memConn{reader: bytes.NewReader(wire.Bytes())}, userUUID: id, readFilterUUID: true}
	vc.reader = &readWrapper{vision: vc}
	vc.input, vc.rawInput = buffers.input, buffers.rawInput

	// The record carrying the direct frame is short and went through the
	// small input buffer, and the raw bytes that followed it landed in a
	// pooled record buffer; the buffer NewConn saw has been returned to the
	// pool.
	tlsConn.rawInput = bytes.NewBufferString("repooledraw")
	stale.Reset()

	var got bytes.Buffer
	b := make([]byte, 3)
	for {
		n, err := vc.Read(b)
		got.Write(b[:n])
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if want := "repooledrawunderlay"; got.String() != want {
		t.Fatalf("Read delivered %q, want %q", got.String(), want)
	}
}
