package vision

import (
	"bytes"
	gotls "crypto/tls"
	"fmt"
	"net"
	"reflect"
	"sync"
	"unsafe"

	"github.com/daeuniverse/outbound/netproxy"
	outboundtls "github.com/daeuniverse/outbound/transport/tls"
	utls "github.com/refraction-networking/utls"
)

// visionTLSReadBuffers are the handles Vision uses to drain a TLS
// connection's own record buffers at the commandPaddingDirect handoff.
type visionTLSReadBuffers struct {
	// input is an embedded bytes.Reader, so its address is stable for the
	// life of the connection.
	input *bytes.Reader
	// rawInput locates the connection's rawInput field instead of naming
	// one buffer, because the connection does not always keep the same
	// buffer there; see visionTLSRawInput.
	rawInput visionTLSRawInput
}

// visionTLSRawInput locates a TLS connection's rawInput field.
//
// The field is a bytes.Buffer value in Go 1.27 crypto/tls and upstream utls,
// and a *bytes.Buffer in Go 1.28 crypto/tls and the olicesx/utls fork, which
// pools it so a connection blocked in Read stops pinning record-sized
// buffers: it is nil while no input is buffered, the small input buffer for
// short records and a pooled record buffer otherwise, and the connection
// re-points it on every record read. The buffer therefore has to be resolved
// when it is used, not captured once when the Vision conn is created: by the
// commandPaddingDirect handoff the buffer captured then has usually been
// returned to the pool and is empty, while the raw bytes that followed the
// direct frame sit in the connection's current buffer.
type visionTLSRawInput struct {
	addr      unsafe.Pointer
	byPointer bool
}

// get returns the connection's current rawInput buffer, or nil when the pooled
// layout holds none. The caller must own the connection's reads, or have
// otherwise established that no record read is in flight.
func (r visionTLSRawInput) get() *bytes.Buffer {
	if r.addr == nil {
		return nil
	}
	if !r.byPointer {
		return (*bytes.Buffer)(r.addr)
	}
	// Load the stored pointer as an unsafe.Pointer so the garbage collector
	// still sees it.
	return (*bytes.Buffer)(*(*unsafe.Pointer)(r.addr))
}

type visionTLSBufferOffsets struct {
	input    uintptr
	rawInput uintptr
	// rawInputByPointer is set when rawInput is a *bytes.Buffer: Go 1.28
	// crypto/tls and the olicesx/utls fork pool that buffer instead of keeping
	// a value in the connection, and it is nil while no input is buffered.
	rawInputByPointer bool
}

var visionTLSBufferOffsetCache sync.Map

func visionIntrinsicConn(conn netproxy.Conn) (net.Conn, netproxy.Conn, reflect.Type, unsafe.Pointer, error) {
	if _, ok := conn.(netproxy.IntrinsicConnProvider); !ok {
		return nil, nil, nil, nil, fmt.Errorf("XTLS only supports TLS and REALITY directly for now: %T", conn)
	}
	// Unwrap intermediate wrappers (such as BufferedReaderConn and the TLS read
	// coalescer) until we reach the actual TLS/REALITY connection. Each wrapper
	// exposes IntrinsicConn() that returns its child; TLS types are the terminal
	// leaves and do not implement it. The walk is bounded so a misbehaving
	// wrapper cannot hang the dial path.
	ic := netproxy.UnwrapIntrinsicConn(conn)
	switch tlsConn := ic.(type) {
	case *gotls.Conn:
		return tlsConn.NetConn(), tlsConn, reflect.TypeOf(tlsConn).Elem(), unsafe.Pointer(tlsConn), nil
	case *utls.UConn:
		if tlsConn.Conn == nil {
			return nil, nil, nil, nil, fmt.Errorf("XTLS received nil embedded uTLS connection: %T", ic)
		}
		return tlsConn.NetConn(), tlsConn, reflect.TypeOf(tlsConn.Conn).Elem(), unsafe.Pointer(tlsConn.Conn), nil
	case *outboundtls.RealityUConn:
		if tlsConn.UConn == nil || tlsConn.Conn == nil {
			return nil, nil, nil, nil, fmt.Errorf("XTLS received nil embedded REALITY connection: %T", ic)
		}
		return tlsConn.NetConn(), tlsConn.UConn, reflect.TypeOf(tlsConn.Conn).Elem(), unsafe.Pointer(tlsConn.Conn), nil
	default:
		return nil, nil, nil, nil, fmt.Errorf("XTLS only supports TLS and REALITY directly for now: %T", ic)
	}
}

func visionTLSBufferOffsetsFor(t reflect.Type) (visionTLSBufferOffsets, error) {
	if cached, ok := visionTLSBufferOffsetCache.Load(t); ok {
		return cached.(visionTLSBufferOffsets), nil
	}

	inputField, ok := t.FieldByName("input")
	if !ok {
		return visionTLSBufferOffsets{}, fmt.Errorf("XTLS cannot locate %s.input field", t)
	}
	if inputField.Type != reflect.TypeOf(bytes.Reader{}) {
		return visionTLSBufferOffsets{}, fmt.Errorf("XTLS unexpected %s.input type: %v", t, inputField.Type)
	}

	rawInputField, ok := t.FieldByName("rawInput")
	if !ok {
		return visionTLSBufferOffsets{}, fmt.Errorf("XTLS cannot locate %s.rawInput field", t)
	}
	byPointer := false
	switch rawInputField.Type {
	case reflect.TypeOf(bytes.Buffer{}):
	case reflect.TypeOf((*bytes.Buffer)(nil)):
		byPointer = true
	default:
		return visionTLSBufferOffsets{}, fmt.Errorf("XTLS unexpected %s.rawInput type: %v", t, rawInputField.Type)
	}

	offsets := visionTLSBufferOffsets{
		input:             inputField.Offset,
		rawInput:          rawInputField.Offset,
		rawInputByPointer: byPointer,
	}
	visionTLSBufferOffsetCache.Store(t, offsets)
	return offsets, nil
}

func visionTLSReadBuffersFor(t reflect.Type, p unsafe.Pointer) (visionTLSReadBuffers, error) {
	offsets, err := visionTLSBufferOffsetsFor(t)
	if err != nil {
		return visionTLSReadBuffers{}, err
	}
	return visionTLSReadBuffers{
		input: (*bytes.Reader)(unsafe.Add(p, offsets.input)),
		rawInput: visionTLSRawInput{
			addr:      unsafe.Add(p, offsets.rawInput),
			byPointer: offsets.rawInputByPointer,
		},
	}, nil
}
