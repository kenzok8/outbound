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

type visionTLSReadBuffers struct {
	input    *bytes.Reader
	rawInput *bytes.Buffer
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
	var rawInput *bytes.Buffer
	if offsets.rawInputByPointer {
		// Load the stored pointer as an unsafe.Pointer so the garbage
		// collector still sees it.
		rawInput = (*bytes.Buffer)(*(*unsafe.Pointer)(unsafe.Add(p, offsets.rawInput)))
	} else {
		rawInput = (*bytes.Buffer)(unsafe.Add(p, offsets.rawInput))
	}
	return visionTLSReadBuffers{
		input:    (*bytes.Reader)(unsafe.Add(p, offsets.input)),
		rawInput: rawInput,
	}, nil
}
