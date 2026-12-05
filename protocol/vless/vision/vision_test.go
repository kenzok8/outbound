package vision

import (
	"bytes"
	gotls "crypto/tls"
	"net"
	"reflect"
	"testing"

	"github.com/daeuniverse/outbound/netproxy"
	outboundtls "github.com/daeuniverse/outbound/transport/tls"
	utls "github.com/refraction-networking/utls"
)

type intrinsicConnWrapper struct {
	netproxy.Conn
	intrinsic netproxy.Conn
}

func (w *intrinsicConnWrapper) IntrinsicConn() netproxy.Conn {
	return w.intrinsic
}

// requireResolvedTLSBuffers checks that NewConn located the TLS connection's
// internal record buffers. input is always a value in the connection, so it
// is resolved directly. rawInput is a value in Go 1.27 crypto/tls and upstream
// uTLS, and a *bytes.Buffer in Go 1.28 crypto/tls and the olicesx/utls fork
// that is nil until the connection has buffered input, which a connection
// that has not read a record never has; in both layouts the handle must
// address the connection's own field.
func requireResolvedTLSBuffers(t *testing.T, conn *Conn, tlsConn any) {
	t.Helper()
	if conn.input == nil {
		t.Fatal("expected the internal input reader to be resolved")
	}
	if conn.rawInput.addr == nil {
		t.Fatal("expected the internal rawInput field to be located")
	}
	field, ok := reflect.TypeOf(tlsConn).Elem().FieldByName("rawInput")
	if !ok {
		t.Fatal("rawInput field not found on the TLS connection")
	}
	switch field.Type {
	case reflect.TypeOf(bytes.Buffer{}):
		if conn.rawInput.byPointer {
			t.Fatal("expected the embedded bytes.Buffer rawInput to be located by value")
		}
		if conn.rawInput.get() == nil {
			t.Fatal("expected internal rawInput to be resolved")
		}
	case reflect.TypeOf((*bytes.Buffer)(nil)):
		if !conn.rawInput.byPointer {
			t.Fatal("expected the pooled *bytes.Buffer rawInput to be located by pointer")
		}
		if got := conn.rawInput.get(); got != nil {
			t.Fatalf("expected no rawInput on a connection that has not buffered input, got %#v", got)
		}
	default:
		t.Fatalf("unexpected rawInput type %v", field.Type)
	}
}

func TestNewConnAcceptsTLSConn(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	defer func() { _ = server.Close() }()

	tlsConn := gotls.Client(client, &gotls.Config{InsecureSkipVerify: true})
	conn, err := NewConn(&intrinsicConnWrapper{Conn: tlsConn, intrinsic: tlsConn}, make([]byte, 16))
	if err != nil {
		t.Fatalf("NewConn returned error: %v", err)
	}
	requireResolvedTLSBuffers(t, conn, tlsConn)
}

func TestNewConnAcceptsUTLSConn(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	defer func() { _ = server.Close() }()

	uConn := utls.UClient(client, &utls.Config{InsecureSkipVerify: true}, utls.HelloChrome_Auto)
	conn, err := NewConn(&intrinsicConnWrapper{Conn: uConn, intrinsic: uConn}, make([]byte, 16))
	if err != nil {
		t.Fatalf("NewConn returned error: %v", err)
	}
	requireResolvedTLSBuffers(t, conn, uConn)
}

func TestNewConnAcceptsRealityConn(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	defer func() { _ = server.Close() }()

	uConn := utls.UClient(client, &utls.Config{InsecureSkipVerify: true}, utls.HelloChrome_Auto)
	realityConn := &outboundtls.RealityUConn{UConn: uConn}
	conn, err := NewConn(&intrinsicConnWrapper{Conn: realityConn, intrinsic: realityConn}, make([]byte, 16))
	if err != nil {
		t.Fatalf("NewConn returned error: %v", err)
	}
	requireResolvedTLSBuffers(t, conn, uConn)
}

func TestNewConnRejectsUnsupportedIntrinsicConn(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	defer func() { _ = server.Close() }()

	if _, err := NewConn(client, make([]byte, 16)); err == nil {
		t.Fatal("expected error for connection without IntrinsicConn")
	}
}

// TestNewConnAcceptsBufferedReaderWrappedTLSConn is a regression test for the
// XTLS-only-supports-TLS-and-REALITY-directly-for-now error that appeared when
// protocol dialers started wrapping the underlying TLS connection with
// netproxy.BufferedReaderConn for syscall coalescing. Vision must still be
// able to reflect on the *tls.Conn underneath the bufio wrapper.
func TestNewConnAcceptsBufferedReaderWrappedTLSConn(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	defer func() { _ = server.Close() }()

	tlsConn := gotls.Client(client, &gotls.Config{InsecureSkipVerify: true})
	wrapped := netproxy.ForceBufferedReaderConn(tlsConn, 0)
	conn, err := NewConn(wrapped, make([]byte, 16))
	if err != nil {
		t.Fatalf("NewConn returned error: %v", err)
	}
	requireResolvedTLSBuffers(t, conn, tlsConn)
}

// TestNewConnAcceptsBufferedReaderWrappedRealityConn mirrors the TLS test
// above for REALITY connections, which is the configuration the original bug
// report surfaced on.
func TestNewConnAcceptsBufferedReaderWrappedRealityConn(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	defer func() { _ = server.Close() }()

	uConn := utls.UClient(client, &utls.Config{InsecureSkipVerify: true}, utls.HelloChrome_Auto)
	realityConn := &outboundtls.RealityUConn{UConn: uConn}
	wrapped := netproxy.ForceBufferedReaderConn(realityConn, 0)
	conn, err := NewConn(wrapped, make([]byte, 16))
	if err != nil {
		t.Fatalf("NewConn returned error: %v", err)
	}
	requireResolvedTLSBuffers(t, conn, uConn)
}
