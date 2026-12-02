package juicity

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/ciphers"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pkg/fastrand"
	"github.com/daeuniverse/outbound/protocol/shadowsocks"
)

// patternPayload returns a deterministic non-zero payload.
func patternPayload(size int) []byte {
	payload := make([]byte, size)
	for i := range payload {
		payload[i] = byte(i*7 + 3)
	}
	return payload
}

// assertDatagramDrop checks the typed contract: io.ErrShortBuffer is the
// cause and the error classifies as a datagram drop.
func assertDatagramDrop(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("errors.Is(err, io.ErrShortBuffer) = false for %T: %v", err, err)
	}
	var dropped *netproxy.ErrDatagramDropped
	if !errors.As(err, &dropped) {
		t.Fatalf("errors.As(err, *netproxy.ErrDatagramDropped) = false for %T: %v", err, err)
	}
}

// readFromResult is one completed ReadFrom.
type readFromResult struct {
	n    int
	addr netip.AddrPort
	err  error
}

// startReadFrom starts one ReadFrom and returns where its result will be,
// once the read is active on the transport. A datagram must only be sent
// after that: one that arrives before the transport serves this conn is
// dropped, which under load took the first datagram of a test that sent
// first and read after.
func startReadFrom(t *testing.T, conn *TransportPacketConn, buf []byte) <-chan readFromResult {
	t.Helper()
	result := make(chan readFromResult, 1)
	go func() {
		n, addr, err := conn.ReadFrom(buf)
		result <- readFromResult{n, addr, err}
	}()
	waitForActiveTransportRead(t, conn)
	return result
}

// TestTransportPacketConnReadFromOversizedDatagramIsDroppedNotTruncated locks
// the polling contract of the raw-socket auth conn over a real quic.Transport:
// a complete datagram whose plaintext does not fit the caller's buffer is
// consumed and reported as the typed datagram drop, never cut before the AEAD
// open (which used to surface as a bare authentication error), and the next
// datagram stays deliverable.
//
// quic-go hands non-QUIC datagrams over through its own 1452-byte packet
// buffers, so the complete wire datagram this conn can see is bounded by
// that; the cases stay below it.
func TestTransportPacketConnReadFromOversizedDatagramIsDroppedNotTruncated(t *testing.T) {
	conn, _ := newTestTransportPacketConn(t)
	defer func() { _ = conn.Close() }()
	tgt := netip.MustParseAddrPort("1.1.1.1:53")
	conn.tgt = tgt

	peer, err := net.DialUDP("udp", nil, conn.proxyAddr)
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer func() { _ = peer.Close() }()

	// Juicity keeps the first two salt bytes at zero so the first wire byte
	// never looks like a QUIC header and quic-go routes the datagram to the
	// non-QUIC queue this conn reads from.
	seal := func(plaintext []byte) []byte {
		salt := make([]byte, conn.key.CipherConf.SaltLen)
		_, _ = fastrand.Read(salt[2:])
		wire, err := shadowsocks.EncryptUDPFromPoolZeroNonce(conn.key, plaintext, salt, ciphers.JuicityReusedInfo)
		if err != nil {
			t.Fatalf("EncryptUDPFromPoolZeroNonce: %v", err)
		}
		defer wire.Put()
		return append([]byte(nil), wire...)
	}
	// The largest complete wire datagram the transport can hand over, and
	// the largest plaintext that fits in it.
	const transportPacketBuffer = 1452 // quic-go's protocol.MaxPacketBufferSize
	overhead := conn.key.CipherConf.SaltLen + conn.key.CipherConf.TagLen
	maxPlain := transportPacketBuffer - overhead
	next := []byte("next datagram")

	cases := []struct {
		name        string
		payloadSize int
		bufSize     int
	}{
		{"1KiB buffer / max plaintext", maxPlain, 1024},
		{"1500B buffer / max plaintext", maxPlain, 1500},
		{"2KiB buffer / max plaintext", maxPlain, 2048},
		{"exact-fit buffer / max plaintext", maxPlain, maxPlain},
		{"one-larger buffer / max plaintext", maxPlain, maxPlain + 1},
		{"2KiB buffer / 1200B plaintext", 1200, 2048},
		{"64B buffer / 64B plaintext (exact fit)", 64, 64},
		{"65536B buffer / max plaintext", maxPlain, 65536},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.payloadSize+overhead > transportPacketBuffer {
				t.Fatalf("case exceeds the transport's packet buffer: %d bytes", tc.payloadSize+overhead)
			}
			payload := patternPayload(tc.payloadSize)
			if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatalf("SetReadDeadline: %v", err)
			}

			buf := make([]byte, tc.bufSize)
			first := startReadFrom(t, conn, buf)
			if _, err := peer.Write(seal(payload)); err != nil {
				t.Fatalf("Write: %v", err)
			}
			r := <-first
			n, addr, err := r.n, r.addr, r.err
			if tc.payloadSize > tc.bufSize {
				// (a) short buffer: typed drop, nothing delivered.
				assertDatagramDrop(t, err)
				if n != 0 {
					t.Fatalf("n = %d on drop, want 0", n)
				}
			} else {
				// (c) large enough buffer: the full plaintext byte for byte.
				if err != nil {
					t.Fatalf("ReadFrom error = %v, want nil", err)
				}
				if n != len(payload) || !bytes.Equal(buf[:n], payload) {
					t.Fatalf("ReadFrom n = %d, payload equal = %v", n, bytes.Equal(buf[:n], payload))
				}
			}
			if addr != tgt {
				t.Fatalf("addr = %v, want %v", addr, tgt)
			}

			// (b) The oversized datagram was consumed: the next one is
			// deliverable.
			big := make([]byte, 65536)
			second := startReadFrom(t, conn, big)
			if _, err := peer.Write(seal(next)); err != nil {
				t.Fatalf("Write next: %v", err)
			}
			r = <-second
			n, addr, err = r.n, r.addr, r.err
			if err != nil {
				t.Fatalf("second ReadFrom error = %v, want nil", err)
			}
			if string(big[:n]) != string(next) || addr != tgt {
				t.Fatalf("second ReadFrom = (%q, %v), want (%q, %v)", big[:n], addr, next, tgt)
			}
		})
	}
}

// TestTransportPacketConnReadFromCutDatagramStillFailsAuthentication pins the
// boundary that belongs to the transport: a wire datagram larger than
// quic-go's packet buffer is cut by the transport itself, before this conn
// sees it, and fails authentication rather than being delivered.
func TestTransportPacketConnReadFromCutDatagramStillFailsAuthentication(t *testing.T) {
	conn, _ := newTestTransportPacketConn(t)
	defer func() { _ = conn.Close() }()
	peer, err := net.DialUDP("udp", nil, conn.proxyAddr)
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer func() { _ = peer.Close() }()

	// The plaintext fits the caller's buffer with room to spare, so a drop
	// here would be a misreport: the failure is the transport's cut.
	payload := patternPayload(1400)
	salt := make([]byte, conn.key.CipherConf.SaltLen)
	_, _ = fastrand.Read(salt[2:])
	wire, err := shadowsocks.EncryptUDPFromPoolZeroNonce(conn.key, payload, salt, ciphers.JuicityReusedInfo)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	padded := append(append([]byte(nil), wire...), make([]byte, 1600)...)
	wire.Put()
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	read := startReadFrom(t, conn, make([]byte, 65536))
	if _, err := peer.Write(padded); err != nil {
		t.Fatalf("Write: %v", err)
	}
	err = (<-read).err
	if err == nil {
		t.Fatal("cut datagram must fail authentication")
	}
	var dropped *netproxy.ErrDatagramDropped
	if errors.As(err, &dropped) {
		t.Fatalf("cut datagram error = %v, want a bare authentication failure (not a short-buffer drop)", err)
	}
}
