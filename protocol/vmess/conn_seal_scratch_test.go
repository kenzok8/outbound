package vmess

import (
	"bytes"
	"testing"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
)

// newSealTestConn builds a client-side Conn with a deterministic body
// cipher (zero key, plain size parser, no padding, nonce counter from
// zero) over rc, so the wire it produces can be compared byte for byte
// with a reference encoding.
func newSealTestConn(rc netproxy.Conn, network string) *Conn {
	c := &Conn{
		Conn: rc,
		metadata: Metadata{
			Metadata: protocol.Metadata{
				IsClient: true,
				Type:     protocol.MetadataTypeIPv4,
				Hostname: "203.0.113.10",
				Port:     443,
			},
			Network: network,
		},
		dialTgt: "203.0.113.10:443",
		NewAEAD: NewAesGcm,
	}
	c.writeBodyCipher, _ = NewAesGcm(make([]byte, 16))
	c.writeChunkSizeParser = PlainChunkSizeParser{}
	c.writePaddingGenerator = PlainPaddingGenerator{}
	c.writeNonceGenerator = GenerateChunkNonce(c.requestBodyIV[:], uint32(c.writeBodyCipher.NonceSize()))
	return c
}

// referenceSeal encodes chunks the way the protocol specifies:
// [u16 BE length+overhead][AEAD(chunk)], nonces counting up from zero.
func referenceSeal(t *testing.T, chunks ...[]byte) []byte {
	t.Helper()
	aead, err := NewAesGcm(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	nonce := GenerateChunkNonce(make([]byte, 16), uint32(aead.NonceSize()))
	var wire bytes.Buffer
	parser := PlainChunkSizeParser{}
	for _, chunk := range chunks {
		var size [2]byte
		parser.Encode(uint16(len(chunk)+aead.Overhead()), size[:])
		wire.Write(size[:])
		wire.Write(aead.Seal(nil, nonce(), chunk, nil))
	}
	return wire.Bytes()
}

// referenceStreamChunks splits writes the way writeStream does with the
// plain parsers: every write becomes ceil(len/payloadSize) chunks of at
// most payloadSize bytes, payloadSize being MaxChunkSize less the AEAD
// overhead, the size field and the (zero) maximum padding.
func referenceStreamChunks(writes ...[]byte) (chunks [][]byte) {
	const payloadSize = MaxChunkSize - 16 - 2
	for _, w := range writes {
		for len(w) > 0 {
			n := min(payloadSize, len(w))
			chunks = append(chunks, w[:n])
			w = w[n:]
		}
	}
	return chunks
}

// TestConnSealMatchesReferenceAcrossOwnedAndPooledFrames writes payload
// sizes that produce frames on both sides of maxOwnedSealFrameSize and
// several chunks per write, and requires the wire to equal the reference
// encoding: frame layout, nonce order and chunking are unchanged by where
// the scratch comes from.
func TestConnSealMatchesReferenceAcrossOwnedAndPooledFrames(t *testing.T) {
	for _, tc := range []struct {
		name    string
		network string
		sizes   []int
	}{
		// 16366 is the full-chunk payload: one chunk, borrowed frame;
		// 16367 is the smallest two-chunk write.
		{"tcp", "tcp", []int{100, 5000, 20000, 3, 70000, 4000, 16366, 16367}},
		// A datagram is sealed whole, so it must fit the 16-bit length field.
		{"udp", "udp", []int{100, 5000, 20000, 3, 60000, 4000}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &wbRecConn{}
			conn := newSealTestConn(rec, tc.network)
			var chunks [][]byte
			for i, size := range tc.sizes {
				p := bytes.Repeat([]byte{byte(i + 1)}, size)
				if _, err := conn.Write(p); err != nil {
					t.Fatalf("Write(%d): %v", size, err)
				}
				if tc.network == "tcp" {
					chunks = append(chunks, referenceStreamChunks(p)...)
				} else {
					// A datagram is sealed whole: one chunk per write.
					chunks = append(chunks, p)
				}
			}
			if got, want := rec.bytes(), referenceSeal(t, chunks...); !bytes.Equal(got, want) {
				t.Fatalf("wire mismatch: got %d bytes, want %d", len(got), len(want))
			}
			if cap(conn.writeSealFrame) > maxOwnedSealFrameSize {
				t.Fatalf("connection owns %d bytes of seal scratch, want at most %d", cap(conn.writeSealFrame), maxOwnedSealFrameSize)
			}
			if cap(conn.writeSealFrame) == 0 {
				t.Fatal("small chunks never used the connection-owned scratch")
			}
		})
	}
}

// TestConnCloseWriteUsesOwnedScratchAndKeepsFrameOrder covers the terminal
// chunk: it is sealed after a bulk write, so it must land in the owned
// scratch (never in a frame still borrowed for the previous chunk) and
// keep the nonce sequence.
func TestConnCloseWriteUsesOwnedScratchAndKeepsFrameOrder(t *testing.T) {
	rec := &wbRecConn{}
	conn := newSealTestConn(rec, "tcp")
	bulk := bytes.Repeat([]byte{9}, 40<<10)
	if _, err := conn.Write(bulk); err != nil {
		t.Fatal(err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if cap(conn.writeSealFrame) > maxOwnedSealFrameSize {
		t.Fatalf("connection owns %d bytes of seal scratch, want at most %d", cap(conn.writeSealFrame), maxOwnedSealFrameSize)
	}
	want := referenceSeal(t, append(referenceStreamChunks(bulk), nil)...)
	if got := rec.bytes(); !bytes.Equal(got, want) {
		t.Fatalf("wire mismatch: got %d bytes, want %d", len(got), len(want))
	}
	if _, err := conn.Write([]byte("after close")); err == nil {
		t.Fatal("Write after CloseWrite succeeded")
	}
}
