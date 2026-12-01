package shadowsocks_2022

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"testing"

	"github.com/daeuniverse/outbound/ciphers"
	"github.com/daeuniverse/outbound/common"
	"github.com/daeuniverse/outbound/protocol/shadowsocks"
	"github.com/daeuniverse/outbound/protocol/socks5"
)

// decodeClientStream decodes a client request stream the way a server
// does, independently of the writer: salt, fixed header, first variable
// header (address, length, initial payload), then length/payload blocks.
func decodeClientStream(t *testing.T, uPSK []byte, conf *ciphers.CipherConf2022, wire []byte) []byte {
	t.Helper()
	if len(wire) < conf.SaltLen {
		t.Fatalf("short stream: %d bytes", len(wire))
	}
	aead, err := CreateCipher(uPSK, wire[:conf.SaltLen], conf)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, conf.NonceLen)
	wire = wire[conf.SaltLen:]
	open := func(n int) []byte {
		t.Helper()
		if len(wire) < n+conf.TagLen {
			t.Fatalf("truncated stream: %d bytes left, need %d", len(wire), n+conf.TagLen)
		}
		plain, err := aead.Open(nil, nonce, wire[:n+conf.TagLen], nil)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		common.BytesIncLittleEndian(nonce)
		wire = wire[n+conf.TagLen:]
		return plain
	}
	fixed := open(11)
	if fixed[0] != HeaderTypeClientStream {
		t.Fatalf("header type = %d, want %d", fixed[0], HeaderTypeClientStream)
	}
	varHeader := open(int(binary.BigEndian.Uint16(fixed[9:11])))
	// The variable header is the target address, a two-byte length field
	// and the initial payload; the address type tells its length.
	var plaintext []byte
	switch socks5.AddressType(varHeader[0]) {
	case socks5.AddressTypeIPv4:
		plaintext = append(plaintext, varHeader[7+2:]...)
	case socks5.AddressTypeIPv6:
		plaintext = append(plaintext, varHeader[19+2:]...)
	case socks5.AddressTypeDomain:
		plaintext = append(plaintext, varHeader[1+1+int(varHeader[1])+2:]...)
	default:
		t.Fatalf("address type = %d", varHeader[0])
	}
	for len(wire) > 0 {
		length := open(2)
		plaintext = append(plaintext, open(int(binary.BigEndian.Uint16(length)))...)
	}
	return plaintext
}

// TestTCPConnLargeWritesKeepOnlySmallOwnedScratch pins the scratch
// contract: a connection owns encode memory only up to
// maxOwnedWriteFrameSize, larger frames are borrowed per write and leave
// the owned scratch untouched, and the wire decodes to the payload across
// the owned/borrowed transitions.
func TestTCPConnLargeWritesKeepOnlySmallOwnedScratch(t *testing.T) {
	conf := ciphers.Aead2022CiphersConf["2022-blake3-aes-128-gcm"]
	psk := analysisPSKList(1, conf.KeyLen)
	core, err := NewSS2022Core(conf, psk, psk[0])
	if err != nil {
		t.Fatal(err)
	}
	addr, err := socks5.AddressFromString("203.0.113.10:443")
	if err != nil {
		t.Fatal(err)
	}
	payloads := [][]byte{
		make([]byte, 2<<10), // small enough to be the owned scratch even on the first write
		make([]byte, 32<<10),
		make([]byte, 64<<10),
		make([]byte, 3<<10),
	}
	for i, p := range payloads {
		if _, err := rand.Read(p); err != nil {
			t.Fatal(err)
		}
		payloads[i] = p
	}

	rec := &wbBatchNetConn{}
	conn := NewTCPConn(rec, core, shadowsocks.NewRandomSaltGenerator(conf.SaltLen), addr, nil).(*TCPConn)
	var wire []byte
	for i, p := range payloads {
		if n, err := conn.Write(p); err != nil || n != len(p) {
			t.Fatalf("write %d (%d bytes) = %d, %v", i, len(p), n, err)
		}
		wire = append(wire, rec.datagram(i)...)
		if cap(conn.writeFrame) > maxOwnedWriteFrameSize {
			t.Fatalf("after a %d-byte write the connection owns %d bytes of scratch, want at most %d",
				len(p), cap(conn.writeFrame), maxOwnedWriteFrameSize)
		}
	}
	if cap(conn.writeFrame) == 0 {
		t.Fatal("the small steady-state write never used the connection-owned scratch")
	}

	if got, want := decodeClientStream(t, core.UPSK(), conf, wire), bytes.Join(payloads, nil); !bytes.Equal(got, want) {
		t.Fatalf("decoded %d bytes, want %d", len(got), len(want))
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if conn.writeFrame != nil {
		t.Fatal("expected writeFrame to be released on Close")
	}
}
