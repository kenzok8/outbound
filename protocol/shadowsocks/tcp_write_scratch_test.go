package shadowsocks

import (
	"bytes"
	"crypto/rand"
	"io"
	"testing"

	"github.com/daeuniverse/outbound/ciphers"
	"github.com/daeuniverse/outbound/protocol"
)

// TestTCPConnLargeWritesKeepOnlySmallOwnedScratch pins the scratch
// contract: a connection owns encode memory only up to
// maxOwnedWriteFrameSize, larger frames are borrowed per write and leave
// the owned scratch untouched, and the wire stays decryptable across the
// owned/borrowed transitions.
func TestTCPConnLargeWritesKeepOnlySmallOwnedScratch(t *testing.T) {
	conf := ciphers.AeadCiphersConf["aes-256-gcm"]
	masterKey := make([]byte, conf.KeyLen)
	if _, err := rand.Read(masterKey); err != nil {
		t.Fatal(err)
	}
	clientMeta := protocol.Metadata{
		Cipher:   "aes-256-gcm",
		Type:     protocol.MetadataTypeIPv4,
		Hostname: "203.0.113.10",
		Port:     443,
	}
	payloads := [][]byte{
		make([]byte, 2<<10), // owned scratch after the header write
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

	clientMock := &mockConn{}
	client, err := NewTCPConn(clientMock, clientMeta, masterKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Flip after construction: NewTCPConn arms the client's 100ms header
	// flush only when the flag is already set.
	client.metadata.IsClient = true
	for i, p := range payloads {
		if _, err := client.Write(p); err != nil {
			t.Fatalf("write %d (%d bytes): %v", i, len(p), err)
		}
		if cap(client.writeFrame) > maxOwnedWriteFrameSize {
			t.Fatalf("after a %d-byte write the connection owns %d bytes of scratch, want at most %d",
				len(p), cap(client.writeFrame), maxOwnedWriteFrameSize)
		}
	}
	if cap(client.writeFrame) == 0 {
		t.Fatal("the small writes never used the connection-owned scratch")
	}

	server, err := NewTCPConn(&mockConn{readBuf: clientMock.writeBuf}, clientMeta, masterKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := server.ReadMetadata(); err != nil {
		t.Fatal(err)
	}
	want := bytes.Join(payloads, nil)
	got := make([]byte, len(want))
	if _, err := io.ReadFull(server, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("decrypted payload mismatch across owned and borrowed frames")
	}

	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	if client.writeFrame != nil {
		t.Fatal("expected writeFrame to be released on Close")
	}
}
