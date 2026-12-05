//go:build linux

package vless_test

// A Vision server hands the downlink over to the raw underlay as soon as the
// target emits inner TLS 1.3 application data: the commandPaddingDirect frame
// goes out as one outer TLS record and everything the target sends afterwards
// is written raw on the same TCP connection. When those two writes reach the
// client in one TCP segment, the outer TLS layer has already pulled the raw
// bytes off the socket into its rawInput by the time Vision parses the Direct
// frame, and the handoff must drain them from there.
//
// rawInput is a pooled *bytes.Buffer in Go 1.28 crypto/tls and the olicesx/utls
// fork, re-pointed on every record read, so a handle captured once at NewConn
// time no longer names the buffer that holds those bytes. The utls case below
// drives exactly that layout; the stdlib case pins the embedded-value layout
// the unpatched standard library still has.

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"reflect"
	"syscall"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/vless"
	tls2 "github.com/daeuniverse/outbound/transport/tls"
	utls "github.com/refraction-networking/utls"
)

// setTCPCork toggles TCP_CORK, which holds partial frames back so the direct
// frame and the first raw record leave the server in one segment.
func setTCPCork(c net.Conn, v int) error {
	sc, ok := c.(syscall.Conn)
	if !ok {
		return net.ErrClosed // unreachable on *net.TCPConn
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	if err := rc.Control(func(fd uintptr) {
		serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_CORK, v)
	}); err != nil {
		return err
	}
	return serr
}

// pooledRawInputLayout reports whether the utls connection of this build keeps
// rawInput as a *bytes.Buffer (the olicesx/utls fork) instead of an embedded
// bytes.Buffer value (upstream utls, Go 1.27 crypto/tls).
func pooledRawInputLayout() bool {
	f, ok := reflect.TypeOf(utls.Conn{}).FieldByName("rawInput")
	return ok && f.Type == reflect.TypeOf((*bytes.Buffer)(nil))
}

// startSplitEchoTLSTarget runs an inner TLS 1.3 echo target that answers every
// payload as two separate records with a pause between them: the proxy puts
// the first one in the direct frame and must carry the second one raw.
func startSplitEchoTLSTarget(t *testing.T) net.Addr {
	t.Helper()
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("inner tls listen: %v", err)
	}
	ln := tls.NewListener(rawLn, &tls.Config{
		Certificates: []tls.Certificate{e2eSelfSignedCert(t)},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
	})
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 4096)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						half := n / 2
						if _, werr := c.Write(buf[:half]); werr != nil {
							return
						}
						time.Sleep(60 * time.Millisecond)
						if _, werr := c.Write(buf[half:n]); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()
	return ln.Addr()
}

// serveVisionCorkedDirectRelay behaves like serveVisionDirectTCPRelay, but
// TCP_CORK holds the commandPaddingDirect frame and the first raw record so
// the client receives both in one TCP segment.
func serveVisionCorkedDirectRelay(t *testing.T, cfg *serverConfig, tc *tls.Conn, rawConn net.Conn, br *bufio.Reader, targetAddr string, clientUUID [16]byte) {
	t.Helper()
	target, err := net.DialTimeout("tcp", targetAddr, 10*time.Second)
	if err != nil {
		return
	}
	defer target.Close()
	if err := writeResponseHeader(tc); err != nil {
		return
	}
	reader := &visionFrameReader{br: br, cfg: cfg, wantUUID: clientUUID}
	go func() {
		for {
			cmd, content, err := reader.readFrame()
			if err != nil {
				return
			}
			if _, err := target.Write(content); err != nil {
				return
			}
			if cmd == visionCmdDirect {
				if br.Buffered() > 0 {
					_, _ = io.CopyN(target, br, int64(br.Buffered()))
				}
				_, _ = io.Copy(target, rawConn)
				return
			}
			if cmd == visionCmdEnd {
				_, _ = io.Copy(target, br)
				return
			}
		}
	}()
	first := true
	buf := make([]byte, 32<<10)
	for {
		n, err := target.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			cmd := visionCmdContinue
			if len(chunk) >= 6 && bytes.Equal(chunk[:3], []byte{0x17, 0x03, 0x03}) {
				cmd = visionCmdDirect
			}
			if cmd == visionCmdDirect {
				if err := setTCPCork(rawConn, 1); err != nil {
					t.Errorf("TCP_CORK on: %v", err)
					return
				}
			}
			if werr := writeVisionFrame(tc, first, clientUUID, cmd, chunk, 32); werr != nil {
				return
			}
			first = false
			if cmd == visionCmdDirect {
				// First raw record, still corked, then release both together.
				n, rerr := target.Read(buf)
				if n > 0 {
					if _, werr := rawConn.Write(buf[:n]); werr != nil {
						return
					}
				}
				if err := setTCPCork(rawConn, 0); err != nil {
					t.Errorf("TCP_CORK off: %v", err)
				}
				if n > 0 && rerr == nil {
					_, _ = io.Copy(rawConn, target)
				}
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// newVlessClientDialerTLSImpl is newVlessClientDialer with a selectable
// outer TLS implementation.
func newVlessClientDialerTLSImpl(t *testing.T, proxyAddr, uuid, flow, tlsImpl string) netproxy.Dialer {
	t.Helper()
	direct, _ := dialer.NewDirectDialer(&dialer.ExtraOption{}, false)
	option := &dialer.ExtraOption{
		AllowInsecure:     true,
		TlsImplementation: tlsImpl,
		UtlsImitate:       "chrome_auto",
	}
	tlsDialer, _, err := tls2.NewTls(option, direct, "tls://"+proxyAddr+"?sni=127.0.0.1&allowInsecure=1")
	if err != nil {
		t.Fatalf("tls dialer: %v", err)
	}
	d, err := protocol.NewDialer("vless", tlsDialer, protocol.Header{
		IsClient:     true,
		ProxyAddress: proxyAddr,
		Password:     uuid,
		Feature1:     flow,
	})
	if err != nil {
		t.Fatalf("vless dialer: %v", err)
	}
	return d
}

// TestE2EVlessVisionDirectHandoffDrainsPooledRawInput pins that the
// commandPaddingDirect handoff drains the raw bytes the outer TLS layer
// already holds, whatever rawInput layout the TLS connection uses.
func TestE2EVlessVisionDirectHandoffDrainsPooledRawInput(t *testing.T) {
	targetAddr := startSplitEchoTLSTarget(t).String()

	for _, tlsImpl := range []string{"tls", "utls"} {
		t.Run(tlsImpl, func(t *testing.T) {
			if tlsImpl == "utls" && !pooledRawInputLayout() {
				t.Skip("utls keeps rawInput as an embedded bytes.Buffer here; only the pooled layout re-points it")
			}
			uuidA := "6b3b0a6c-9b7e-4f1d-8c2a-3f5e1d7b9c01"
			cfg := &serverConfig{
				allowedUUIDs: map[[16]byte]struct{}{uuidKey(t, uuidA): {}},
				wantFlow:     vlessFlowVision,
				vision:       true,
			}
			outerRawLn, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("outer listen: %v", err)
			}
			t.Cleanup(func() { _ = outerRawLn.Close() })
			outerTLSConfig := &tls.Config{
				Certificates: []tls.Certificate{e2eSelfSignedCert(t)},
				MinVersion:   tls.VersionTLS13,
				MaxVersion:   tls.VersionTLS13,
			}
			go func() {
				for {
					rawConn, err := outerRawLn.Accept()
					if err != nil {
						return
					}
					go func(rawConn net.Conn) {
						defer rawConn.Close()
						_ = rawConn.SetDeadline(time.Now().Add(serverDeadline))
						tc := tls.Server(rawConn, outerTLSConfig)
						if err := tc.Handshake(); err != nil {
							return
						}
						br := bufio.NewReaderSize(tc, 32<<10)
						rec, err := readVlessRequest(br, cfg)
						if err != nil {
							return
						}
						cfg.stats.addRequest(rec)
						serveVisionCorkedDirectRelay(t, cfg, tc, rawConn, br, targetAddr, rec.uuid)
					}(rawConn)
				}
			}()

			d := newVlessClientDialerTLSImpl(t, outerRawLn.Addr().String(), uuidA, vless.XRV, tlsImpl)
			ctx := deadlineCtx(t)
			tunnelConn, err := d.DialContext(ctx, "tcp", targetAddr)
			if err != nil {
				t.Fatalf("dial tunnel: %v", err)
			}
			defer tunnelConn.Close()

			inner := tls.Client(&netproxy.FakeNetConn{Conn: tunnelConn}, &tls.Config{
				ServerName:         "127.0.0.1",
				InsecureSkipVerify: true,
				MinVersion:         tls.VersionTLS13,
				MaxVersion:         tls.VersionTLS13,
			})
			defer inner.Close()
			if err := inner.HandshakeContext(ctx); err != nil {
				t.Fatalf("inner TLS 1.3 handshake over Vision failed: %v", err)
			}
			if err := inner.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
				t.Fatalf("SetReadDeadline: %v", err)
			}
			msg := bytes.Repeat([]byte("vision-pooled-rawinput"), 4)
			for i := 0; i < 4; i++ {
				if _, err := inner.Write(msg); err != nil {
					t.Fatalf("inner TLS write %d: %v", i, err)
				}
				reply := make([]byte, len(msg))
				if _, err := io.ReadFull(inner, reply); err != nil {
					t.Fatalf("inner TLS read %d over Vision: %v (raw bytes after the direct frame were not handed over)", i, err)
				}
				if !bytes.Equal(reply, msg) {
					t.Fatalf("inner TLS echo mismatch on exchange %d", i)
				}
			}
		})
	}
}
