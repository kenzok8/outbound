//go:build !unix

package bufio

import (
	"io"
	"syscall"
)

// NewReaderSizeRawConn is NewReaderSize: the release-while-parked read path
// needs a plain read(2) on a non-blocking socket and is only wired on Unix
// systems, so elsewhere the reader holds its window while parked as before.
func NewReaderSizeRawConn(rd io.Reader, size int, _ syscall.RawConn) *Reader {
	return newReader(rd, size, nil)
}

// newRawState is never called: no reader is given a socket on this platform.
func newRawState(syscall.RawConn, *Reader) *rawState { return nil }

// readRaw is never called either: raw stays nil.
func (b *Reader) readRaw() (int, error) { return b.rd.Read(b.buf) }
