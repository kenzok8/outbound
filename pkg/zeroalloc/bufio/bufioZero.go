// Copyright 2009 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package bufio implements buffered I/O. It wraps an io.Reader or io.Writer
// object, creating another object (Reader or Writer) that also implements
// the interface but provides buffering and some help for textual I/O.

// bufio with pool

package bufio

import (
	"bytes"
	"errors"
	"io"
	"syscall"

	"github.com/daeuniverse/outbound/pool"
)

const (
	defaultBufSize = 4096
)

var (
	ErrInvalidUnreadByte = errors.New("bufio: invalid use of UnreadByte")
	ErrBufferFull        = errors.New("bufio: buffer full")
	ErrNegativeCount     = errors.New("bufio: negative count")
)

// Buffered input.

// Reader implements buffering for an io.Reader object.
//
// The window (buf) comes from the shared byte pool. A reader made by
// NewReaderSize holds it until Put; a reader made by NewReaderSizeRawConn for
// a socket holds it only while data is buffered or a read is making progress,
// and gives it back to the pool for the duration of a park in the runtime's
// network poller, so an idle connection holds no window at all.
type Reader struct {
	buf      []byte    // the window; nil while a raw reader is parked or after Put
	size     int       // the window's capacity as requested; 0 once the reader has been Put
	raw      *rawState // the socket behind rd, for NewReaderSizeRawConn; nil otherwise
	rd       io.Reader // reader provided by the client
	r, w     int       // buf read and write positions
	err      error
	lastByte int // last byte read for UnreadByte; -1 means invalid
}

// Put releases the backing buffer. The Reader must no longer be used.
func (b *Reader) Put() {
	if b == nil || (b.buf == nil && b.size == 0) {
		return
	}
	if b.buf != nil {
		pool.Put(b.buf)
	}
	*b = Reader{lastByte: -1}
}

const minReadBufferSize = 16
const maxConsecutiveEmptyReads = 100

// NewReaderSize returns a new Reader whose buffer has at least the specified
// size. If the argument io.Reader is already a Reader with large enough
// size, it returns the underlying Reader.
func NewReaderSize(rd io.Reader, size int) *Reader {
	return newReader(rd, size, nil)
}

func newReader(rd io.Reader, size int, raw syscall.RawConn) *Reader {
	// Is it already a Reader?
	if b, ok := rd.(*Reader); ok && b.size >= size {
		return b
	}
	if size < minReadBufferSize {
		size = minReadBufferSize
	}
	b := &Reader{
		buf:      pool.Get(size),
		size:     size,
		rd:       rd,
		lastByte: -1,
	}
	if raw != nil {
		b.raw = newRawState(raw, b)
	}
	return b
}

// rawState is a raw reader's bound socket read (see NewReaderSizeRawConn).
type rawState struct {
	conn syscall.RawConn
	step func(uintptr) bool
	n    int
	err  error
}

// NewReader returns a new Reader whose buffer has the default size.
func NewReader(rd io.Reader) *Reader {
	return NewReaderSize(rd, defaultBufSize)
}

// Size returns the size of the underlying buffer in bytes. It is 0 once the
// reader has been Put.
func (b *Reader) Size() int { return b.size }

// HeldBytes returns the capacity of the window the reader currently holds
// from the pool. It is 0 while a raw reader is parked waiting for the socket
// and after Put.
func (b *Reader) HeldBytes() int { return cap(b.buf) }

// ensure takes a window from the pool when the reader has none: a raw reader
// is left without one by a read that released it before parking and then
// ended in a retryable error, and every reader starts without one only after
// Put, when it must not be used.
func (b *Reader) ensure() {
	if b.buf == nil {
		b.buf = pool.Get(b.size)
	}
}

var errNegativeRead = errors.New("bufio: reader returned negative count from read")

// fill reads a new chunk into the buffer.
func (b *Reader) fill() {
	// Slide existing data to beginning.
	if b.r > 0 {
		copy(b.buf, b.buf[b.r:b.w])
		b.w -= b.r
		b.r = 0
	}

	if b.w == 0 {
		b.ensure()
	}

	if b.w >= len(b.buf) {
		panic("bufio: tried to fill full buffer")
	}

	if b.raw != nil && b.w == 0 {
		// Nothing to carry over: read through the socket, releasing the
		// window for the duration of a park (see readRaw).
		n, err := b.readRaw()
		if err != nil {
			b.err = err
			return
		}
		b.w = n
		return
	}

	// read new data: try a limited number of times.
	for i := maxConsecutiveEmptyReads; i > 0; i-- {
		n, err := b.rd.Read(b.buf[b.w:])
		if n < 0 {
			panic(errNegativeRead)
		}
		b.w += n
		if err != nil {
			b.err = err
			return
		}
		if n > 0 {
			return
		}
	}
	b.err = io.ErrNoProgress
}

func (b *Reader) readErr() error {
	err := b.err
	b.err = nil
	return err
}

// Peek returns the next n bytes without advancing the reader. The bytes stop
// being valid at the next read call. If Peek returns fewer than n bytes, it
// also returns an error explaining why the read is short. The error is
// ErrBufferFull if n is larger than b's buffer size.
//
// Calling Peek prevents a UnreadByte call from succeeding until the next
// read operation.
func (b *Reader) Peek(n int) ([]byte, error) {
	if n < 0 {
		return nil, ErrNegativeCount
	}

	b.lastByte = -1

	if b.r == b.w {
		b.ensure()
	}

	for b.w-b.r < n && b.w-b.r < b.size && b.err == nil {
		b.fill() // b.w-b.r < b.size => buffer is not full
	}

	if n > b.size {
		if b.r == b.w {
			b.ensure() // b.buf is nil after a read that released it before failing
		}
		return b.buf[b.r:b.w], ErrBufferFull
	}

	// 0 <= n <= b.size
	var err error
	if avail := b.w - b.r; avail < n {
		// not enough data in buffer
		n = avail
		err = b.readErr()
		if err == nil {
			err = ErrBufferFull
		}
	}
	return b.buf[b.r : b.r+n], err
}

// Discard skips the next n bytes, returning the number of bytes discarded.
//
// If Discard skips fewer than n bytes, it also returns an error.
// If 0 <= n <= b.Buffered(), Discard is guaranteed to succeed without
// reading from the underlying io.Reader.
func (b *Reader) Discard(n int) (discarded int, err error) {
	if n < 0 {
		return 0, ErrNegativeCount
	}
	if n == 0 {
		return
	}
	remain := n
	for {
		skip := b.Buffered()
		if skip == 0 {
			b.fill()
			skip = b.Buffered()
		}
		if skip > remain {
			skip = remain
		}
		b.r += skip
		remain -= skip
		if remain == 0 {
			return n, nil
		}
		if b.err != nil {
			return n - remain, b.readErr()
		}
	}
}

// Read reads data into p.
// It returns the number of bytes read into p.
// The bytes are taken from at most one Read on the underlying Reader,
// hence n may be less than len(p).
// To read exactly len(p) bytes, use io.ReadFull(b, p).
// At EOF, the count will be zero and err will be io.EOF.
func (b *Reader) Read(p []byte) (n int, err error) {
	n = len(p)
	if n == 0 {
		if b.Buffered() > 0 {
			return 0, nil
		}
		return 0, b.readErr()
	}
	if b.r == b.w {
		if b.err != nil {
			return 0, b.readErr()
		}
		if len(p) >= b.size {
			// Large read, empty buffer.
			// read directly into p to avoid copy.
			n, b.err = b.rd.Read(p)
			if n < 0 {
				panic(errNegativeRead)
			}
			if n > 0 {
				b.lastByte = int(p[n-1])
			}
			return n, b.readErr()
		}
		// One read.
		// Do not use b.fill, which will loop.
		b.r = 0
		b.w = 0
		b.ensure()
		if b.raw != nil {
			n, b.err = b.readRaw()
		} else {
			n, b.err = b.rd.Read(b.buf)
		}
		if n < 0 {
			panic(errNegativeRead)
		}
		if n == 0 {
			return 0, b.readErr()
		}
		b.w += n
	}

	// copy as much as we can
	n = copy(p, b.buf[b.r:b.w])
	b.r += n
	b.lastByte = int(b.buf[b.r-1])
	return n, nil
}

// ReadByte reads and returns a single byte.
// If no byte is available, returns an error.
func (b *Reader) ReadByte() (byte, error) {
	for b.r == b.w {
		if b.err != nil {
			return 0, b.readErr()
		}
		b.fill() // buffer is empty
	}
	c := b.buf[b.r]
	b.r++
	b.lastByte = int(c)
	return c, nil
}

// UnreadByte unreads the last byte. Only the most recently read byte can be unread.
//
// UnreadByte returns an error if the most recent method called on the
// Reader was not a read operation. Notably, Peek is not considered a
// read operation.
func (b *Reader) UnreadByte() error {
	if b.lastByte < 0 || b.r == 0 && b.w > 0 {
		return ErrInvalidUnreadByte
	}
	b.ensure()
	// b.r > 0 || b.w == 0
	if b.r > 0 {
		b.r--
	} else {
		// b.r == 0 && b.w == 0
		b.w = 1
	}
	b.buf[b.r] = byte(b.lastByte)
	b.lastByte = -1
	return nil
}

// ReadSlice reads until the first occurrence of delim in the input,
// returning a slice pointing at the bytes in the buffer.
// The bytes stop being valid at the next read.
// If ReadSlice encounters an error before finding a delimiter,
// it returns all the data in the buffer and the error itself (often io.EOF).
// ReadSlice fails with error ErrBufferFull if the buffer fills without a delim.
// Because the data returned from ReadSlice will be overwritten
// by the next I/O operation, most clients should use
// ReadBytes or ReadString instead.
// ReadSlice returns err != nil if and only if line does not end in delim.
func (b *Reader) ReadSlice(delim byte) (line []byte, err error) {
	if b.r == b.w {
		b.ensure()
	}
	s := 0 // search start index
	for {
		// Search buffer.
		if i := bytes.IndexByte(b.buf[b.r+s:b.w], delim); i >= 0 {
			i += s
			line = b.buf[b.r : b.r+i+1]
			b.r += i + 1
			break
		}

		// Pending error?
		if b.err != nil {
			line = b.buf[b.r:b.w]
			b.r = b.w
			err = b.readErr()
			break
		}

		// Buffer full?
		if b.Buffered() >= b.size {
			b.r = b.w
			line = b.buf
			err = ErrBufferFull
			break
		}

		s = b.w - b.r // do not rescan area we scanned before

		b.fill() // buffer is not full
	}

	// Handle last byte, if any.
	if i := len(line) - 1; i >= 0 {
		b.lastByte = int(line[i])
	}

	return
}

// Buffered returns the number of bytes that can be read from the current buffer.
func (b *Reader) Buffered() int { return b.w - b.r }
