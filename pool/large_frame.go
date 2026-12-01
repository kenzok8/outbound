package pool

import "sync"

// MaxLargeFrameCap is the largest frame the large-frame pool lends, and the
// largest it takes back. Callers with bigger frames allocate per write, as
// they always did.
const MaxLargeFrameCap = 128 << 10

// LargeFrame is an encode frame borrowed from a process-wide typed
// sync.Pool: too big for a connection to keep as its own scratch, too
// common to allocate per write. Connections keep a small owned scratch for
// the sizes they see most (headers, handshake records, interactive traffic)
// and borrow one of these only for the large frames of a bulk transfer, so
// an idle connection never pins tens of KiB while a busy one still
// allocates nothing per write.
//
// The frame travels through the pool as a pointer, so borrowing and
// returning it allocate nothing: a []byte put into a sync.Pool as an
// interface value would box its header on every Put. Like every sync.Pool
// it is cached per P and emptied by the second GC after its last use,
// which is what keeps it out of the idle-connection footprint. A frame
// must not be touched after Put: another goroutine may hold it.
type LargeFrame struct {
	buf []byte
}

var largeFrames = sync.Pool{New: func() any { return new(LargeFrame) }}

// GetLargeFrame returns a frame whose Bytes window is exactly size bytes.
// A pooled frame too small for size is replaced by a fitting allocation.
func GetLargeFrame(size int) *LargeFrame {
	f := largeFrames.Get().(*LargeFrame)
	if cap(f.buf) < size {
		f.buf = make([]byte, size)
	}
	f.buf = f.buf[:size]
	return f
}

// Bytes is the frame's writable window, valid until Put.
func (f *LargeFrame) Bytes() []byte {
	return f.buf
}

// Put returns the frame to the pool. A frame above MaxLargeFrameCap is left
// for the GC instead of being lent again.
func (f *LargeFrame) Put() {
	if cap(f.buf) > MaxLargeFrameCap {
		return
	}
	largeFrames.Put(f)
}
