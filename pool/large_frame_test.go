package pool

import (
	"bytes"
	"runtime"
	"testing"
)

// The tests pin one P: sync.Pool's per-P private slot is what makes the
// borrow/return pair allocation-free, and a goroutine that migrates between
// Ps between the two calls would not see it. Identity of the handed-back
// frame is deliberately not asserted, since the race detector makes Put
// drop a quarter of the items on purpose.
func pinOneP(t *testing.T) {
	t.Helper()
	prev := runtime.GOMAXPROCS(1)
	t.Cleanup(func() { runtime.GOMAXPROCS(prev) })
}

func TestLargeFrameWindowMatchesRequest(t *testing.T) {
	for _, size := range []int{1, 64, 4096, 32 << 10, MaxLargeFrameCap, MaxLargeFrameCap + 1} {
		f := GetLargeFrame(size)
		if len(f.Bytes()) != size || cap(f.Bytes()) < size {
			t.Fatalf("GetLargeFrame(%d): len = %d, cap = %d", size, len(f.Bytes()), cap(f.Bytes()))
		}
		copy(f.Bytes(), bytes.Repeat([]byte{7}, size))
		f.Put()
		// A later, smaller request is served as an exact window, whether or
		// not it is the same frame.
		small := GetLargeFrame(100)
		if len(small.Bytes()) != 100 {
			t.Fatalf("re-windowed len = %d, want 100", len(small.Bytes()))
		}
		small.Put()
	}
}

func TestLargeFrameOversizeIsNotLentAgain(t *testing.T) {
	pinOneP(t)
	// Leave nothing pooled for the oversize frame to be confused with.
	runtime.GC()
	runtime.GC()
	big := GetLargeFrame(MaxLargeFrameCap + 1)
	if cap(big.Bytes()) != MaxLargeFrameCap+1 {
		t.Fatalf("oversize frame cap = %d, want %d", cap(big.Bytes()), MaxLargeFrameCap+1)
	}
	big.Put()
	// Put drops it; the pool must still serve a normal size afterwards.
	if normal := GetLargeFrame(1 << 10); len(normal.Bytes()) != 1<<10 || cap(normal.Bytes()) > MaxLargeFrameCap {
		t.Fatalf("normal frame len = %d, cap = %d", len(normal.Bytes()), cap(normal.Bytes()))
	} else {
		normal.Put()
	}
}

func TestLargeFrameBorrowReturnHasNoAllocations(t *testing.T) {
	if raceEnabled {
		t.Skip("sync.Pool drops a quarter of the Puts under the race detector, so the pair allocates there by design")
	}
	pinOneP(t)
	// Warm the private slot so the measured run borrows and returns the same
	// frame.
	GetLargeFrame(32 << 10).Put()
	var f *LargeFrame
	allocs := testing.AllocsPerRun(1000, func() {
		f = GetLargeFrame(32 << 10)
		f.Bytes()[0] = 1
		f.Put()
	})
	runtime.KeepAlive(f)
	if allocs != 0 {
		t.Fatalf("GetLargeFrame/Put allocations = %v, want 0", allocs)
	}
}
