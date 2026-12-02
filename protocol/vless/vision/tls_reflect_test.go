package vision

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
	"unsafe"
)

// Vision reaches into the TLS connection for the bytes its Read has already
// buffered. rawInput has had two layouts: a bytes.Buffer value (Go 1.27 and
// upstream uTLS) and a *bytes.Buffer that is pooled while the connection is
// blocked in Read (Go 1.28 and the olicesx/utls fork). Both must resolve to
// the live buffer; anything else is refused before it is dereferenced.
func TestVisionTLSReadBuffersResolveBothRawInputLayouts(t *testing.T) {
	type valueLayout struct {
		input    bytes.Reader
		rawInput bytes.Buffer
	}
	type pointerLayout struct {
		input    bytes.Reader
		rawInput *bytes.Buffer
	}

	value := &valueLayout{}
	value.input.Reset([]byte("application data"))
	value.rawInput.WriteString("raw record")
	fromValue, err := visionTLSReadBuffersFor(reflect.TypeOf(value).Elem(), unsafe.Pointer(value))
	if err != nil {
		t.Fatalf("bytes.Buffer value: %v", err)
	}
	if fromValue.rawInput != &value.rawInput || fromValue.rawInput.String() != "raw record" {
		t.Fatalf("bytes.Buffer value: rawInput resolves to %#v", fromValue.rawInput)
	}
	if got, _ := fromValue.input.ReadByte(); got != 'a' {
		t.Fatalf("bytes.Buffer value: input.ReadByte() = %q", got)
	}

	pointer := &pointerLayout{rawInput: bytes.NewBufferString("raw record")}
	fromPointer, err := visionTLSReadBuffersFor(reflect.TypeOf(pointer).Elem(), unsafe.Pointer(pointer))
	if err != nil {
		t.Fatalf("*bytes.Buffer: %v", err)
	}
	if fromPointer.rawInput != pointer.rawInput || fromPointer.rawInput.String() != "raw record" {
		t.Fatalf("*bytes.Buffer: rawInput resolves to %#v", fromPointer.rawInput)
	}

	// A nil pointer means nothing is buffered, which the Conn already handles.
	pointer.rawInput = nil
	fromNil, err := visionTLSReadBuffersFor(reflect.TypeOf(pointer).Elem(), unsafe.Pointer(pointer))
	if err != nil || fromNil.rawInput != nil {
		t.Fatalf("*bytes.Buffer nil: rawInput = %#v, err = %v", fromNil.rawInput, err)
	}

	type unknownLayout struct {
		input    bytes.Reader
		rawInput *bytes.Reader
	}
	unknown := &unknownLayout{}
	if _, err := visionTLSReadBuffersFor(reflect.TypeOf(unknown).Elem(), unsafe.Pointer(unknown)); err == nil || !strings.Contains(err.Error(), "unexpected") {
		t.Fatalf("unknown layout: err = %v", err)
	}
}
