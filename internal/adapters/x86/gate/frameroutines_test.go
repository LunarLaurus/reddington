package gate

import "testing"

func TestFrameHandlerIsReadFromEitherPrologue(t *testing.T) {
	pushed := []byte{0x64, 0xa1, 0, 0, 0, 0, 0x6a, 0xff, 0x68, 0x78, 0x56, 0x34, 0x12, 0x50}
	called := []byte{0xb8, 0x78, 0x56, 0x34, 0x12, 0xe8, 0, 0, 0, 0}
	for _, code := range [][]byte{pushed, called} {
		if got := frameHandler(code); got != 0x12345678 {
			t.Errorf("%x: handler %#x", code, got)
		}
	}
	if got := frameHandler([]byte{0x55, 0x8b, 0xec, 0xc3}); got != 0 {
		t.Errorf("a function with no frame has handler %#x", got)
	}
}
