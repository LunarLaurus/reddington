package draft

import (
	"strings"
	"testing"
)

func TestAnExceptionFrameIsFollowedAndNotWritten(t *testing.T) {
	code := []byte{
		0x6a, 0xff, // push -1
		0x68, 0x00, 0x20, 0x40, 0x00, // push handler
		0x64, 0xa1, 0, 0, 0, 0, // mov eax, fs:[0]
		0x50,                         // push eax
		0x64, 0x89, 0x25, 0, 0, 0, 0, // mov fs:[0], esp
		0xc7, 0x44, 0x24, 0x08, 0, 0, 0, 0, // mov dword [esp+8], 0: the state
		0x8b, 0x4c, 0x24, 0x00, // mov ecx, [esp]
		0xb8, 0x07, 0, 0, 0, // mov eax, 7
		0x64, 0x89, 0x0d, 0, 0, 0, 0, // mov fs:[0], ecx
		0x83, 0xc4, 0x0c, // add esp, 12
		0xc3,
	}
	_, body := drafted(t, program(false, map[uint32][]byte{0: code}))
	if !strings.Contains(body, "return 7;") || strings.Contains(body, "=") {
		t.Errorf("%s", body)
	}
}
