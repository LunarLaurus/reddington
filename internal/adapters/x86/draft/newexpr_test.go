package draft

import (
	"encoding/binary"
	"strings"
	"testing"
)

func word(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }

func TestANewInAnExceptionFrameIsWrittenAsNew(t *testing.T) {
	code := join2(
		[]byte{0x6a, 0xff, 0x68}, word(0x401100), // push -1; push handler
		[]byte{0x64, 0xa1, 0, 0, 0, 0, 0x50, 0x64, 0x89, 0x25, 0, 0, 0, 0, 0x51}, // link the frame; push ecx
		[]byte{0x6a, 0x18}, call(0x401018, 0x401200), []byte{0x83, 0xc4, 0x04}, // push 24; call operator new; add esp, 4
		[]byte{0x89, 0x04, 0x24, 0x85, 0xc0},                                                     // mov [esp], eax; test eax, eax
		[]byte{0xc7, 0x44, 0x24, 0x0c, 0, 0, 0, 0},                                               // the state
		[]byte{0x74, 0x09, 0x8b, 0xc8}, call(0x401031, 0x401220), []byte{0xeb, 0x02, 0x33, 0xc0}, // je; mov ecx, eax; call ctor; jmp; xor eax, eax
		[]byte{0x8b, 0x4c, 0x24, 0x04, 0x64, 0x89, 0x0d, 0, 0, 0, 0, 0x83, 0xc4, 0x10, 0xc3},
	)
	p := program(false, map[uint32][]byte{
		0:     code,
		0x100: join2([]byte{0xb8}, word(0x401120), []byte{0xc3}), // mov eax, FuncInfo
		0x120: join2(word(0x19930520), word(1), word(0x401140)),  // one state
		0x140: join2(word(0xffffffff), word(0x401160)),           // its unwind action
		0x160: join2([]byte{0x8b, 0x45, 0xf0, 0x50}, call(0x401164, 0x401240), []byte{0x59, 0xc3}),
		0x200: {0xc3},
		0x220: {0x8b, 0xc1, 0xc3},
		0x240: {0xc3},
	})
	_, body := drafted(t, p)
	fs, err := p.Draft(0x401000)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body, "new fn_00401220()") || !strings.Contains(fs[0].String(), "struct fn_00401240 : fn_00401200") {
		t.Errorf("%s", fs[0])
	}
}
