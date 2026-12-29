package ctors

import (
	"encoding/binary"
	"strings"
	"testing"
)

// le32 appends a 32-bit value.
func le32(b []byte, v uint32) []byte { return binary.LittleEndian.AppendUint32(b, v) }

// flagTail is "test [ebp+0ch],1; je done; push [ebp+8]; call to; pop ecx; done: pop ebp; ret".
func flagTail(b []byte, va, to uint32) []byte {
	b = append(b, 0xf6, 0x45, 0x0c, 0x01, 0x74, 0x09, 0xff, 0x75, 0x08, 0xe8)
	b = le32(b, to-(va+uint32(len(b))+4))
	return append(b, 0x59, 0x5d, 0xc3)
}

func countDown(b []byte) []byte { return append(le32(append(b, 0xa1), 0x5000), 0xff, 0x08) }

func TestReadPlainDtorWrittenWithACall(t *testing.T) {
	const va = 0x1000
	b := countDown([]byte{0x55, 0x8b, 0xec})
	b = append(b, 0x83, 0x7d, 0x08, 0x00, 0x74, 0) // cmp [ebp+8],0; je
	je := len(b) - 1
	b = le32(append(b, 0xe8), 0x2000-(va+uint32(len(b))+5))
	b = flagTail(b, va, 0x3000)
	b[je] = byte(len(b) - 2 - (je + 1))
	d, why := ReadPlainDtor(b, va)
	if why != "" {
		t.Fatal(why)
	}
	src := PlainDtorCandidates(d, va, []string{"-3"})[0].Render(va, len(b))
	for _, want := range []string{"extern void fn_00002000();", "C_00001000::~C_00001000()\n{\n    fn_00002000();\n}"} {
		if !strings.Contains(src, want) {
			t.Errorf("source lacks %q:\n%s", want, src)
		}
	}
	if strings.Contains(src, "symbol=") {
		t.Error("a written destructor needs no symbol line")
	}
}

func TestReadPlainDtorOfTheCompilerWithAnEmptyBaseAndAMember(t *testing.T) {
	const va = 0x1000
	b := []byte{0x55, 0x8b, 0xec, 0x83, 0x7d, 0x08, 0x00, 0x74, 0}
	je := len(b) - 1
	b = countDown(countDown(b))
	b = append(b, 0x6a, 0x02, 0x8b, 0x45, 0x08, 0x83, 0xc0, 0x20, 0x50)
	b = le32(append(b, 0xe8), 0x2000-(va+uint32(len(b))+5))
	b = append(b, 0x83, 0xc4, 0x08)
	b = flagTail(b, va, 0x3000)
	b[je] = byte(len(b) - 2 - (je + 1))
	d, why := ReadPlainDtor(b, va)
	if why != "" {
		t.Fatal(why)
	}
	c := PlainDtorCandidates(d, va, []string{"-3"})[0]
	src := c.Render(va, len(b))
	for _, want := range []string{
		"// symbol=@C_00001000@$bdtr$qv\n", "struct C_00001000 : E0_00001000 {\n    char pad_0[0x20];\n    M_00002000 m_20;\n};",
		"delete g_owned;",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("source lacks %q:\n%s", want, src)
		}
	}
	if s := c.Symbols(); s["@M_00002000@$bdtr$qv"] != 0x2000 || s["__DestructorCountPtr"] != 0x5000 || s["@$bdele$qpv"] != 0x3000 {
		t.Errorf("symbols = %v", s)
	}
}

func TestReadPlainDtorRefusesAPlainFunction(t *testing.T) {
	if _, why := ReadPlainDtor([]byte{0x55, 0x8b, 0xec, 0x5d, 0xc3}, 0x1000); why == "" {
		t.Error("taken")
	}
}
