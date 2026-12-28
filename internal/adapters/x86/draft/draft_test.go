package draft

import (
	"encoding/binary"
	"errors"
	"math/rand"
	"strings"
	"testing"

	"reddington/internal/csrc"
)

// memory is a program: code from 0x401000, data from 0x410000.
type memory struct{ code []byte }

func (m memory) ReadAt(a uint32, n int) ([]byte, error) {
	if a < 0x401000 || int(a-0x401000)+n > len(m.code) {
		return nil, errors.New("outside")
	}
	return m.code[a-0x401000:][:n], nil
}
func (m memory) Contains(a uint32) bool      { return a >= 0x400000 && a < 0x420000 }
func (m memory) CodeRange() (uint32, uint32) { return 0x401000, 0x410000 }

// program puts pieces of code at their offsets; each is a function.
func program(fast bool, pieces map[uint32][]byte, options ...Option) *Program {
	m := memory{make([]byte, 0x1000)}
	for i := range m.code {
		m.code[i] = 0xcc
	}
	var starts []uint32
	for off, b := range pieces {
		copy(m.code[off:], b)
		starts = append(starts, 0x401000+off)
	}
	return NewProgram(m, starts, map[uint32]string{0x410100: "malloc", 0x410104: "CloseHandle", 0x410108: "strchr", 0x41010c: "?Add@CThing@@QAEHH@Z"}, fast, options...)
}

func call(at, to uint32) []byte {
	b := []byte{0xe8, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(b[1:], to-at-5)
	return b
}

func join2(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// drafted is the first draft of the function at 0x401000, from the opening brace on.
func drafted(t *testing.T, p *Program) (string, string) {
	t.Helper()
	fs, err := p.Draft(0x401000)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		if _, err := csrc.Parse(f.String()); err != nil {
			t.Errorf("a draft does not read back: %v\n%s", err, f)
		}
	}
	s := fs[0].String()
	i := strings.Index(s, "\n{\n")
	return s[:i], strings.Join(strings.Fields(s[i:]), " ")
}

func TestWhatADraftSays(t *testing.T) {
	cases := map[string]struct {
		fast       bool
		code       []byte
		more       map[uint32][]byte
		head, body string
	}{
		"a member of an object": {code: []byte{0x8b, 0x41, 0x08, 0xc3}, // mov eax,[ecx+8]; ret
			head: "struct S1 { int unk0; int unk4; int f8; int fn_00401000(void); };", body: "return this->f8;"},
		"a register argument": {fast: true, code: []byte{0x8d, 0x04, 0x51, 0xc3}, // lea eax,[ecx+edx*2]; ret
			head: "int fn_00401000(int p1, int p2)", body: "return p1 + p2 * 2;"},
		"a branch on the stack argument": {code: []byte{0x8b, 0x44, 0x24, 0x04, 0x85, 0xc0, 0x74, 0x06, 0xb8, 1, 0, 0, 0, 0xc3, 0xb8, 5, 0, 0, 0, 0xc3},
			head: "int fn_00401000(int p1)", body: "if (!p1) { goto L0040100e; } L00401008: return 1; L0040100e: return 5;"},
		"a call and its argument": {code: join2([]byte{0x6a, 0x07}, call(0x401002, 0x401040), []byte{0x83, 0xc4, 0x04, 0xc3}),
			more: map[uint32][]byte{0x40: {0x8b, 0x44, 0x24, 0x04, 0xc3}},
			head: "int fn_00401040(int);", body: "return fn_00401040(7);"},
		"an import": {code: []byte{0x6a, 0x10, 0xff, 0x15, 0x00, 0x01, 0x41, 0x00, 0x59, 0xc3}, // push 16; call [malloc]; pop ecx; ret
			head: `extern "C" __declspec(dllimport) int malloc(int);`, body: "return malloc(0x10);"},
		"an import that pops its argument": {code: []byte{0x6a, 0x01, 0xff, 0x15, 0x04, 0x01, 0x41, 0x00, 0xc3},
			head: `extern "C" __declspec(dllimport) int __stdcall CloseHandle(int);`, body: "return CloseHandle(1);"},
		"a byte of a global, compared": {code: []byte{0x80, 0x3d, 0x00, 0x00, 0x41, 0x00, 0x02, 0x0f, 0x94, 0xc0, 0xc3}, // cmp byte [410000],2; sete al; ret
			head: "extern unsigned char g_00410000;", body: "return g_00410000 == 2;"},
		"an unsigned byte": {code: []byte{0x0f, 0xb6, 0x41, 0x04, 0xc3}, // movzx eax,byte [ecx+4]
			head: "unsigned char f4;", body: "return this->f4;"},
		"an element of an array": {fast: true, code: []byte{0x8b, 0x04, 0x8d, 0x00, 0x00, 0x41, 0x00, 0xc3}, // mov eax,[ecx*4+410000]
			head: "extern int g_00410000[];", body: "return g_00410000[p1];"},
		"a division": {fast: true, code: []byte{0x8b, 0xc1, 0x99, 0x2b, 0xc2, 0xd1, 0xf8, 0xc3}, // mov eax,ecx; cdq; sub eax,edx; sar eax,1; ret
			body: "return p1 / 2;"},
		"a division by a constant": {fast: true, code: []byte{0xb8, 0x79, 0x78, 0x78, 0x78, 0xf7, 0xe9, 0xc1, 0xfa, 0x03, 0x8b, 0xc2, 0xc1, 0xe8, 0x1f, 0x03, 0xc2, 0xc3}, // mov eax,78787879h; imul ecx; sar edx,3; mov eax,edx; shr eax,31; add eax,edx
			body: "return p1 / 0x11;"},
		"a division by a constant whose multiplier is negative": {fast: true, code: []byte{0xb8, 0x93, 0x24, 0x49, 0x92, 0xf7, 0xe9, 0x03, 0xd1, 0xc1, 0xfa, 0x02, 0x8b, 0xc2, 0xc1, 0xe8, 0x1f, 0x03, 0xc2, 0xc3}, // imul ecx; add edx,ecx; sar edx,2
			body: "return p1 / 7;"},
		"a bit that was a bool": {code: []byte{0x66, 0x8b, 0x01, 0x8a, 0xc8, 0xc0, 0xe9, 0x07, 0xf6, 0xc1, 0x01, 0x74, 0x06, 0xb8, 1, 0, 0, 0, 0xc3, 0xb8, 5, 0, 0, 0, 0xc3},
			// mov ax,[ecx]; mov cl,al; shr cl,7; test cl,1; je
			body: "if (!(bool)((this->f0 >> 7) & 1)) { goto L00401013; } L0040100d: return 1; L00401013: return 5;"},
		"a bit of a byte of a wider word": {code: []byte{0x8a, 0x01, 0xc0, 0xe8, 0x07, 0x24, 0x01, 0xc3}, // mov al,[ecx]; shr al,7; and al,1; ret
			body: "return (bool)((*(unsigned short *)&this->f0 >> 7) & 1);"},
		"a bit of a register": {fast: true, code: []byte{0xc1, 0xe9, 0x1e, 0xf6, 0xc1, 0x01, 0x0f, 0x95, 0xc0, 0xc3}, // shr ecx,30; test cl,1; setne al; ret
			body: "return (bool)(((unsigned int)p1 >> 30) & 1);"},
		"a strcmp written in line": {code: []byte{0x8b, 0x44, 0x24, 0x04, 0x53, 0x56, 0x8b, 0x74, 0x24, 0x10, 0x8a, 0x10, 0x8a, 0x1e, 0x8a, 0xca, 0x3a, 0xd3, 0x75, 0x1f, 0x84, 0xc9, 0x74, 0x16, 0x8a, 0x50, 0x01, 0x8a, 0x5e, 0x01, 0x8a, 0xca, 0x3a, 0xd3, 0x75, 0x0f, 0x83, 0xc0, 0x02, 0x83, 0xc6, 0x02, 0x84, 0xc9, 0x75, 0xdc, 0x5e, 0x33, 0xc0, 0x5b, 0xc3, 0x1b, 0xc0, 0x5e, 0x83, 0xd8, 0xff, 0x5b, 0xc3},
			body: "return strcmp((char *)p1, (char *)p2);"},
		"a strcmp whose result is used, with a copy of the code behind it": {code: []byte{0x8b, 0x44, 0x24, 0x04, 0x53, 0x56, 0x8b, 0x74, 0x24, 0x10, 0x8a, 0x10, 0x8a, 0x1e, 0x8a, 0xca, 0x3a, 0xd3, 0x75, 0x28, 0x84, 0xc9, 0x74, 0x16, 0x8a, 0x50, 0x01, 0x8a, 0x5e, 0x01, 0x8a, 0xca, 0x3a, 0xd3, 0x75, 0x18, 0x83, 0xc0, 0x02, 0x83, 0xc6, 0x02, 0x84, 0xc9, 0x75, 0xdc, 0x33, 0xc0, 0x33, 0xc9, 0x85, 0xc0, 0x0f, 0x94, 0xc1, 0x5e, 0x8b, 0xc1, 0x5b, 0xc3, 0x1b, 0xc0, 0x5e, 0x83, 0xd8, 0xff, 0x33, 0xc9, 0x85, 0xc0, 0x0f, 0x94, 0xc1, 0x8b, 0xc1, 0x5b, 0xc3},
			body: "return !strcmp((char *)p1, (char *)p2);"},
		"a memcmp written in line": {code: []byte{0x56, 0x8b, 0x74, 0x24, 0x08, 0x57, 0x8b, 0x7c, 0x24, 0x10, 0xb9, 0x0c, 0x00, 0x00, 0x00, 0x33, 0xc0, 0xf3, 0xa6, 0x5f, 0x5e, 0x74, 0x05, 0x1b, 0xc0, 0x83, 0xd8, 0xff, 0xc3},
			body: "return memcmp((void *)p1, (void *)p2, 0xc);"},
		"one of two numbers": {code: []byte{0x8b, 0x44, 0x24, 0x04, 0xf7, 0xd8, 0x1b, 0xc0, 0x83, 0xe0, 0x03, 0x40, 0xc3},
			body: "return p1 != 0 ? 4 : 1;"},
		"a value or nothing": {code: []byte{0x8b, 0x44, 0x24, 0x04, 0x8b, 0x4c, 0x24, 0x08, 0xf7, 0xd8, 0x1b, 0xc0, 0x23, 0xc1, 0xc3},
			body: "return p1 != 0 ? p2 : 0;"},
		"one of two numbers, by a comparison": {code: []byte{0x8b, 0x44, 0x24, 0x04, 0x83, 0xe8, 0x05, 0xf7, 0xd8, 0x1b, 0xc0, 0x83, 0xe0, 0x20, 0x83, 0xc0, 0x10, 0xc3},
			body: "return p1 != 5 ? 0x30 : 0x10;"},
		"an import of a program whose own functions are __fastcall": {fast: true, code: []byte{0x6a, 0x10, 0xff, 0x15, 0x00, 0x01, 0x41, 0x00, 0x83, 0xc4, 0x04, 0xc3},
			head: `extern "C" __declspec(dllimport) int __cdecl malloc(int);`, body: "return malloc(0x10);"},
		"an import called through a register": {code: []byte{0x56, 0x8b, 0x35, 0x00, 0x01, 0x41, 0x00, 0x6a, 0x01, 0xff, 0xd6, 0x6a, 0x02, 0xff, 0xd6, 0x83, 0xc4, 0x08, 0x5e, 0xc3},
			// push esi; mov esi,[malloc]; push 1; call esi; push 2; call esi; add esp,8; pop esi; ret
			head: `extern "C" __declspec(dllimport) int malloc(int);`, body: "malloc(1); return malloc(2);"},
		"an __int64 argument": {code: join2([]byte{0x8b, 0x44, 0x24, 0x04, 0x99, 0x52, 0x50}, call(0x401007, 0x401040), []byte{0x83, 0xc4, 0x08, 0xc3}),
			more: map[uint32][]byte{0x40: {0x8b, 0x44, 0x24, 0x04, 0x03, 0x44, 0x24, 0x08, 0xc3}}, head: "int fn_00401040(__int64);", body: "return fn_00401040(p1);"},
		"a way out that leaves no value": {fast: true, code: []byte{0x85, 0xc9, 0x74, 0x06, 0xb8, 1, 0, 0, 0, 0xc3, 0xc3},
			body: "if (!p1) { goto L0040100a; } L00401004: return 1; L0040100a: return v0;"}, // test ecx,ecx; je; mov eax,1; ret; ret
		"a value or nothing, by a bit": {fast: true, code: []byte{0x8a, 0x11, 0x80, 0xe2, 0x80, 0xf6, 0xda, 0x1b, 0xd2, 0x23, 0xca, 0x8b, 0xc1, 0xc3},
			body: "return p1->f0 & 0x80 ? p1 : 0;"}, // mov dl,[ecx]; and dl,80h; neg dl; sbb edx,edx; and ecx,edx; mov eax,ecx; ret
		"a byte made a word": {fast: true, code: []byte{0x66, 0x33, 0xc0, 0x8a, 0xc1, 0x66, 0xa3, 0x00, 0x00, 0x41, 0x00, 0xc3},
			body: "g_00410000 = (unsigned char)p1; return (unsigned char)p1;"}, // xor ax,ax; mov al,cl; mov [410000],ax; ret
		"a word that is masked and compared": {fast: true, code: []byte{0x66, 0x8b, 0x01, 0x25, 0xff, 0x0f, 0x00, 0x00, 0x3d, 0x01, 0x08, 0x00, 0x00, 0x0f, 0x94, 0xc0, 0xc3},
			head: "unsigned short f0;", body: "return (p1->f0 & 0xfff) == 0x801;"}, // mov ax,[ecx]; and eax,0fffh; cmp eax,801h; sete al; ret
		"a byte compared as signed": {fast: true, code: []byte{0x80, 0x39, 0x05, 0x0f, 0x9c, 0xc0, 0xc3},
			head: "{ char f0; };", body: "return p1->f0 < 5;"}, // cmp byte [ecx],5; setl al; ret
		"a masked byte above 127": {fast: true, code: []byte{0x8a, 0x01, 0x24, 0x8f, 0x3c, 0x83, 0x0f, 0x94, 0xc0, 0xc3},
			body: "return (p1->f0 & 0x8f) == 0x83;"}, // mov al,[ecx]; and al,8fh; cmp al,83h; sete al; ret
		"an import called with one argument and with two": {code: join2([]byte{0x6a, 1, 0xff, 0x15, 0x00, 0x01, 0x41, 0x00, 0x59, 0x6a, 2, 0x6a, 1, 0xff, 0x15, 0x00, 0x01, 0x41, 0x00, 0x83, 0xc4, 0x08, 0xc3}),
			head: `extern "C" __declspec(dllimport) int malloc(int, ...);`, body: "malloc(1); return malloc(1, 2);"},
		"an import that string.h declares, beside a memcpy in line": {code: []byte{0x56, 0x57, 0xb9, 0x0a, 0, 0, 0, 0xbe, 0x40, 0, 0x41, 0, 0xbf, 0, 0, 0x41, 0, 0xf3, 0xa5, 0x6a, 1, 0x6a, 2, 0xff, 0x15, 0x08, 0x01, 0x41, 0, 0x83, 0xc4, 8, 0x5f, 0x5e, 0xc3},
			head: `extern "C" void *__cdecl memcpy(void *, const void *, unsigned int);`, body: "return strchr(2, 1);"},
		"a flag that is kept and tested": {fast: true, code: []byte{0x8b, 0xc1, 0x8a, 0x0d, 0, 0, 0x41, 0, 0x24, 1, 0x22, 0xc8, 0x88, 0x0d, 0, 0, 0x41, 0, 0x74, 6, 0xb8, 5, 0, 0, 0, 0xc3, 0x33, 0xc0, 0xc3},
			// mov eax,ecx; mov cl,[g]; and al,1; and cl,al; mov [g],cl; je; mov eax,5; ret; xor eax,eax; ret
			body: "g_00410000 &= p1 & 1; if (!g_00410000) { goto L0040101a; } L00401014: return 5; L0040101a: return 0;"},
		"a character that is read once, tested and stored": {fast: true, code: []byte{0x0f, 0xbe, 0x01, 0x85, 0xc0, 0x74, 0x05, 0xa2, 0, 0, 0x41, 0, 0xc3},
			// movsx eax,byte [ecx]; test eax,eax; je; mov [g],al; ret
			body: "v0 = p1->f0; if (!v0) { goto L0040100c; } L00401007: g_00410000 = (char)v0; L0040100c: return v0;"},
		"a truth value": {fast: true, code: []byte{0x8b, 0xc1, 0xf7, 0xd8, 0x1b, 0xc0, 0xf7, 0xd8, 0xc3}, // neg; sbb; neg
			body: "return p1 != 0;"},
		"a local whose address is taken": {code: join2([]byte{0x83, 0xec, 0x08, 0x8d, 0x04, 0x24, 0x50}, call(0x401007, 0x401040),
			[]byte{0x8b, 0x44, 0x24, 0x04, 0x83, 0xc4, 0x0c, 0xc3}), more: map[uint32][]byte{0x40: {0x8b, 0x44, 0x24, 0x04, 0xc3}},
			body: "fn_00401040(&loc8); return loc8.f0;"},
		"a jump to another function": {code: join2([]byte{0x90}, []byte{0xe9, 0x3a, 0, 0, 0}), more: map[uint32][]byte{0x40: {0x33, 0xc0, 0xc3}},
			body: "return fn_00401040();"},
		"the short form of a wide operation": {fast: true, code: []byte{0x8b, 0xc1, 0x0c, 0x80, 0x80, 0xe4, 0xfe, 0xc3}, // mov eax,ecx; or al,0x80; and ah,0xfe; ret
			body: "return (p1 | 0x80) & -0x101;"},
		"a function called with one argument and with two": {code: join2([]byte{0x6a, 1}, call(0x401002, 0x401040), []byte{0x59, 0x6a, 2, 0x6a, 1}, call(0x40100c, 0x401040), []byte{0x83, 0xc4, 0x08, 0xc3}),
			more: map[uint32][]byte{0x40: {0x8b, 0x44, 0x24, 0x04, 0xc3}}, head: "int fn_00401040(int);\nint fn_00401040(int, int);", body: "fn_00401040(1); return fn_00401040(1, 2);"},
		"an argument that waits for the call after the next": {code: join2([]byte{0x6a, 7, 0x6a, 1}, call(0x401004, 0x401040), []byte{0x83, 0xc4, 0x04, 0x50}, call(0x40100d, 0x401050), []byte{0x83, 0xc4, 0x08, 0xc3}),
			more: map[uint32][]byte{0x40: {0x8b, 0x44, 0x24, 0x04, 0xc3}, 0x50: {0x8b, 0x44, 0x24, 0x04, 0x03, 0x44, 0x24, 0x08, 0xc3}}, body: "return fn_00401050(fn_00401040(1), 7);"},
		"two calls that are cleaned up at once": {code: join2([]byte{0x6a, 1}, call(0x401002, 0x401040), []byte{0x6a, 2}, call(0x401009, 0x401040), []byte{0x83, 0xc4, 0x08, 0xc3}),
			more: map[uint32][]byte{0x40: {0x8b, 0x44, 0x24, 0x04, 0xc3}}, body: "fn_00401040(1); return fn_00401040(2);"},
		// mov eax,[ecx+8]; mov esi... : p->f8's bits 0 to 23 get edx: mov eax,[ecx+8]; xor edx,eax; and edx,0xffffff; xor edx,eax; mov [ecx+8],edx; ret
		"a value stored in a bit-field": {fast: true, code: []byte{0x8b, 0x41, 0x08, 0x33, 0xd0, 0x81, 0xe2, 0xff, 0xff, 0xff, 0x00, 0x33, 0xd0, 0x89, 0x51, 0x08, 0xc3},
			head: "struct Bits32_0_24 { unsigned int b : 24; unsigned int high : 8; };", body: "((Bits32_0_24 *)&p1->f8)->b = p2;"},
		"a parameter read as a word and whole": {code: []byte{0x66, 0x8b, 0x44, 0x24, 0x04, 0x66, 0xa3, 0, 0, 0x41, 0, 0x8b, 0x44, 0x24, 0x04, 0xc3},
			head: "int fn_00401000(int p1)", body: "g_00410000 = (short)p1; return p1;"},
		"a written parameter": {code: []byte{0xff, 0x44, 0x24, 0x04, 0x8b, 0x44, 0x24, 0x04, 0xc3}, // inc [esp+4]; mov eax,[esp+4]
			body: "p1 += 1; return p1;"},
	}
	for name, c := range cases {
		pieces := map[uint32][]byte{0: c.code}
		for off, b := range c.more {
			pieces[off] = b
		}
		head, body := drafted(t, program(c.fast, pieces))
		if !strings.Contains(head, c.head) {
			t.Errorf("%s: no %q in\n%s", name, c.head, head)
		}
		if !strings.Contains(body, c.body) {
			t.Errorf("%s: %s, want %s", name, body, c.body)
		}
	}
}

func TestALoopKeepsItsVariables(t *testing.T) {
	// xor eax,eax; test ecx,ecx; je end; L: inc eax; mov ecx,[ecx]; test ecx,ecx; jne L; end: ret
	p := program(true, map[uint32][]byte{0: {0x33, 0xc0, 0x85, 0xc9, 0x74, 0x07, 0x40, 0x8b, 0x09, 0x85, 0xc9, 0x75, 0xf9, 0xc3}})
	head, body := drafted(t, p)
	if !strings.Contains(head, "struct S1 { S1 *f0; };") || strings.Count(body, "goto") != 2 || !strings.Contains(body, "->f0") {
		t.Errorf("%s\n%s", head, body)
	}
}

func TestASwitchIsRead(t *testing.T) {
	// cmp ecx,2; ja other; jmp [ecx*4+0x401030]; three returns; other: ret 9
	code := []byte{0x83, 0xf9, 0x02, 0x77, 0x19, 0xff, 0x24, 0x8d, 0x30, 0x10, 0x40, 0x00,
		0xb8, 5, 0, 0, 0, 0xc3, 0xb8, 6, 0, 0, 0, 0xc3, 0xb8, 7, 0, 0, 0, 0xc3, 0xb8, 9, 0, 0, 0, 0xc3}
	full := make([]byte, 0x3c)
	copy(full, code)
	for i, to := range []uint32{0x40100c, 0x401012, 0x40100c} {
		binary.LittleEndian.PutUint32(full[0x30+4*i:], to)
	}
	_, body := drafted(t, program(true, map[uint32][]byte{0: full}))
	if !strings.Contains(body, "switch (p1) { case 0: case 2: goto L0040100c; case 1: goto L00401012; default: goto L0040101e; }") {
		t.Errorf("%s", body)
	}
}

func TestCasesStandInTheOrderOfTheTable(t *testing.T) {
	// cmp ecx,3; ja other; xor eax,eax; mov al,[ecx+0x401040]; jmp [eax*4+0x401030]; 5; 6; other: 9
	code := []byte{0x83, 0xf9, 0x03, 0x77, 0x1b, 0x33, 0xc0, 0x8a, 0x81, 0x40, 0x10, 0x40, 0x00, 0xff, 0x24, 0x85, 0x30, 0x10, 0x40, 0x00,
		0xb8, 5, 0, 0, 0, 0xc3, 0xb8, 6, 0, 0, 0, 0xc3, 0xb8, 9, 0, 0, 0, 0xc3}
	full := make([]byte, 0x44)
	copy(full, code)
	for i, to := range []uint32{0x40101a, 0x401020, 0x401014} { // the second entry is the default
		binary.LittleEndian.PutUint32(full[0x30+4*i:], to)
	}
	copy(full[0x40:], []byte{2, 1, 0, 2})
	_, body := drafted(t, program(true, map[uint32][]byte{0: full}))
	if !strings.Contains(body, "switch (p1) { case 2: goto L0040101a; default: goto L00401020; case 0: case 3: goto L00401014; }") {
		t.Errorf("%s", body)
	}
	if strings.Contains(body, "if (") {
		t.Errorf("the test of the range is still there: %s", body)
	}
}

// TestTheExceptionChainIsNotAVariable drafts a function that reads and writes fs:[0], the head of the thread's chain of
// exception frames. The compiler writes that frame itself, so the draft has no line for it; other segments are refused.
func TestTheExceptionChainIsNotAVariable(t *testing.T) {
	// mov eax,fs:[0]; mov fs:[0],ecx; mov eax,1; ret
	code := []byte{0x64, 0xa1, 0, 0, 0, 0, 0x64, 0x89, 0x0d, 0, 0, 0, 0, 0xb8, 1, 0, 0, 0, 0xc3}
	head, body := drafted(t, program(true, map[uint32][]byte{0: code}))
	if !strings.Contains(body, "return 1;") || strings.Count(body, ";") != 1 ||
		strings.Contains(head+body, "g_00000000") {
		t.Errorf("%s\n%s", head, body)
	}
	// mov eax,fs:[4]; ret: another field of the thread's block stays refused.
	if _, err := program(true, map[uint32][]byte{0: {0x64, 0xa1, 4, 0, 0, 0, 0xc3}}).Draft(0x401000); err == nil ||
		!strings.Contains(err.Error(), "segment FS") {
		t.Errorf("fs:[4]: error %v, want a refused segment", err)
	}
}

func TestWhatCannotBeReadIsRefusedWithAReason(t *testing.T) {
	for name, c := range map[string]struct {
		code []byte
		why  string
	}{
		"floating point":      {[]byte{0xd9, 0x44, 0x24, 0x04, 0xc3}, "FLD"},
		"a computed jump":     {[]byte{0xff, 0xe0}, "a jump to a computed address"},
		"a saved register":    {[]byte{0x8b, 0x06, 0xc3}, "without a value"},
		"code without an end": {[]byte{0x33, 0xc0, 0xcc}, "out of the function"},
	} {
		_, err := program(true, map[uint32][]byte{0: c.code}).Draft(0x401000)
		if err == nil || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%s: error %v, want %q", name, err, c.why)
		}
	}
	if _, err := program(true, map[uint32][]byte{0: {0xc3}}).Draft(0x401800); !errors.Is(err, ErrUnknown) {
		t.Errorf("no function: error %v", err)
	}
}

// TestNoCodeStopsTheReader drafts bytes that make no sense: every one is drafted or refused, and none stops the program.
func TestNoCodeStopsTheReader(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for i := 0; i < 3000; i++ {
		b := make([]byte, 24)
		_, _ = r.Read(b)
		b[23] = 0xc3
		if files, err := program(i%2 == 0, map[uint32][]byte{0: b, 0x40: {0xc3}}).Draft(0x401000); err == nil && len(files) == 0 {
			t.Fatalf("% x: no draft and no reason", b)
		}
	}
}

// Borland makes a frame with enter when it does not optimise for speed.
func TestEnterMakesAFrame(t *testing.T) {
	// enter 4,0; mov eax,[ebp+8]; mov [ebp-4],eax; mov eax,[ebp-4]; leave; ret 4
	code := []byte{0xc8, 0x04, 0x00, 0x00, 0x8b, 0x45, 0x08, 0x89, 0x45, 0xfc, 0x8b, 0x45, 0xfc, 0xc9, 0xc2, 0x04, 0x00}
	head, body := drafted(t, program(false, map[uint32][]byte{0: code}))
	if !strings.Contains(head, "p1") || !strings.Contains(body, "return") {
		t.Fatalf("%s\n%s", head, body)
	}
}

func TestACleanupLeftToTheFrameIsRead(t *testing.T) {
	// push ebp; mov ebp,esp; mov eax,[ebp+8]; test eax,eax; jne out; push 0x3b; call fail; out: leave; ret 4
	code := join2([]byte{0x55, 0x8b, 0xec, 0x8b, 0x45, 0x08, 0x85, 0xc0, 0x75, 0x07, 0x6a, 0x3b}, call(0x40100c, 0x401040),
		[]byte{0xc9, 0xc2, 0x04, 0x00})
	_, body := drafted(t, program(false, map[uint32][]byte{0: code, 0x40: {0x8b, 0x44, 0x24, 0x04, 0xc3}}))
	if !strings.Contains(body, "fn_00401040(") {
		t.Errorf("%s", body)
	}
}

func TestAnExchangeOfRegistersSwapsTheirValues(t *testing.T) {
	// mov eax,[esp+4]; mov ecx,[esp+8]; xchg eax,ecx; ret
	code := []byte{0x8b, 0x44, 0x24, 0x04, 0x8b, 0x4c, 0x24, 0x08, 0x91, 0xc3}
	_, body := drafted(t, program(false, map[uint32][]byte{0: code}))
	if !strings.Contains(body, "return p2;") {
		t.Errorf("%s", body)
	}
}

func TestAChainOfSubtractionsIsASwitch(t *testing.T) {
	// mov eax,[esp+4]; or eax,eax; jl d; jo d; dec eax; jle low; dec eax; dec eax; jne d; mov eax,7; ret;
	// low: mov eax,5; ret; d: mov eax,9; ret
	code := []byte{0x8b, 0x44, 0x24, 0x04, 0x0b, 0xc0, 0x7c, 0x15, 0x70, 0x13, 0x48, 0x7e, 0x0a, 0x48, 0x48, 0x75, 0x0c,
		0xb8, 7, 0, 0, 0, 0xc3, 0xb8, 5, 0, 0, 0, 0xc3, 0xb8, 9, 0, 0, 0, 0xc3}
	_, body := drafted(t, program(false, map[uint32][]byte{0: code}))
	for _, want := range []string{"switch (p1)", "case 0: case 1:", "case 3:", "default:"} {
		if !strings.Contains(body, want) {
			t.Fatalf("no %q in %s", want, body)
		}
	}
}

func TestAllThatWaitsBeforeTheFrameIsLeftIsTheCalls(t *testing.T) {
	// push ebp; mov ebp,esp; mov eax,[ebp+8]; test eax,eax; jne out; push 3; push 2; push 1; call f; out: leave; ret 4
	code := join2([]byte{0x55, 0x8b, 0xec, 0x8b, 0x45, 0x08, 0x85, 0xc0, 0x75, 0x0b, 0x6a, 0x03, 0x6a, 0x02, 0x6a, 0x01},
		call(0x401010, 0x401040), []byte{0xc9, 0xc2, 0x04, 0x00})
	_, body := drafted(t, program(false, map[uint32][]byte{0: code, 0x40: {0x8b, 0x44, 0x24, 0x04, 0xc3}}))
	if !strings.Contains(body, "fn_00401040(1, 2, 3)") {
		t.Errorf("%s", body)
	}
}

func TestAByteOfAnArgumentIsTheWholeArgument(t *testing.T) {
	// push ebp; mov ebp,esp; test byte [ebp+9],8; jne yes; mov eax,2; leave; ret; yes: mov eax,8; leave; ret
	code := []byte{0x55, 0x8b, 0xec, 0xf6, 0x45, 0x09, 0x08, 0x75, 0x07, 0xb8, 2, 0, 0, 0, 0xc9, 0xc3, 0xb8, 8, 0, 0, 0, 0xc9, 0xc3}
	_, body := drafted(t, program(false, map[uint32][]byte{0: code}))
	if !strings.Contains(body, "p1 & 2048") && !strings.Contains(body, "p1 & 0x800") {
		t.Errorf("%s", body)
	}
}

func TestAZeroTestedTwiceIsNoSwitch(t *testing.T) {
	// push ebp; mov ebp,esp; mov edx,[ebp+8]; or edx,edx; je out; or edx,edx; je out; mov eax,edx; leave; ret;
	// out: sub eax,eax; leave; ret
	code := []byte{0x55, 0x8b, 0xec, 0x8b, 0x55, 0x08, 0x0b, 0xd2, 0x74, 0x0a, 0x0b, 0xd2, 0x74, 0x06, 0x8b, 0xc2, 0xc9,
		0xc2, 0x04, 0x00, 0x2b, 0xc0, 0xc9, 0xc2, 0x04, 0x00}
	_, body := drafted(t, program(false, map[uint32][]byte{0: code}))
	if strings.Contains(body, "switch") || !strings.Contains(body, "return 0") {
		t.Errorf("%s", body)
	}
}

func TestACallThroughTheObjectsTableIsAVirtualMethod(t *testing.T) {
	// mov eax,[esp+4]; push 3; mov ecx,[eax+4]; mov edx,[ecx]; call [edx+4]; ret
	code := []byte{0x8b, 0x44, 0x24, 0x04, 0x6a, 0x03, 0x8b, 0x48, 0x04, 0x8b, 0x11, 0xff, 0x52, 0x04, 0xc3}
	head, body := drafted(t, program(false, map[uint32][]byte{0: code}))
	if !strings.Contains(body, "return p1->f4->vf1(3);") || !strings.Contains(head, "{ virtual void vf0(void); virtual int vf1(int); };") {
		t.Errorf("%s\n%s", head, body)
	}
}

func TestAnImportedMemberIsCalledOnItsObject(t *testing.T) {
	// mov ecx,[esp+4]; push 3; call [0x41010c]; ret
	code := []byte{0x8b, 0x4c, 0x24, 0x04, 0x6a, 0x03, 0xff, 0x15, 0x0c, 0x01, 0x41, 0x00, 0xc3}
	p := program(false, map[uint32][]byte{0: code})
	_, body := drafted(t, p)
	fs, err := p.Draft(0x401000)
	if err != nil {
		t.Fatal(err)
	}
	if all := fs[0].String(); !strings.Contains(body, "return ((class CThing *)p1)->Add(3);") ||
		!strings.Contains(all, "class __declspec(dllimport) CThing { public: int Add(int); };") {
		t.Errorf("%s", all)
	}
}

func TestAnArgumentOfTheNextCallIsNotTheVirtualMethods(t *testing.T) {
	// mov ecx,[esp+4]; push 7; mov eax,[ecx]; call [eax]; push eax; call f; add esp,8; ret
	code := join2([]byte{0x8b, 0x4c, 0x24, 0x04, 0x6a, 0x07, 0x8b, 0x01, 0xff, 0x10, 0x50}, call(0x40100b, 0x401040), []byte{0x83, 0xc4, 0x08, 0xc3})
	_, body := drafted(t, program(false, map[uint32][]byte{0: code, 0x40: {0x8b, 0x44, 0x24, 0x04, 0x03, 0x44, 0x24, 0x08, 0xc3}}))
	if !strings.Contains(body, "fn_00401040(p1->vf0(), 7)") {
		t.Errorf("%s", body)
	}
}

func TestTheOtherMembersOfAClassWithVirtualMethodsKeepTheirPlaces(t *testing.T) {
	// push esi; mov esi,ecx; mov eax,[esi]; call [eax+8]; mov eax,[esi+8]; pop esi; ret
	code := []byte{0x56, 0x8b, 0xf1, 0x8b, 0x06, 0xff, 0x50, 0x08, 0x8b, 0x46, 0x08, 0x5e, 0xc3}
	head, body := drafted(t, program(false, map[uint32][]byte{0: code}))
	if !strings.Contains(body, "this->vf2();") || !strings.Contains(head, "virtual void vf2(void); int unk4; int f8;") && !strings.Contains(head, "virtual int vf2(void); int unk4; int f8;") {
		t.Errorf("%s\n%s", head, body)
	}
}

func TestAVirtualMethodOfAnObjectInAnArrayIsCalledOnItsClass(t *testing.T) {
	// mov eax,[esp+4]; mov ecx,[esp+8]; mov ecx,[eax+ecx*4]; mov eax,[ecx]; call [eax]; ret
	code := []byte{0x8b, 0x44, 0x24, 0x04, 0x8b, 0x4c, 0x24, 0x08, 0x8b, 0x0c, 0x88, 0x8b, 0x01, 0xff, 0x10, 0xc3}
	_, body := drafted(t, program(false, map[uint32][]byte{0: code}))
	if !strings.Contains(body, "((S1 *)((int *)p1)[p2])->vf0()") {
		t.Errorf("%s", body)
	}
}

func TestAFunctionThatCallsItselfHasOneReturnType(t *testing.T) {
	// push [esp+4]; call itself; add esp,4; mov eax,[eax+4]; ret
	code := join2([]byte{0xff, 0x74, 0x24, 0x04}, call(0x401004, 0x401000), []byte{0x83, 0xc4, 0x04, 0x8b, 0x40, 0x04, 0xc3})
	head, body := drafted(t, program(false, map[uint32][]byte{0: code}))
	if !strings.Contains(head, "S1 *fn_00401000(") || !strings.Contains(body, "fn_00401000(p1)->f4") {
		t.Errorf("%s\n%s", head, body)
	}
}

func TestAMaskMadeOfAConditionChoosesAPointer(t *testing.T) {
	// mov edx,[esp+4]; mov cl,[edx]; and cl,80h; neg cl; sbb ecx,ecx; and edx,ecx; mov eax,[edx+8]; ret
	code := []byte{0x8b, 0x54, 0x24, 0x04, 0x8a, 0x0a, 0x80, 0xe1, 0x80, 0xf6, 0xd9, 0x1b, 0xc9, 0x23, 0xd1, 0x8b, 0x42, 0x08, 0xc3}
	_, body := drafted(t, program(false, map[uint32][]byte{0: code}))
	if !strings.Contains(body, "? p1 : 0") || strings.Contains(body, "-(") {
		t.Errorf("%s", body)
	}
}

func TestAStepOfHalfARegisterIsNoted(t *testing.T) {
	// xor cx,cx; inc cx; movsx eax,cx; ret
	fs, err := program(false, map[uint32][]byte{0: {0x66, 0x33, 0xc9, 0x66, 0x41, 0x0f, 0xbf, 0xc1, 0xc3}}).Draft(0x401000)
	if err != nil || !fs[0].Words {
		t.Errorf("%v %v", err, fs)
	}
}

func TestAMemberReadInTwoSizesIsReadThroughACast(t *testing.T) {
	// mov ecx,[esp+4]; mov al,[ecx]; test al,al; je out; mov eax,[ecx]; mov eax,[eax+4]; ret; out: xor eax,eax; ret
	code := []byte{0x8b, 0x4c, 0x24, 0x04, 0x8a, 0x01, 0x84, 0xc0, 0x74, 0x06, 0x8b, 0x01, 0x8b, 0x40, 0x04, 0xc3, 0x33, 0xc0, 0xc3}
	head, body := drafted(t, program(false, map[uint32][]byte{0: code}))
	if !strings.Contains(body, "*)*(int *)p1)->f4") || !strings.Contains(body, "p1->f0") {
		t.Errorf("%s\n%s", head, body)
	}
}

func TestAStepBeforeTheCallThatReadsItStandsInTheCall(t *testing.T) {
	// push esi; push edi; mov edi,[esp+0Ch]; xor esi,esi; again: mov eax,[edi+esi*4]; inc esi; push eax; call f; add esp,4; cmp esi,5; jl again
	loop := func(step func(call []byte) []byte) []byte {
		code := []byte{0x56, 0x57, 0x8b, 0x7c, 0x24, 0x0c, 0x33, 0xf6, 0x8b, 0x04, 0xb7}
		return append(code, step([]byte{0x50})...)
	}
	end := []byte{0x83, 0xc4, 0x04, 0x83, 0xfe, 0x05, 0x7c, 0xee, 0x5f, 0x5e, 0xc3}
	before := loop(func(push []byte) []byte { return join2([]byte{0x46}, push, call(0x40100d, 0x401040), end) })
	_, body := drafted(t, program(false, map[uint32][]byte{0: before, 0x40: {0xc3}}))
	if !strings.Contains(body, "(((int *)p1)[v0++])") || strings.Contains(body, "v0 + 1") || strings.Contains(body, "+= 1") {
		t.Errorf("a step before the call: %s", body)
	}
	// a call that does not read it, with a step of four: add esi,4; push eax
	apart := loop(func(push []byte) []byte {
		return join2([]byte{0x83, 0xc6, 0x04}, push, call(0x40100f, 0x401040), []byte{0x83, 0xc4, 0x04, 0x85, 0xff, 0x7c, 0xed, 0x5f, 0x5e, 0xc3})
	})
	copy(apart[8:], []byte{0x8b, 0x47, 0x04}) // mov eax,[edi+4]
	_, body = drafted(t, program(false, map[uint32][]byte{0: apart, 0x40: {0xc3}}))
	if i, j := strings.Index(body, "v0 += 4"), strings.Index(body, "fn_00401040("); i < 0 || i > j {
		t.Errorf("a step before a call that does not read it: %s", body)
	}
	// the same with the step behind the call
	behind := loop(func(push []byte) []byte { return join2(push, call(0x40100c, 0x401040), []byte{0x46}, end) })
	_, body = drafted(t, program(false, map[uint32][]byte{0: behind, 0x40: {0xc3}}))
	if strings.Contains(body, "++") {
		t.Errorf("a step behind the call: %s", body)
	}
}

func TestACallStaysInItsLoopAndInFrontOfACondition(t *testing.T) {
	// again: push [esp+4]; call f; add esp,4; mov ecx,[g]; test ecx,ecx; jne again; ret
	code := join2([]byte{0xff, 0x74, 0x24, 0x04}, call(0x401004, 0x401040), []byte{0x83, 0xc4, 0x04, 0x8b, 0x0d, 0x00, 0x00, 0x41, 0x00, 0x85, 0xc9, 0x75, 0xea, 0xc3})
	_, body := drafted(t, program(false, map[uint32][]byte{0: code, 0x40: {0xc3}}))
	if !strings.Contains(body, "= fn_00401040(p1)") || strings.Contains(body, "return fn_00401040") {
		t.Errorf("a call in a loop: %s", body)
	}
	// push [esp+4]; call f; add esp,4; mov ecx,[g]; test ecx,ecx; je out; ret; out: mov eax,[g]; ret
	code = join2([]byte{0xff, 0x74, 0x24, 0x04}, call(0x401004, 0x401040), []byte{0x83, 0xc4, 0x04, 0x8b, 0x0d, 0x00, 0x00, 0x41, 0x00, 0x85, 0xc9, 0x74, 0x01, 0xc3, 0xa1, 0x00, 0x00, 0x41, 0x00, 0xc3})
	_, body = drafted(t, program(false, map[uint32][]byte{0: code, 0x40: {0xc3}}))
	if !strings.Contains(body, "= fn_00401040(p1)") || strings.Contains(body, "return fn_00401040") {
		t.Errorf("a call in front of a condition: %s", body)
	}
}

func TestAStepHandedOverOnTwoWaysIsDoneWhereItStands(t *testing.T) {
	// push esi; xor esi,esi; again: cmp esi,5; jge out; inc esi; push 1; call f; add esp,4; test eax,eax; je again; push 2; call f; add esp,4; jmp again; out: pop esi; ret
	code := join2([]byte{0x56, 0x33, 0xf6, 0x83, 0xfe, 0x05, 0x7d, 0x1b, 0x46, 0x6a, 0x01}, call(0x40100b, 0x401040), []byte{0x83, 0xc4, 0x04, 0x85, 0xc0, 0x74, 0xec, 0x6a, 0x02},
		call(0x401019, 0x401040), []byte{0x83, 0xc4, 0x04, 0xeb, 0xe0, 0x5e, 0xc3})
	_, body := drafted(t, program(false, map[uint32][]byte{0: code, 0x40: {0xc3}}))
	if strings.Count(body, "v0 += 1;") != 1 || strings.Contains(body, "v0 = v1") || strings.Index(body, "v0 += 1") > strings.Index(body, "fn_00401040(1)") {
		t.Errorf("%s", body)
	}
}

func TestARunOfStringMovesIsOneAssignment(t *testing.T) {
	// push edi; push esi; mov esi,[esp+16]; mov edi,[esp+12]; movsd; movsd; movsd; pop esi; pop edi; ret
	code := []byte{0x57, 0x56, 0x8b, 0x74, 0x24, 0x10, 0x8b, 0x7c, 0x24, 0x0c, 0xa5, 0xa5, 0xa5, 0x5e, 0x5f, 0xc3}
	head, body := drafted(t, program(false, map[uint32][]byte{0: code}))
	if !strings.Contains(head+body, "struct C12 { int f[3]; };") || !strings.Contains(body, "*(struct C12 *)") {
		t.Errorf("%s\n%s", head, body)
	}
}

func TestAStackObjectCompilerHasNoObjectInECX(t *testing.T) {
	// The callee reads ecx before writing it; its caller sets none.
	pieces := map[uint32][]byte{0: join2(call(0x401000, 0x401040), call(0x401005, 0x401040), []byte{0xC3}), 0x40: {0x8B, 0xC1, 0xC3}}
	if _, err := program(false, pieces).Draft(0x401000); err == nil || err.Error() != "an object is not set" {
		t.Fatalf("by the Microsoft rule: %v", err)
	}
	if _, err := program(false, pieces, StackThis()).Draft(0x401000); err != nil {
		t.Fatalf("with the object on the stack: %v", err)
	}
}

func TestAFunctionMadeWithEnterHasItsArguments(t *testing.T) {
	// enter 4,0; mov eax,[ebp+8]; mov [ebp-4],eax; mov eax,[ebp-4]; leave; ret
	code := []byte{0xC8, 4, 0, 0, 0x8B, 0x45, 0x08, 0x89, 0x45, 0xFC, 0x8B, 0x45, 0xFC, 0xC9, 0xC3}
	if got, _ := drafted(t, program(false, map[uint32][]byte{0: code})); !strings.Contains(got, "int p1") {
		t.Errorf("no argument:\n%s", got)
	}
}

// A stub that jumps through a pointer says nothing about its arguments: with no cleanup behind the call it took them.
func TestAStubTakesTheArgumentsNobodyCleansUp(t *testing.T) {
	// push ebp; mov ebp,esp; cmp [g],-1; je out; push [g]; call stub; out: leave; ret
	code := join2([]byte{0x55, 0x8b, 0xec, 0x83, 0x3d, 0x00, 0x20, 0x41, 0x00, 0xff, 0x74, 0x0b, 0xff, 0x35, 0x00, 0x20, 0x41, 0x00},
		call(0x401012, 0x401040), []byte{0xc9, 0xc3})
	_, body := drafted(t, program(false, map[uint32][]byte{0: code, 0x40: {0xff, 0x25, 0x00, 0x30, 0x41, 0x00}}))
	if !strings.Contains(body, "fn_00401040(") {
		t.Errorf("%s", body)
	}
}

// Two ways that each made a comparison and share the tail that uses it are drafted with a tail each.
func TestAMergedTailThatUsesTheFlagsIsSplit(t *testing.T) {
	// push ebp; mov ebp,esp; mov ecx,[ebp+8]; mov edx,[ecx+4]; or edx,edx; jne other; test byte [ecx+3],16; jmp tail;
	// other: test byte [edx+3],16; tail: setne al; movzx eax,al; leave; ret 4
	code := []byte{0x55, 0x8b, 0xec, 0x8b, 0x4d, 0x08, 0x8b, 0x51, 0x04, 0x0b, 0xd2, 0x75, 0x06, 0xf6, 0x41, 0x03, 0x10,
		0xeb, 0x04, 0xf6, 0x42, 0x03, 0x10, 0x0f, 0x95, 0xc0, 0x0f, 0xb6, 0xc0, 0xc9, 0xc2, 0x04, 0x00}
	_, body := drafted(t, program(false, map[uint32][]byte{0: code}))
	if strings.Count(body, "return") != 2 {
		t.Errorf("%s", body)
	}
}

// A number loaded in one floating-point size and stored in another is an assignment between the two types.
func TestAFloatingPointCopyIsAnAssignment(t *testing.T) {
	// push ebp; mov ebp,esp; mov eax,[ebp+12]; fld tbyte [eax]; mov eax,[ebp+8]; fstp dword [eax]; sub eax,eax; leave; ret 8
	code := []byte{0x55, 0x8b, 0xec, 0x8b, 0x45, 0x0c, 0xdb, 0x28, 0x8b, 0x45, 0x08, 0xd9, 0x18, 0x2b, 0xc0, 0xc9,
		0xc2, 0x08, 0x00}
	_, body := drafted(t, program(false, map[uint32][]byte{0: code}))
	if !strings.Contains(body, "*(float *)") || !strings.Contains(body, "*(long double *)") {
		t.Errorf("%s", body)
	}
}
