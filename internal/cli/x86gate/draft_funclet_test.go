package x86gate

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/x86fixture"
)

func leBytes(v uint32) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, v)
	return b
}

// funcletFixture is a Visual C++ program of four functions. The one at 0x401000 pushes the handler at 0x401014, which loads
// the FuncInfo record at 0x402000, whose unwind map names 0x401010 as a cleanup action: 0x401010 is its funclet. 0x401020
// is a function that no unwind map names. 0x401060 is named by a record that no handler loads, so it
// has no proven parent.
func funcletFixture(t *testing.T) (string, []string) {
	t.Helper()
	dir := t.TempDir()
	text := bytes.Repeat([]byte{0xcc}, 0x80)
	copy(text[0x00:], append(append([]byte{0x68}, leBytes(0x401014)...), 0xc3)) // push handler; ret
	copy(text[0x10:], []byte{0x8b, 0x4d, 0xf0, 0xc3})                           // mov ecx,[ebp-16]; ret
	copy(text[0x14:], append(append([]byte{0xb8}, leBytes(0x402000)...), 0xe9, 0, 0, 0, 0))
	copy(text[0x20:], []byte{0x8b, 0x41, 0x08, 0xc3}) // mov eax,[ecx+8]; ret
	copy(text[0x60:], []byte{0x8b, 0x4d, 0xf0, 0xc3}) // mov ecx,[ebp-16]; ret
	data := make([]byte, 0x100)
	for _, info := range []struct{ at, action uint32 }{{0x402000, 0x401010}, {0x402040, 0x401060}} {
		off := int(info.at - 0x402000)
		copy(data[off:], leBytes(0x19930520))
		copy(data[off+4:], leBytes(1))
		copy(data[off+8:], leBytes(info.at+0x20))
		copy(data[off+0x20:], leBytes(0xffffffff))
		copy(data[off+0x24:], leBytes(info.action))
	}
	rows := "address,end,size,kind\n0x00401000,0x00401006,6,program\n0x00401010,0x00401014,4,program\n" +
		"0x00401020,0x00401024,4,program\n0x00401060,0x00401064,4,program\n"
	list := "[[function]]\nname = \"tl_00400fff\"\nsource = \"src/tl_00400fff.cpp\"\naddress = \"0x00400fff\"\nsize = 1\n" +
		"flags = \"/O1\"\n"
	for name, content := range map[string][]byte{"T.EXE": x86fixture.PEWithData(0x400000, text, data),
		"functions.csv": []byte(rows), "functions.toml": []byte(list)} {
		if os.WriteFile(filepath.Join(dir, name), content, 0o600) != nil {
			t.Fatal("cannot write the fixture")
		}
	}
	return dir, []string{"draft", "--target", "T.EXE", "--table", "functions.csv", "--functions", "functions.toml",
		"--flags", "/O2", "--out", "drafts"}
}

// A function that the program's unwind data proves to be a cleanup funclet of another is not drafted: it is refused with the
// address of the function it belongs to. A function the data does not prove one for is drafted as before.
func TestDraftLeavesOutAnUnwindFunclet(t *testing.T) {
	dir, args := funcletFixture(t)
	t.Chdir(dir)
	var stdout, stderr bytes.Buffer
	if c := run(args, &stdout, &stderr, copyStub{}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	refused, _ := os.ReadFile("drafts/refused.csv")
	if !strings.Contains(string(refused), "0x00401010,4,an unwind funclet of 0x00401000\n") {
		t.Errorf("refused.csv:\n%s", refused)
	}
	fns, err := gate.LoadFunctions("drafts/functions.toml", "")
	if err != nil {
		t.Fatal(err)
	}
	drafted := map[uint32]bool{}
	for _, f := range fns {
		drafted[f.Address] = true
	}
	if drafted[0x401010] {
		t.Error("a funclet was drafted")
	}
	for _, a := range []uint32{0x401020, 0x401060} {
		if !drafted[a] {
			t.Errorf("0x%08x, which is no proven funclet, was not drafted (refused.csv:\n%s)", a, refused)
		}
		if strings.Contains(string(refused), fmt.Sprintf("0x%08x,4,an unwind funclet", a)) {
			t.Errorf("0x%08x is taken for a funclet", a)
		}
	}
}
