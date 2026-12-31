package x86gate

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/gate"
	fx "reddington/internal/adapters/x86/x86fixture"
)

func TestAsm16WritesASourceForEachNamedFunction(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	code := make([]byte, 0x20)
	copy(code, []byte{0xa1, 0x10, 0x00, 0xf9, 0xcb})        // Done: mov ax,[0010]; stc; retf
	copy(code[0x10:], []byte{0x33, 0xc0, 0xca, 0x04, 0x00}) // Todo: xor ax,ax; retf 4, no sign of a hand
	exe := fx.NE([]fx.NESegment{{Code: true, Data: code}, {Data: make([]byte, 0x40)}}, nil, nil, nil)
	exe[0x40+0x0e] = 2 // the automatic data segment
	sym := fx.MapSym([]fx.SymSegment{
		{Number: 1, Name: "_TEXT", Symbols: map[string]uint16{"_Done": 0, "_Todo": 0x10}},
		{Number: 2, Name: "_DATA", Symbols: map[string]uint16{"_total": 0x10}},
	})
	for name, body := range map[string][]byte{"G.EXE": exe, "G.SYM": sym} {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var stdout, stderr bytes.Buffer
	c := run([]string{"asm16", "--target", "G.EXE", "--symbols", "G.SYM", "--out", "drafts", "Done", "Todo"},
		&stdout, &stderr, gate.ExecRunner{})
	if c != 0 || !strings.Contains(stdout.String(), "asm16: 1 sources written, 1 refused") ||
		!strings.Contains(stdout.String(), "Todo: its bytes show no sign") {
		t.Fatalf("exit %d, %q %q", c, stdout.String(), stderr.String())
	}
	want := "; 1:0000 OPEN flags=/Mx size=5\n.286\n.MODEL MEDIUM\n.DATA\nEXTRN _total:WORD\n.CODE\nPUBLIC _Done\n_Done PROC FAR\n\tmov ax,_total\n\tstc\n\tret\n_Done ENDP\nEND\n"
	if got, err := os.ReadFile(filepath.Join(dir, "drafts", "Done.asm")); err != nil || string(got) != want {
		t.Errorf("%v\n%q", err, got)
	}
	if _, err := os.Stat(filepath.Join(dir, "drafts", "Todo.asm")); err == nil {
		t.Error("a function with no sign of a hand was written")
	}
}
