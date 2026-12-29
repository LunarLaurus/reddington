package gate

import (
	"os"
	"path/filepath"
	"testing"
)

const asmRefusal = "an assembly source in a function with no sign of hand-written code"

// asSource makes f.asm the source of the gated function, and of a when shared, in a pair whose function a holds aCode.
func asSource(t *testing.T, aCode []byte, gated, shared bool) asmPair {
	t.Helper()
	p := newPair(t, aCode, map[string]string{"f.asm": "\tret\n", "a.c": "int a() { return 0; }\n"})
	if shared {
		p.cfg.Functions[0].Source = "f.asm"
	}
	if gated {
		p.cfg.Function = p.cfg.Functions[0]
		p.cfg.Function.Source = "f.asm"
		p.cfg.Functions[0] = p.cfg.Function
	} else {
		p.cfg.Function.Source = "f.asm"
		p.cfg.Functions[1] = p.cfg.Function
	}
	return p
}

func TestAnAssemblySourceWhoseBytesShowNoHandWritingIsRefused(t *testing.T) {
	p := asSource(t, compilerBody, false, false)
	_, stub, err := p.check(t)
	wantRefused(t, "compiler-like bytes", err, stub, "source refused: f.asm: "+asmRefusal)
}

func TestAnAssemblySourceWhoseBytesShowHandWritingIsCompiled(t *testing.T) {
	p := asSource(t, handWrittenBody, true, false)
	_, stub, err := p.check(t)
	if err != nil || stub.name == "" {
		t.Fatalf("err = %v, ran %q; want the source compiled", err, stub.name)
	}
}

// One routine with a sign does not let the others in its file through.
func TestEveryFunctionOfAnAssemblySourceNeedsItsOwnSign(t *testing.T) {
	p := asSource(t, handWrittenBody, false, true)
	_, stub, err := p.check(t)
	wantRefused(t, "f shares the file of a hand-written function", err, stub, asmRefusal)
}

// The rule holds on a 16-bit program too, where the address is a segment and an offset.
func TestASixteenBitAssemblySourceWithNoSignIsRefused(t *testing.T) {
	cfg := workspace16(t, program16(true))
	if err := os.WriteFile("f.asm", []byte("\tret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Function.Source = "f.asm"
	stub := &stubRunner{}
	_, err := Compile(t.Context(), cfg, stub)
	wantRefused(t, "16-bit compiler-like bytes", err, stub, asmRefusal)
}

// MASM 5.10 opens only 8.3 names, so it is given a copy of the source under one, and an 8.3 object name.
func TestAShortNameProgramIsGivenShortNames(t *testing.T) {
	t.Chdir(t.TempDir())
	const long = "src/simantw/asm/EditScrollDownAsm.asm"
	for _, d := range []string{filepath.Dir(long), ".x86gate-1"} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(long, []byte("\tret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	iso, src, err := isolateShort(".x86gate-1", "native", true, long)
	if err != nil {
		t.Fatal(err)
	}
	if src != "S.ASM" || iso.objArg != "OUT.OBJ" || iso.workDir != ".x86gate-1" || iso.tmpDir != "D:/tmp" {
		t.Errorf("source %q, isolation %+v", src, iso)
	}
	if got, err := os.ReadFile(filepath.Join(".x86gate-1", "S.ASM")); err != nil || string(got) != "\tret\n" {
		t.Errorf("copy %q, err %v", got, err)
	}
}
