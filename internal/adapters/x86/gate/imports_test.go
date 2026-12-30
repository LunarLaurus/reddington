package gate

import (
	"context"
	"encoding/binary"
	"os"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

// importCall is a program whose only function, at 0x401000, calls its second import through the import table:
// call dword ptr [slot]; ret.
func importCall(t *testing.T) Config {
	t.Helper()
	cfg := workspace(t, []byte{0xc3}, "void f() {}")
	prog := x86fixture.PEProgram(0x400000, 7, 0, "USER32.dll", []string{"GetVersion", "SetWindowPos", "??2@YAPAXI@Z"},
		func(slots []uint32) []byte {
			code := []byte{0xff, 0x15, 0, 0, 0, 0, 0xc3}
			binary.LittleEndian.PutUint32(code[2:], slots[1])
			return code
		})
	if err := os.WriteFile("target.exe", prog, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Function.Size = 7
	return cfg
}

func callThrough(symbol string) []byte {
	return x86fixture.OMF([]x86fixture.Func{{
		Name: "@f$qv", Code: []byte{0xff, 0x15, 0, 0, 0, 0, 0xc3}, Refs: []x86fixture.Ref{{Offset: 2, Symbol: symbol}},
	}})
}

func TestACallThroughTheImportTableIsResolved(t *testing.T) {
	cfg := importCall(t)
	v, err := Check(context.Background(), cfg, &stubRunner{object: callThrough("__imp__SetWindowPos@28")})
	if err != nil || !v.Same || v.Resolved != 1 || v.Masked != 0 {
		t.Fatalf("the program's import: verdict = %+v, err = %v", v, err)
	}
	v, err = Check(context.Background(), cfg, &stubRunner{object: callThrough("__imp__GetVersion@0")})
	if err != nil || v.Same ||
		!strings.Contains(v.Reason, "expected address 0x00410038, the target calls address 0x0041003c") {
		t.Fatalf("another import: verdict = %+v, err = %v", v, err)
	}
	t.Log(v.Reason)
	// A name the program does not import is masked, as before.
	v, err = Check(context.Background(), cfg, &stubRunner{object: callThrough("__imp__MessageBeep@4")})
	if err != nil || v.Same || v.Masked != 4 {
		t.Fatalf("not imported: verdict = %+v, err = %v", v, err)
	}
	// A C++ name is imported as it is decorated.
	got, ok := importAddresses(map[uint32]string{0x410030: "MSVCRT.dll!??2@YAPAXI@Z"})("__imp_??2@YAPAXI@Z")
	if !ok || got != 0x410030 {
		t.Errorf("C++ name: %#x %v", got, ok)
	}
	// A name two DLLs export is left unresolved rather than guessed.
	if _, ok := importAddresses(map[uint32]string{0x410000: "A.dll!f", 0x410010: "B.dll!f"})("__imp__f@0"); ok {
		t.Error("a name two DLLs export was resolved")
	}
	// Only __imp_ names are looked up: a direct call to the function is the import thunk's business.
	if _, ok := importAddresses(map[uint32]string{0x410000: "A.dll!f"})("_f@0"); ok {
		t.Error("a plain name was resolved to an import slot")
	}
}

// MSVCRT.dll exports both exit and _exit. A C call to exit is __imp__exit and must resolve to exit, never to _exit.
func TestAnImportIsNotTakenForTheOneWithAnUnderscoreMore(t *testing.T) {
	both := importAddresses(map[uint32]string{0x1000: "MSVCRT.dll!exit", 0x1004: "MSVCRT.dll!_exit"})
	for name, want := range map[string]uint32{"__imp__exit": 0x1000, "__imp___exit": 0x1004} {
		if got, ok := both(name); !ok || got != want {
			t.Errorf("%s = 0x%x, %v; want 0x%x", name, got, ok, want)
		}
	}
	only := importAddresses(map[uint32]string{0x1004: "MSVCRT.dll!_exit"})
	if got, ok := only("__imp__exit"); ok {
		t.Errorf("__imp__exit resolved to 0x%x in a target that imports only _exit", got)
	}
}

// mspdb60.dll exports its __stdcall functions under their decorated names.
func TestAnImportExportedUnderItsDecoratedNameResolves(t *testing.T) {
	lookup := importAddresses(map[uint32]string{0x1000: "mspdb60.dll!_MREFClose@8"})
	if got, ok := lookup("__imp__MREFClose@8"); !ok || got != 0x1000 {
		t.Errorf("__imp__MREFClose@8 = 0x%x, %v; want 0x1000", got, ok)
	}
}

// A linker may call an import through a jump of its own, so the object names the function and not its table slot.
func TestACallToAnImportsThunkIsResolvedByItsName(t *testing.T) {
	cfg := workspace(t, []byte{0xc3}, "void f() {}")
	// call thunk; ret; thunk: jmp dword ptr [slot].
	prog := x86fixture.PEProgram(0x400000, 12, 0, "USER32.dll", []string{"GetVersion"}, func(slots []uint32) []byte {
		code := []byte{0xe8, 1, 0, 0, 0, 0xc3, 0xff, 0x25, 0, 0, 0, 0}
		binary.LittleEndian.PutUint32(code[8:], slots[0])
		return code
	})
	if err := os.WriteFile("target.exe", prog, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Function.Size = 6
	object := x86fixture.OMF([]x86fixture.Func{{
		Name: "@f$qv", Code: []byte{0xe8, 0, 0, 0, 0, 0xc3}, Refs: []x86fixture.Ref{{Offset: 1, Symbol: "GetVersion", Rel: true}},
	}})
	cfg.SymbolsFromNames = true
	v, err := Check(context.Background(), cfg, &stubRunner{object: object})
	if err != nil || !v.Same || v.Resolved != 1 {
		t.Fatalf("verdict = %+v, err = %v", v, err)
	}
}
