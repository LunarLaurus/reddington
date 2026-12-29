package gate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	fx "reddington/internal/adapters/x86/x86fixture"
)

// handWrittenBody is a function that holds stc, an instruction the compilers of the era did not write.
var handWrittenBody = []byte{0x55, 0x8b, 0xec, 0xf9, 0x5d, 0xc3}

// compilerBody is six bytes of what a compiler writes.
var compilerBody = []byte{0x55, 0x8b, 0xec, 0x33, 0xc0, 0xc3}

// asmPair is a target holding function a at 0x401000 (its first six bytes) and function f at 0x401010, with sources named
// by the list.
type asmPair struct {
	cfg Config
	a   Function
}

// newPair writes a target with a (aCode) and f (body), the files given, and a function list that names both. f is the
// function gated.
func newPair(t *testing.T, aCode []byte, files map[string]string) asmPair {
	t.Helper()
	code := make([]byte, 0x10, 0x10+len(body))
	copy(code, aCode)
	code = append(code, body...)
	cfg := workspace(t, code, "int f() { return 0; }\n")
	for name, text := range files {
		if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	a := Function{Name: "a", Source: "a.c", Address: 0x401000, Size: len(aCode), Flags: "-3"}
	cfg.Function = Function{Name: "f", Source: "f.cpp", Address: 0x401010, Size: len(body), Flags: "-3"}
	cfg.Functions = []Function{a, cfg.Function}
	return asmPair{cfg: cfg, a: a}
}

func (p asmPair) check(t *testing.T) (Verdict, *stubRunner, error) {
	t.Helper()
	stub := &stubRunner{object: omfWith(body)}
	v, err := Check(context.Background(), p.cfg, stub)
	return v, stub, err
}

func wantRefused(t *testing.T, what string, err error, stub *stubRunner, contains ...string) {
	t.Helper()
	var re *RefusedError
	if !errors.As(err, &re) {
		t.Errorf("%s: err = %v, want a refusal", what, err)
		return
	}
	for _, c := range contains {
		if !strings.Contains(err.Error(), c) {
			t.Errorf("%s: %q lacks %q", what, err.Error(), c)
		}
	}
	if stub.name != "" {
		t.Errorf("%s: the compiler ran", what)
	}
}

const asmSource = "int a() { _asm { stc } }\n"

func TestAFlaggedAssemblySourceDoesNotBlockGatingAnotherFunction(t *testing.T) {
	p := newPair(t, handWrittenBody, map[string]string{"a.c": asmSource})
	v, _, err := p.check(t)
	if err != nil || !v.Same {
		t.Fatalf("f next to a hand-written a.c: verdict = %+v, err = %v", v, err)
	}
}

func TestAnUnflaggedAssemblySourceIsRefusedWheneverTheTreeIsScanned(t *testing.T) {
	p := newPair(t, compilerBody, map[string]string{"a.c": asmSource})
	_, stub, err := p.check(t)
	wantRefused(t, "a.c holds _asm and its function is compiler written", err, stub,
		"source refused: a.c: _asm in a function with no sign of hand-written code (forced assembly is not allowed)")
}

func TestAnAssemblySourceNoFunctionNamesIsRefused(t *testing.T) {
	p := newPair(t, handWrittenBody, map[string]string{"stray.c": asmSource})
	_, stub, err := p.check(t)
	wantRefused(t, "an unlisted source", err, stub, "stray.c: _asm in a function with no sign")
}

func TestAnAssemblySourceWhoseFunctionHasNoSizeIsRefused(t *testing.T) {
	p := newPair(t, handWrittenBody, map[string]string{"a.c": asmSource})
	p.cfg.Functions[0].Size = 0
	_, stub, err := p.check(t)
	wantRefused(t, "an open function", err, stub, "a.c: _asm")
}

func TestInlineAssemblyIsRefusedInAHeaderWhateverTheFunctions(t *testing.T) {
	p := newPair(t, handWrittenBody, map[string]string{"a.h": "inline int g() { __asm { stc } }\n"})
	p.cfg.Functions[0].Source = "a.h" // even a hand-written function that names the header as its source
	_, stub, err := p.check(t)
	wantRefused(t, "a header", err, stub, "a.h: __asm in a function with no sign")
}

func TestAFileOfSeveralFunctionsNeedsThemAllHandWritten(t *testing.T) {
	p := newPair(t, handWrittenBody, map[string]string{"a.c": asmSource})
	second := Function{Name: "a2", Source: "a.c", Address: 0x401010, Size: len(body), Flags: "-3"}
	p.cfg.Functions = append(p.cfg.Functions, second)
	_, stub, err := p.check(t)
	wantRefused(t, "a.c with one compiler-written function", err, stub, "a.c: _asm in a function with no sign")
	p.cfg.Functions[len(p.cfg.Functions)-1].Address = 0x401000
	p.cfg.Functions[len(p.cfg.Functions)-1].Size = len(handWrittenBody)
	if v, _, err := p.check(t); err != nil || !v.Same {
		t.Errorf("a.c with both functions hand written: verdict = %+v, err = %v", v, err)
	}
}

func TestASourceMayNotIncludeASourceThatHoldsAssembly(t *testing.T) {
	p := newPair(t, handWrittenBody, map[string]string{"a.c": asmSource, "f.cpp": "#include \"a.c\"\nint f() { return 0; }\n"})
	_, stub, err := p.check(t)
	wantRefused(t, "an include of a hand-written source", err, stub, "f.cpp: includes a.c")
	// The same through a header, and from another directory.
	p = newPair(t, handWrittenBody, map[string]string{"src/a.c": asmSource, "f.cpp": "#include \"src/a.c\"\nint f() { return 0; }\n"})
	p.cfg.Functions[0].Source = "src/a.c"
	_, stub, err = p.check(t)
	wantRefused(t, "an include of src/a.c", err, stub, "f.cpp: includes src/a.c")
	p = newPair(t, handWrittenBody, map[string]string{"src/a.c": asmSource, "src/b.c": "#include \"a.c\"\n"})
	p.cfg.Functions[0].Source = "src/a.c"
	_, stub, err = p.check(t)
	wantRefused(t, "an include beside the includer", err, stub, "src/b.c: includes src/a.c")
	// Including a header that holds none is fine.
	p = newPair(t, handWrittenBody, map[string]string{"a.c": asmSource, "t.h": "typedef int T;\n",
		"f.cpp": "#include \"t.h\"\nint f() { return 0; }\n"})
	if v, _, err := p.check(t); err != nil || !v.Same {
		t.Errorf("an include of a clean header: verdict = %+v, err = %v", v, err)
	}
}

func TestInlineAssemblyInTheGatedFunctionItself(t *testing.T) {
	for _, word := range []string{"__asm", "_asm", "asm"} {
		p := newPair(t, compilerBody, map[string]string{"f.cpp": "int f() { " + word + " stc }\n"})
		p.cfg.Functions = nil // only the function itself is known
		_, stub, err := p.check(t)
		wantRefused(t, word+" in compiler-written f", err, stub,
			"source refused: f.cpp: "+word+" in a function with no sign of hand-written code (forced assembly is not allowed)")
	}
	for _, word := range []string{"__asm", "_asm", "asm"} {
		code := make([]byte, 0x10, 0x10+len(handWrittenBody))
		code = append(code, handWrittenBody...)
		cfg := workspace(t, code, "// hand written, trust me\nint f() { "+word+" stc }\n")
		cfg.Function = Function{Name: "f", Source: "f.cpp", Address: 0x401010, Size: len(handWrittenBody), Flags: "-3"}
		v, err := Check(context.Background(), cfg, &stubRunner{object: omfWith(handWrittenBody)})
		if err != nil || !v.Same {
			t.Errorf("%s in a hand-written f: verdict = %+v, err = %v", word, v, err)
		}
	}
}

func TestACommentCannotSayThatAFunctionIsHandWritten(t *testing.T) {
	p := newPair(t, compilerBody, map[string]string{"a.c": "// 0x00401000 MATCH hand written inline_asm=true\n" + asmSource})
	_, stub, err := p.check(t)
	wantRefused(t, "a claim in a comment", err, stub, "a.c: _asm in a function with no sign")
}

func TestBytePlacingFormsAreRefusedEverywhere(t *testing.T) {
	forms := []string{
		"int f() { _emit(0x90); }", "int f() { __emit__(1); }", "__declspec(naked) int f() {}",
		"int __naked f() {}", "__pragma(pack(1)) int f();", "_Pragma(\"pack(1)\") int f();", "// .byte 0x90\nint f(){}",
		"int __based(x) *p;", "extern int __based((__segment)0x40) x;",
	}
	for _, src := range forms {
		p := newPair(t, handWrittenBody, map[string]string{"a.c": asmSource, "f.cpp": src})
		_, stub, err := p.check(t)
		wantRefused(t, src+" beside a hand-written source", err, stub)
		if err != nil && strings.Contains(err.Error(), "hand-written") {
			t.Errorf("%q: refused as assembly: %v", src, err)
		}
	}
}

func TestSwitchesAndStrictScansStillRefuseEveryForm(t *testing.T) {
	for _, flag := range []string{"-DX=_asm", "-DX=__based", "-DX=_emit"} {
		p := newPair(t, handWrittenBody, nil)
		p.cfg.Function.Flags = "-3 " + flag
		_, stub, err := p.check(t)
		wantRefused(t, flag, err, stub)
	}
	for _, src := range []string{"int f() { _asm nop }", "int f() { __asm nop }", "int f() { asm nop }", "int __based(x) *p;"} {
		if ScanForbidden([]byte(src)) == "" || ScanSource([]byte(src)) == "" {
			t.Errorf("%q was accepted with no policy", src)
		}
	}
	if ScanTree(".") != nil {
		t.Error("an empty tree was refused")
	}
}

func TestOnlyFilesThatHoldAssemblyAskWhetherTheirFunctionsAreHandWritten(t *testing.T) {
	t.Chdir(t.TempDir())
	for name, text := range map[string]string{"a.c": asmSource, "b.c": "int b() { return 0; }\n", "c.h": "int c;\n"} {
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var asked []string
	policy := TreePolicy{HandWritten: func(rel string) bool { asked = append(asked, rel); return true }}
	if err := ScanTreeWith(".", policy); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 1 || asked[0] != "a.c" {
		t.Errorf("asked about %v, want only a.c", asked)
	}
}

// A file that held assembly (or a based extern) and passed because its function is hand written is never remembered, so
// the scan cache cannot pass it for another scan where assembly is not allowed.
func TestAFileAllowedAsAssemblyIsNeverRememberedClean(t *testing.T) {
	t.Chdir(t.TempDir())
	old := time.Now().Add(-time.Hour)
	writeAt(t, "a.c", asmSource, old)
	writeAt(t, "b.c", "extern int __based(__segname(\"S\")) x;\n", old)
	if runtime.GOOS == "linux" {
		time.Sleep(settleTime + 200*time.Millisecond) // or the cache would not remember anything to begin with
	}
	allow := TreePolicy{BasedExterns: true, HandWritten: func(string) bool { return true }}
	if err := ScanTreeWith(".", allow); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a.c", "b.c"} {
		if knownClean(name) {
			t.Errorf("%s was remembered clean after a scan that allowed it", name)
		}
	}
	if err := ScanTree("."); err == nil {
		t.Error("a strict scan passed files that only the earlier scan allowed")
	}
	deny := TreePolicy{BasedExterns: true, HandWritten: func(string) bool { return false }}
	if err := ScanTreeWith(".", deny); err == nil {
		t.Error("a scan where assembly is not allowed passed the file")
	}
}

// The same file under two function lists: flagged under one, unflagged under the other. It is refused under the unflagged
// one even after a scan that cached the other files, and after a scan that allowed it.
func TestTheSameFileIsDecidedAgainUnderAnotherFunctionList(t *testing.T) {
	p := newPair(t, handWrittenBody, map[string]string{"a.c": asmSource, "b.c": "int b() { return 0; }\n"})
	old := time.Now().Add(-time.Hour)
	for _, name := range []string{"a.c", "b.c"} {
		if err := os.Chtimes(name, old, old); err != nil {
			t.Fatal(err)
		}
	}
	if runtime.GOOS == "linux" {
		time.Sleep(settleTime + 200*time.Millisecond)
	}
	fam := families["borland"]
	flagged := treePolicyFor(fam, p.cfg)
	for i := 0; i < 2; i++ { // the second scan may use whatever the first remembered
		if err := ScanTreeWith(".", flagged); err != nil {
			t.Fatalf("scan %d under the list that flags a.c: %v", i+1, err)
		}
	}
	other := p.cfg
	other.Functions = append([]Function(nil), p.cfg.Functions...)
	other.Functions[0].Address, other.Functions[0].Size = 0x401010, len(body) // a.c now names a compiler-written function
	err := ScanTreeWith(".", treePolicyFor(fam, other))
	if !errors.As(err, new(*RefusedError)) || !strings.Contains(err.Error(), "a.c: _asm in a function with no sign") {
		t.Errorf("under the list that does not flag a.c: err = %v", err)
	}
	if err := ScanTreeWith(".", flagged); err != nil {
		t.Errorf("back under the flagging list: %v", err)
	}
}

// sixteen is a 16-bit program with a function at 1:0010 that is code (a hand-written stc, or a compiler's xor).
func sixteen(t *testing.T, code []byte) Config {
	t.Helper()
	seg1 := make([]byte, 0x40)
	copy(seg1[0x10:], code)
	prog := fx.NE([]fx.NESegment{{Code: true, Data: seg1}, {Data: make([]byte, 0x40)}}, nil, nil, nil)
	cfg := workspace16(t, prog)
	cfg.Function = Function{Name: "F", Symbol: "_F", Source: "f.c", AddressText: "1:0010", Address: 1<<16 | 0x10,
		Size: len(code), Flags: "/AM /G2 /Ox /Gs"}
	cfg.Functions = []Function{cfg.Function}
	return cfg
}

func TestSixteenBitFunctionsAreReadFromTheProgramToo(t *testing.T) {
	_, fam, err := profileFor("msc-7.0", "")
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		code []byte
		ok   bool
	}{
		"stc":              {[]byte{0x55, 0x8b, 0xec, 0xf9, 0x5d, 0xcb}, true},
		"a compiler's xor": {[]byte{0x55, 0x8b, 0xec, 0x33, 0xc0, 0x5d, 0xcb}, false},
		"a long shift":     {[]byte{0xd1, 0xe0, 0xd1, 0xd2, 0xcb}, false},
		"pusha":            {[]byte{0x60, 0x61, 0xcf}, false},
	} {
		cfg := sixteen(t, tc.code)
		if err := os.WriteFile("f.c", []byte("void __far F(void) { _asm stc }\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		err := ScanTreeWith(".", treePolicyFor(fam, cfg))
		if tc.ok && err != nil || !tc.ok && !errors.As(err, new(*RefusedError)) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestBasedExternsAreAllowedForTheSixteenBitFamilyOnly(t *testing.T) {
	want := map[string]bool{"borland": false, "masm16": false, "masm386": false, "ml16": false, "msvc": false, "msc16": true,
		"msc386": false}
	for name, fam := range families {
		allowed, ok := want[name]
		if !ok {
			t.Errorf("family %q is new: say whether the gate checks its based externs", name)
			continue
		}
		if got := treePolicyFor(fam, Config{}).BasedExterns; got != allowed {
			t.Errorf("family %q: BasedExterns = %v, want %v", name, got, allowed)
		}
	}
}

func TestTheBasedExternsKeyGivesNoOtherFamilyBasedExterns(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.WriteFile("f.c", []byte(basedSrc), 0o600); err != nil {
		t.Fatal(err)
	}
	fn := Function{Name: "F", Source: "f.c", BasedExterns: true}
	cfg := Config{Function: fn, Functions: []Function{fn}}
	for name, fam := range families {
		if name == "msc16" {
			continue
		}
		if err := ScanTreeWith(".", treePolicyFor(fam, cfg)); !errors.As(err, new(*RefusedError)) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestOnlyTheDeclarationFormOfABasedExternIsAllowed(t *testing.T) {
	t.Chdir(t.TempDir())
	const decl = "extern unsigned char __based(__segname(\"S\")) a[];\nextern int __based(__segname(\"S\")) b;\n"
	write := func(name, text string) {
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("a.c", decl)
	on := TreePolicy{BasedExterns: true}
	if err := ScanTreeWith(".", on); err != nil {
		t.Errorf("the declarations were refused: %v", err)
	}
	if err := ScanTreeWith(".", TreePolicy{}); err == nil {
		t.Error("the declarations were accepted by a family that does not check them")
	}
	if err := ScanTree("."); err == nil {
		t.Error("the declarations were accepted with no policy")
	}
	if err := os.Remove("a.c"); err != nil {
		t.Fatal(err)
	}
	write("a.h", decl)
	if err := ScanTreeWith(".", on); err == nil {
		t.Error("the declarations were accepted in a header")
	}
	if err := os.Remove("a.h"); err != nil {
		t.Fatal(err)
	}
	for i, src := range []string{
		"int __based(__segname(\"S\")) x;",
		"extern int __based(__segname(\"S\")) x = 1;",
		"extern int __based(__segname(\"S\")) x, y;",
		"extern int __based((__segment)0x40) x;",
		"extern int __based(__segname(\"S\")) *p;",
		"static int __based(__segname(\"_CODE\")) x;",
		"#define D \\\nextern int __based(__segname(\"S\")) x;",
		"#define B __based",
	} {
		write("a.c", src)
		if err := ScanTreeWith(".", on); err == nil {
			t.Errorf("case %d: %q was accepted", i, src)
		}
	}
	write("a.c", decl)
	write("b.c", "#include \"a.c\"\n")
	if err := ScanTreeWith(".", on); err == nil || !strings.Contains(err.Error(), "b.c: includes a.c") {
		t.Errorf("an include of a source with based externs: %v", err)
	}
}

// based16 gates "extern int __based(__segname("S")) x; x = ax;": the selector of S comes from a CONST word the loader fills.
func based16(t *testing.T, selectorSegment uint16, symbolSegment int, source string) Verdict {
	t.Helper()
	return based16With(t, selectorSegment, symbolSegment, source, false)
}

// based16With is based16 with the entry's based_externs key set as given.
func based16With(t *testing.T, selectorSegment uint16, symbolSegment int, source string, key bool) Verdict {
	t.Helper()
	code := []byte{0x8e, 0x06, 0xe2, 0x00, 0x26, 0xa3, 0x10, 0x00, 0xcb}
	seg1 := make([]byte, 0x40)
	copy(seg1[0x10:], code)
	prog := fx.NE([]fx.NESegment{
		{Code: true, Data: seg1},
		{Data: make([]byte, 0x200), Relocs: []fx.NEReloc{
			{Source: fx.NESourceSegment, Flags: fx.NETargetInternal, Sites: []uint16{0xe2}, Target1: selectorSegment},
		}},
		{Data: make([]byte, 0x20)},
		{Data: make([]byte, 0x20)},
	}, nil, nil, nil)
	m := fx.Module16{
		Name: "F", Code: []byte{0x8e, 0x06, 0, 0, 0x26, 0xa3, 0, 0, 0xcb},
		Refs:  []fx.Ref16{{Offset: 2, Loc: fx.OMFOffset16, Segment: "CONST"}, {Offset: 6, Loc: fx.OMFOffset16, Symbol: "_x"}},
		Const: []byte{0, 0}, ConstRefs: []fx.Ref16{{Offset: 0, Loc: fx.OMFSegment, Segment: "FAR"}}, Based: "S",
	}
	cfg := workspace16(t, prog)
	if err := os.WriteFile("f.c", []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Function.Size = len(code)
	cfg.Function.BasedExterns = key
	cfg.Symbols = map[string]uint32{"_F": 1<<16 | 0x10, "_x": uint32(symbolSegment)<<16 | 0x10}
	v, _ := check16Verdict(t, cfg, m)
	return v
}

const basedSrc = "extern int __based(__segname(\"S\")) x;\n"

func TestTheBasedExternsKeyLoadsAndChangesNoVerdict(t *testing.T) {
	const entry = "[[function]]\nname = \"F\"\nsource = \"f.c\"\naddress = \"0x00010010\"\nsize = 9\n"
	for _, key := range []string{"", "based_externs = true\n", "based_externs = false\n"} {
		if _, err := ParseFunctions([]byte(entry + key)); err != nil {
			t.Errorf("%q: %v", key, err)
		}
	}
	for _, other := range []string{"based_extern = true\n", "inline_asms = true\n", "based_externs = \"yes\"\n"} {
		if _, err := ParseFunctions([]byte(entry + other)); err == nil {
			t.Errorf("%q was accepted", other)
		}
	}
	for _, key := range []bool{false, true} {
		wrong := based16With(t, 4, 3, basedSrc, key)
		if wrong.Same || !strings.Contains(wrong.Reason, "based on") {
			t.Errorf("key %v: the program loads another segment: %+v", key, wrong)
		}
		if right := based16With(t, 3, 3, basedSrc, key); !right.Same || right.Masked != 0 {
			t.Errorf("key %v: verdict %+v", key, right)
		}
	}
}

// basedThroughDS gates the same store made through DS: mov ds,[selector]; mov [x],ax. The DS flow and the based extern
// check judge the same reference.
func basedThroughDS(t *testing.T, selectorSegment uint16, symbolSegment int) Verdict {
	t.Helper()
	code := []byte{0x8e, 0x1e, 0xe2, 0x00, 0xa3, 0x10, 0x00, 0xcb}
	seg1 := make([]byte, 0x40)
	copy(seg1[0x10:], code)
	prog := fx.NE([]fx.NESegment{
		{Code: true, Data: seg1},
		{Data: make([]byte, 0x200), Relocs: []fx.NEReloc{
			{Source: fx.NESourceSegment, Flags: fx.NETargetInternal, Sites: []uint16{0xe2}, Target1: selectorSegment},
		}},
		{Data: make([]byte, 0x20)},
		{Data: make([]byte, 0x20)},
	}, nil, nil, nil)
	m := fx.Module16{
		Name: "F", Code: []byte{0x8e, 0x1e, 0, 0, 0xa3, 0, 0, 0xcb},
		Refs:  []fx.Ref16{{Offset: 2, Loc: fx.OMFOffset16, Segment: "CONST"}, {Offset: 5, Loc: fx.OMFOffset16, Symbol: "_x"}},
		Const: []byte{0, 0}, ConstRefs: []fx.Ref16{{Offset: 0, Loc: fx.OMFSegment, Segment: "FAR"}}, Based: "S",
	}
	cfg := workspace16(t, prog)
	if err := os.WriteFile("f.c", []byte(basedSrc), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Function.Size = len(code)
	cfg.Symbols = map[string]uint32{"_F": 1<<16 | 0x10, "_x": uint32(symbolSegment)<<16 | 0x10}
	v, _ := check16Verdict(t, cfg, m)
	return v
}

func TestASixteenBitBasedExternReachedThroughDS(t *testing.T) {
	if v := basedThroughDS(t, 3, 3); !v.Same || v.Masked != 0 {
		t.Fatalf("verdict %+v", v)
	}
	if v := basedThroughDS(t, 4, 3); v.Same || !strings.Contains(v.Reason, "DS") {
		t.Errorf("DS holds another segment than the variable's: %+v", v)
	}
}

func TestASixteenBitBasedExternMustBeInTheSegmentTheProgramLoads(t *testing.T) {
	if v := based16(t, 3, 3, basedSrc); !v.Same || v.Masked != 0 {
		t.Fatalf("verdict %+v", v)
	}
	for name, v := range map[string]Verdict{
		"the program loads another segment":  based16(t, 4, 3, basedSrc),
		"a declared name is not referred to": based16(t, 3, 3, basedSrc+"extern int __based(__segname(\"S\")) y;\n"),
	} {
		if v.Same {
			t.Errorf("%s: SAME: %s", name, v.Reason)
		}
	}
}
