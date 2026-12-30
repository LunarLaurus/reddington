package foreign

import (
	"strings"
	"testing"
)

func drafted(t *testing.T, family, src string) string {
	t.Helper()
	f, err := NewFile(src)
	if err != nil {
		t.Fatal(err)
	}
	h := NewHeader("")
	h.Family = family
	address := func(string) uint32 { return 0x401000 }
	s, err := h.Source(f, Names{address, address})
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(strings.Fields(s.String()), " ")
}

func TestJoinedAndCutValuesBecomeShifts(t *testing.T) {
	got := drafted(t, "borland", "int __cdecl f(int a,int b)\n{\n  a = CONCAT22(a,b);\n  a = CONCAT13((char)a,(uint3)b);\n"+
		"  b = SUB42(CONCAT31(a,b),2);\n  b = SUB21(a,0);\n  return a;\n}\n")
	for _, want := range []string{"<<16)|(unsignedint)(unsignedshort)b", "<<24)|", "&0xffffff", ">>16)", "(unsignedchar)a"} {
		if !strings.Contains(strings.ReplaceAll(got, " ", ""), want) {
			t.Errorf("no %q in %s", want, got)
		}
	}
	if strings.Contains(got, "CONCAT") || strings.Contains(got, "SUB") {
		t.Errorf("left over: %s", got)
	}
}

func TestAValueWiderThanAWordIsRefused(t *testing.T) {
	f, err := NewFile("int __cdecl f(int a,int b)\n{\n  return CONCAT44(a,b);\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	address := func(string) uint32 { return 0x401000 }
	if _, err := NewHeader("").Source(f, Names{address, address}); err == nil {
		t.Fatal("a 64 bit value was drafted")
	}
}

func TestACallThroughAnObjectsTableIsAVirtualCall(t *testing.T) {
	src := "int __cdecl f(int *o,int a)\n{\n  return (**(code **)(*o + 8))(o,a);\n}\n"
	for _, family := range []string{"borland", "msvc"} {
		got := strings.ReplaceAll(drafted(t, family, src), " ", "")
		for _, want := range []string{"virtualvoidv1();virtualintv2(int);", "((V2_1*)o)->v2((int)a)"} {
			if !strings.Contains(got, want) {
				t.Errorf("%s: no %q in %s", family, want, got)
			}
		}
	}
	// without the object among the arguments it is the call of a method only where the object goes in a register
	plain := "int __cdecl f(int *o,int a)\n{\n  return (**(code **)(*o + 8))(a);\n}\n"
	if got := drafted(t, "borland", plain); strings.Contains(got, "virtual") {
		t.Errorf("borland: %s", got)
	}
	if got := drafted(t, "msvc", plain); !strings.Contains(got, "virtual") {
		t.Errorf("msvc: %s", got)
	}
}

func TestWhatOnlyADecompilerNamesGetsADeclaration(t *testing.T) {
	src := "int __cdecl f(CWidget *w,int a)\n\n{\n  CThing *t;\n  t = (CThing *)0x0;\n  thunk_FUN_00402000(s_hello_00410020,&LAB_00401010,FLOAT_00410030);\n" +
		"  DAT_00410040 = *DAT_00410050;\n  (*DAT_00410060)(a);\n  return w;\n}\n"
	got := strings.ReplaceAll(drafted(t, "msvc", src), " ", "")
	for _, want := range []string{"typedefcharCThing;", "typedefcharCWidget;", "&g_00410020", "&g_00401010", "externfloatg_00410030;",
		"externint*g_00410050;", "externfunction_pointerg_00410060;", "t=0;", "return(int)w;"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in %s", want, got)
		}
	}
	if strings.Contains(got, "thunk") || strings.Contains(got, "LAB") {
		t.Errorf("left over: %s", got)
	}
}

func TestALocalCalledThisIsALocal(t *testing.T) {
	got := drafted(t, "msvc", "void __cdecl f(void)\n\n{\n  int *this;\n  this = (int *)0x0;\n  *this = 1;\n  return;\n}\n")
	if !strings.Contains(got, "self_") {
		t.Error(got)
	}
}

func TestBorlandSpellsWhatItHasInstructionsFor(t *testing.T) {
	src := "int __cdecl f(int new,int a)\n{\n  new = new + 1;\n  a = a + -4;\n  a = a - 1;\n  return (new ^ new >> 0x1f) - (new >> 0x1f) + (CHAR)a;\n}\n"
	got := strings.ReplaceAll(drafted(t, "borland", src), " ", "")
	for _, want := range []string{"new_++;", "a=a-4;", "a--;", "__abs__(new_)", "(char)a"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in %s", want, got)
		}
	}
	if msvc := drafted(t, "msvc", src); strings.Contains(msvc, "__abs__") || strings.Contains(msvc, "++") {
		t.Errorf("msvc: %s", msvc)
	}
}

func TestAnUnwindFrameBecomesADeclaredObject(t *testing.T) {
	src := "void __cdecl f(void)\n\n{\n  void *local_c;\n  undefined *puStack_8;\n  CString local_10 [4];\n  local_c = ExceptionList;\n  puStack_8 = &LAB_00401000;\n" +
		"  ExceptionList = &local_c;\n  CString::CString((CString *)&local_10);\n  CString::~CString((CString *)&local_10);\n  ExceptionList = local_c;\n  return;\n}\n"
	file, err := NewFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if got := text(file.body); !file.Unwind || !strings.Contains(got, "CString local_10 ;") && !strings.Contains(got, "CString local_10;") || strings.Contains(got, "ExceptionList") {
		t.Fatal(file.Unwind, got)
	}
}

func TestAnImportedMemberIsCalledOnItsObject(t *testing.T) {
	f, err := NewFile("void __cdecl f(void *o)\n{\n  CThing::Set(o,1);\n  CThing::Get();\n  Make(2);\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	h := NewHeader("")
	h.Family = "msvc"
	for _, n := range []string{"?Set@CThing@@QAEXH@Z", "?Get@CThing@@SAPAVCOther@@XZ", "?Make@@YAHH@Z"} {
		h.Import(n)
	}
	address := func(string) uint32 { return 0x401000 }
	s, err := h.Source(f, Names{address, address})
	if err != nil {
		t.Fatal(err)
	}
	got := strings.ReplaceAll(strings.Join(strings.Fields(s.String()), " "), " ", "")
	for _, want := range []string{"((CThing*)o)->Set(1)", "CThing::Get()", "__declspec(dllimport)", "classCOther;"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in %s", want, got)
		}
	}
	if strings.Contains(got, "typedefcharCThing") {
		t.Errorf("declared twice: %s", got)
	}
}

func TestAFirstDraftStandsInForWhatHasNoC(t *testing.T) {
	f, err := NewFile("int __cdecl f(int a)\n{\n  return (int)SBORROW4(a,1) + CONCAT44(a,a);\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	h := NewHeader("")
	h.Unknown = true
	address := func(string) uint32 { return 0x401000 }
	s, err := h.Source(f, Names{address, address})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.ReplaceAll(s.String(), " ", ""); !f.Approximated || !strings.Contains(got, "SBORROW4(") || !strings.Contains(got, "intSBORROW4(...);") {
		t.Fatal(f.Approximated, got)
	}
}

func TestAByteResultOfMsvcIsAChar(t *testing.T) {
	for name, c := range map[string]struct{ src, want string }{
		"the low byte of a word": {"int __cdecl f(int a)\n{\n  return CONCAT31(a,1);\n}\n", "return (char)1;"},
		"only 0 and 1":           {"int __cdecl f(int a)\n{\n  if (a) { return 1; }\n  return 0;\n}\n", "char __cdecl"},
		"a loaded byte":          {"bool __cdecl f(int a)\n{\n  return (bool)*(byte *)(a + 4);\n}\n", "return *(char *)"},
	} {
		got := strings.ReplaceAll(drafted(t, "msvc", c.src), " ", "")
		if !strings.Contains(got, strings.ReplaceAll(c.want, " ", "")) || !strings.HasPrefix(got, "char") {
			t.Errorf("%s: %s", name, got)
		}
		if borland := drafted(t, "borland", c.src); strings.HasPrefix(borland, "char") {
			t.Errorf("%s: borland too: %s", name, borland)
		}
	}
}
