package draft

import (
	"strings"
	"testing"
)

// memberProgram is program with the one import at 0x41010c named as given.
func memberProgram(name string, pieces map[uint32][]byte) *Program {
	m := memory{make([]byte, 0x1000)}
	for i := range m.code {
		m.code[i] = 0xcc
	}
	var starts []uint32
	for off, b := range pieces {
		copy(m.code[off:], b)
		starts = append(starts, 0x401000+off)
	}
	return NewProgram(m, starts, map[uint32]string{0x41010c: name}, false)
}

// whole is the draft of the function at 0x401000 with its declarations, on one line.
func whole(t *testing.T, p *Program) string {
	t.Helper()
	fs, err := p.Draft(0x401000)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(strings.Fields(fs[0].String()), " ")
}

// mov ecx,[esp+4]; push 3; call [0x41010c]; ret
var memberCall = []byte{0x8b, 0x4c, 0x24, 0x04, 0x6a, 0x03, 0xff, 0x15, 0x0c, 0x01, 0x41, 0x00, 0xc3}

func TestAConstMemberIsCalledOnItsObjectToo(t *testing.T) {
	got := whole(t, memberProgram("?Get@CThing@@QBEHH@Z", map[uint32][]byte{0: memberCall}))
	if !strings.Contains(got, "return ((class CThing *)p1)->Get(3);") {
		t.Errorf("%s", got)
	}
}

func TestAReferenceArgumentOfAMemberIsPassedByValueOfThePointer(t *testing.T) {
	got := whole(t, memberProgram("?Set@CThing@@QAEXAAVCOther@@@Z", map[uint32][]byte{0: memberCall}))
	for _, want := range []string{"((class CThing *)p1)->Set(*(class COther *)3)", "class COther;",
		"class __declspec(dllimport) CThing { public: void Set(class COther &); };"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in %s", want, got)
		}
	}
}

func TestAMemberThatReturnsAnotherTypeIsCastBackToInt(t *testing.T) {
	got := whole(t, memberProgram("?Flag@CThing@@QAE_NH@Z", map[uint32][]byte{0: memberCall}))
	if !strings.Contains(got, "return (int)((class CThing *)p1)->Flag(3);") {
		t.Errorf("%s", got)
	}
}

func TestAnArgumentOfAnotherTypeIsCastToIt(t *testing.T) {
	got := whole(t, memberProgram("?Put@CThing@@QAEXE@Z", map[uint32][]byte{0: memberCall}))
	if !strings.Contains(got, "->Put((unsigned char)3);") {
		t.Errorf("%s", got)
	}
}

// A function that calls a member while ecx is as it came passes its own object on: it is a method, and the object is
// cast to the class the member's name gives.
func TestAMemberCalledOnTheIncomingECXIsCalledOnTheFunctionsObject(t *testing.T) {
	// push 3; call [0x41010c]; ret
	code := []byte{0x6a, 0x03, 0xff, 0x15, 0x0c, 0x01, 0x41, 0x00, 0xc3}
	got := whole(t, memberProgram("?Add@CThing@@QAEHH@Z", map[uint32][]byte{0: code}))
	if !strings.Contains(got, "(class CThing *)") || !strings.Contains(got, "->Add(3)") {
		t.Fatal(got)
	}
}

// A member that takes more arguments than the function pushed is refused, not drafted with a gap.
func TestAMemberWithMoreArgumentsThanArePushedIsRefused(t *testing.T) {
	_, err := memberProgram("?Add@CThing@@QAEHHH@Z", map[uint32][]byte{0: memberCall}).Draft(0x401000)
	if err == nil || !strings.Contains(err.Error(), "imported class") {
		t.Fatalf("got %v", err)
	}
}

// An import whose name is not a member stays what it was: not called on an object.
func TestAnImportThatIsNoMemberIsNotCalledOnAnObject(t *testing.T) {
	got := whole(t, memberProgram("?Add@NS@CThing@@QAEHH@Z", map[uint32][]byte{0: memberCall}))
	if strings.Contains(got, "->Add") || strings.Contains(got, "dllimport") {
		t.Errorf("%s", got)
	}
}

// A member and its const twin declare the same thing once.
func TestAClassWithAMemberAndItsConstTwinListsItOnce(t *testing.T) {
	// mov ecx,[esp+4]; push 3; call [0x41010c]; mov ecx,[esp+4]; push 3; call [0x410110]; ret
	code := []byte{0x8b, 0x4c, 0x24, 0x04, 0x6a, 0x03, 0xff, 0x15, 0x0c, 0x01, 0x41, 0x00,
		0x8b, 0x4c, 0x24, 0x04, 0x6a, 0x03, 0xff, 0x15, 0x10, 0x01, 0x41, 0x00, 0xc3}
	m := memory{make([]byte, 0x1000)}
	for i := range m.code {
		m.code[i] = 0xcc
	}
	copy(m.code, code)
	p := NewProgram(m, []uint32{0x401000},
		map[uint32]string{0x41010c: "?Add@CThing@@QAEHH@Z", 0x410110: "?Add@CThing@@QBEHH@Z"}, false)
	if got := whole(t, p); strings.Count(got, "int Add(int);") != 1 || !strings.Contains(got, "dllimport") {
		t.Errorf("%s", got)
	}
}
