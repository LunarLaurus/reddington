package classes

import (
	"strings"
	"testing"

	"reddington/internal/adapters/x86/demangle"
	"reddington/internal/adapters/x86/family"
)

// A decorated name is the program's bytes, and the header is compiled. No name that is not plain reaches its code.
func TestHeadersWriteNoNameThatIsNotPlain(t *testing.T) {
	const hostile = "x;\n#include \"y\"\\"
	method := func(name string, uses ...demangle.Use) *Method {
		return &Method{Slot: -1, Sym: demangle.Symbol{Name: name, Return: "void", Access: "public", Uses: uses}}
	}
	rep := &Report{Classes: []*Class{
		{Name: hostile},
		{Name: "geo::" + hostile},
		{Name: "Shape", Bases: []family.Base{{Name: hostile}}, Methods: []*Method{
			method("Area"), method(hostile), method("operator+"), method("operator delete[]"),
			method("Take", demangle.Use{Kind: "class", Name: hostile}),
		}},
	}}
	headers := rep.Headers("ds")
	if len(headers) != 1 || headers[0].Declared != 3 || headers[0].NotDeclared != 2 {
		t.Fatalf("headers %+v", headers)
	}
	for _, line := range strings.Split(headers[0].Text, "\n") {
		if strings.HasPrefix(line, "#include") || strings.HasSuffix(line, "\\") {
			t.Errorf("the name left its comment: %q", line)
		}
		if !strings.HasPrefix(strings.TrimSpace(line), "//") && strings.Contains(line, "x;") {
			t.Errorf("the name reached the code: %q", line)
		}
	}
	if rep.Classes[0].NoHeader == "" || rep.Classes[1].NoHeader == "" {
		t.Error("a class with a name that is not plain has a header")
	}
}

func TestNoMemberIsNamedAfterAMethodThatIsNotPlain(t *testing.T) {
	if got := property(demangle.Symbol{Name: "GetX;y", Return: "int"}); got != "" {
		t.Errorf("property %q", got)
	}
	if got := property(demangle.Symbol{Name: "GetSides", Return: "int"}); got != "Sides" {
		t.Errorf("property %q", got)
	}
}
