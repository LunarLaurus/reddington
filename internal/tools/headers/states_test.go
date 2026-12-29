package headers

import "testing"

func TestAHeaderWithBehindKeepsItsSizeAndSwitches(t *testing.T) {
	for _, line := range []string{
		"// 0x0044208c MATCH flags=-3 -r- size=113 behind=62",
		"// 0x0044208c MATCH flags=-3 -r- behind=62 size=113",
	} {
		h := Parse(line)
		if h == nil || h.Flags != "-3 -r-" || !h.HasSize || h.Size != 113 {
			t.Errorf("%q: %+v", line, h)
		}
	}
	if h := Parse("// 0x0044208c MATCH behind=62"); h == nil || h.State != "MATCH" {
		t.Errorf("behind alone: %+v", h)
	}
}

func TestStubAndAssemblyHeaders(t *testing.T) {
	if h := Parse("// 0x00401000 STUB"); h == nil || h.State != "STUB" {
		t.Errorf("stub: %+v", h)
	}
	if h := ParseSegmented(FromAsm("; 7:783e MATCH flags=/Mx size=33")); h == nil || h.Size != 33 || h.Flags != "/Mx" {
		t.Errorf("asm: %+v", h)
	}
	if FromAsm("// 7:783e MATCH") != "" {
		t.Error("a // line is not an assembly comment")
	}
}
