package foreign

import (
	"strings"
	"testing"
)

func TestTheDecompilersOtherNamesAreDeclared(t *testing.T) {
	p := Program16{DGroup: 1, Code: map[string]bool{"f": true}}
	got := p.Adopt("void __cdecl16far f(int param_1)\n\n{\n  int local_6;\n  uint3 uVar1;\n  code *pcVar2;\n  \n"+
		"  _local_6 = 1;\n  g(&stack0xfffe,&stack0xfffe,_param_1,_DAT_1008_0010);\n  uVar1 = (*pcVar2)();\n  return;\n}\n", "/Ox")
	for _, want := range []string{"*(long *)&local_6 = 1;", "g(&stack0xfffe,&stack0xfffe,*(long *)&param_1,*(long *)&DAT_1008_0010);",
		"  int stack0xfffe;\n", "unsigned long uVar1;", "int (__far *pcVar2)();", "static int __far DAT_1008_0010;"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
}
