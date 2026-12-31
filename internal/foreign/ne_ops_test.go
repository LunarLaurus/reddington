package foreign

import (
	"strings"
	"testing"
)

func TestASignedCompareSpelledWithItsBorrowIsACompare(t *testing.T) {
	cases := map[string]string{
		"  b = SBORROW2(u,0x4b);\n  i = u - 0x4b;\n  if (b != i < 0) {\n": "  b = u;\n  i = 0x4b;\n  if (b < i) {\n",
		"  b = SBORROW2(u,3);\n  i = u + -3;\n  if (b == i < 0) {\n":      "  b = u;\n  i = 3;\n  if (b >= i) {\n",
		"  if (SBORROW2(x,y) != x - y < 0) {\n":                           "  if (x < y) {\n",
		"  b = SBORROW2(u,3);\n  i = u - 3;\n  if (b != i < 0 || b) {\n":  "  b = SBORROW2(u,3);\n  i = u - 3;\n  if (b != i < 0 || b) {\n",
	}
	for in, want := range cases {
		if got := operators(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func TestCarryAndJoinedBytesAreWrittenInC(t *testing.T) {
	got := operators("  a = CARRY2(x,y);\n  b = CONCAT11((char)(u >> 8),c);\n")
	want := "  a = ((unsigned)(x) + (unsigned)(y) < (unsigned)(x));\n  b = ((unsigned)(unsigned char)((char)(u >> 8)) << 8 | (unsigned char)(c));\n"
	if got != want {
		t.Errorf("%q", got)
	}
}

func TestACallWhoseHighWordIsReadReturnsALong(t *testing.T) {
	p := Program16{DGroup: 1, Code: map[string]bool{"Ticks": true, "f": true}}
	got := p.Adopt("void __cdecl16far f(void)\n\n{\n  int iVar1;\n  int in_DX;\n  \n  iVar1 = Ticks();\n"+
		"  if ((iVar1 == 1) && (in_DX == 2)) {\n    g(in_DX);\n  }\n  return;\n}\n", "/Ox")
	for _, want := range []string{"extern long __far Ticks();", "long lRet1;", "  lRet1 = Ticks();\n  iVar1 = (int)lRet1;\n",
		"((int)(lRet1 >> 16) == 2)", "g((int)(lRet1 >> 16));"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "in_DX") {
		t.Errorf("the register is still there:\n%s", got)
	}
}

func TestARegisterNoCallSetsIsLeft(t *testing.T) {
	p := Program16{DGroup: 1, Code: map[string]bool{"f": true}}
	got := p.Adopt("void __cdecl16far f(void)\n\n{\n  int in_DX;\n  \n  g(in_DX);\n  return;\n}\n", "/Ox")
	if !strings.Contains(got, "g(in_DX);") || strings.Contains(got, "lRet") {
		t.Errorf("%s", got)
	}
}

func TestTheHighWordIsNotTakenFromAnEarlierCall(t *testing.T) {
	got, _ := longCalls("{\n  int in_DX;\n  a = F();\n  b = in_DX;\n  in_DX = in_DX + 1;\n  g(in_DX);\n}\n")
	if !strings.Contains(got, "in_DX = (int)(lRet1 >> 16) + 1;") || !strings.Contains(got, "g(in_DX);") {
		t.Errorf("an assigned register is a variable from there on:\n%s", got)
	}
	got, _ = longCalls("{\n  a = F();\n  b = in_DX;\n  while ((c = G(), in_DX < d)) {\n")
	if !strings.Contains(got, "(c = G(), in_DX < d)") {
		t.Errorf("the second call's high word is not the first's:\n%s", got)
	}
}

func TestAPointerReturnedByACallKeepsItsCast(t *testing.T) {
	got, long := longCalls("{\n  p = (int *)Lock(h);\n  s = in_DX;\n}\n")
	if !long["Lock"] || !strings.Contains(got, "lRet1 = Lock(h);\n  p = (int *)(int)lRet1;\n  s = (int)(lRet1 >> 16);") {
		t.Errorf("%s", got)
	}
}

func TestAFarPointerStepKeepsItsSegment(t *testing.T) {
	got := operators("  p = (char __far *)CONCAT22(((int *)&p)[1],(char *)p + 1);\n  q = CONCAT22(((int *)&p)[1],(char *)p + 1);\n")
	if got != "  p = p + 1;\n  q = CONCAT22(((int *)&p)[1],(char *)p + 1);\n" {
		t.Errorf("%q", got)
	}
}

func TestNestedJoinedWordsAreALong(t *testing.T) {
	got := joinWords("x = CONCAT22(f((a + 1) * 2,b),CONCAT22(c,d));")
	want := "x = ((long)(f((a + 1) * 2,b)) << 16 | (unsigned)(((long)(c) << 16 | (unsigned)(d))));"
	if got != want {
		t.Errorf("%q", got)
	}
}
