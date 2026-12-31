package foreign

import (
	"strings"
	"testing"
)

// Made-up sources in the shape a matched project writes them.
var matched = map[string]string{
	"Roll.c": `// 1:0000 MATCH
extern unsigned char Table[][64];
struct box { int left, top; };
extern struct box Frame;

int __far Roll(int range)
{
    return range;
}
`,
	"Use.c": `#include "dims.h"
extern unsigned char __based(__segname("SEG8")) Count[];
extern unsigned char Table[][64];
static int __near Hidden(void)
{
    return 0;
}
`,
	"win.h": `typedef unsigned int HWND;
void __far __pascal ShowWindow(HWND hwnd, int how);
`,
	"Win.c": `#include "win.h"
extern HWND rootWnd;
`,
	"dims.h": `struct dims { int w, h; };
extern struct dims __far Size;
`,
}

func TestAdoptDeclaresWhatItLearnedFromMatchedSources(t *testing.T) {
	known := Learn16(matched)
	p := Program16{
		Data:   map[int]map[int]string{2: {0x10: "Table", 0x44: "Count", 0x50: "Size"}, 3: {0x20: "Frame"}},
		Code:   map[string]bool{"Pick": true, "Roll": true},
		DGroup: 3,
		Known:  &known,
	}
	got := p.Adopt("// 1:0010\n\nvoid __cdecl16far Pick(void)\n\n{\n  Roll(Table);\n  Use(Count,Size,Frame);\n  return;\n}\n", "/Ox")
	want := `// 1:0010 OPEN flags=/Ox
#include "dims.h"
struct box { int left, top; };
extern unsigned char __far Count[];
extern struct box Frame;
extern unsigned char Table[][64];
extern int __far Roll(int range);

void __far Pick(void)

{
  Roll(Table);
  Use(Count,Size,Frame);
  return;
}
`
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestAdoptIncludesTheHeaderThatDefinesATypeOrDeclaresACall(t *testing.T) {
	known := Learn16(matched)
	p := Program16{
		Data:     map[int]map[int]string{3: {0x20: "rootWnd"}},
		Code:     map[string]bool{"Pick": true},
		DGroup:   3,
		Known:    &known,
		Declared: HeaderNames16("win.h", matched["win.h"]),
	}
	got := p.Adopt("// 1:0010\n\nvoid __cdecl16far Pick(void)\n\n{\n  SHOWWINDOW(rootWnd,1);\n  return;\n}\n", "/Ox")
	want := `// 1:0010 OPEN flags=/Ox
#include "win.h"
extern HWND rootWnd;

void __far Pick(void)

{
  ShowWindow(rootWnd,1);
  return;
}
`
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

// A matched caller says what a function takes and gives before the function itself is written.
func TestAdoptGivesADraftTheSignatureItsCallersDeclare(t *testing.T) {
	known := Learn16(map[string]string{"Use.c": "struct box { int left, top; };\nextern void __far Pick(struct box __far *where, char);\n"})
	p := Program16{Known: &known}
	got := p.Adopt("// 1:0010\n\nundefined2 __cdecl16far Pick(undefined4 param_1,int param_2)\n\n{\n  return;\n}\n", "/Ox")
	want := "// 1:0010 OPEN flags=/Ox\nstruct box { int left, top; };\n\nvoid __far Pick(struct box __far *param_1, char param_2)\n\n{\n  return;\n}\n"
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

// The draft stands when the declaration does not fit what its body does.
func TestAdoptKeepsItsOwnSignatureWhenTheDeclaredOneDoesNotFit(t *testing.T) {
	for _, line := range []string{"extern void __far Pick(int a, int b);\n", "extern void __far Pick(int);\n"} {
		known := Learn16(map[string]string{"Use.c": line})
		p := Program16{Known: &known}
		got := p.Adopt("// 1:0010\n\nint __cdecl16far Pick(int param_1)\n\n{\n  return param_1;\n}\n", "/Ox")
		if !strings.Contains(got, "int __far Pick(int param_1)") {
			t.Errorf("%q gave:\n%s", line, got)
		}
	}
}
