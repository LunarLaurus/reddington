package foreign

import "testing"

// Made-up names and addresses, in the shape Ghidra writes a 16-bit function.
const export = `// 1:0010

undefined2 __cdecl16far Pick(int param_1)

{
  undefined2 uVar1;
  undefined2 unaff_SS;
  byte *pbVar2;
  
  uVar1 = Roll(8);
  pbVar2 = (undefined1 *)&Table + param_1;
  *(int *)0x44 = *(int *)0x44 + 1;
  DAT_1010_0046 = vLimit;
  if (*(int *)&Plane == 1) {
    Show();
  }
  return uVar1;
}
`

func TestAdoptNamesAddressesAndDeclaresWhatTheFunctionUses(t *testing.T) {
	p := Program16{
		// segment 2 is far data and segment 3 is the automatic data segment
		Data:   map[int]map[int]string{2: {0x10: "Table", 0x44: "Count"}, 3: {0x46: "Last", 0x20: "Plane", 0x30: "vLimit"}},
		Code:   map[string]bool{"Pick": true, "Roll": true, "Show": true},
		DGroup: 3,
	}
	got := p.Adopt(export, "/Ox")
	want := `// 1:0010 OPEN flags=/Ox
extern int __far Count;
extern int Last;
extern int Plane;
extern unsigned char __far Table[];
extern int vLimit;
extern int __far Roll();
extern void __far Show();

int __far Pick(int param_1)

{
  int uVar1;
  unsigned char __far *pbVar2;
  
  uVar1 = Roll(8);
  pbVar2 = (unsigned char __far *)Table + param_1;
  Count = Count + 1;
  Last = vLimit;
  if (Plane == 1) {
    Show();
  }
  return uVar1;
}
`
	if got != want {
		t.Errorf("%s", got)
	}
}

const odd = `// 1:0010


/* WARNING: Removing unreachable block (ram,0x1000) */

void __cdecl16far Pick(void)

{
  ulong uVar1;
  sbyte sVar2;
  
  uVar1 = true;
  sVar2 = false;
  _Count = uVar1;
  DAT_1010_0050 = DAT_1008_0052;
  Show(s_made_up_1008_0020,s_made_up_1008_0020 + 5);
  Pick();
  return;
}
`

func TestAdoptFillsInWhatTheExportLeavesUnnamed(t *testing.T) {
	p := Program16{
		Data:   map[int]map[int]string{2: {0x10: "Count"}},
		Code:   map[string]bool{"Pick": true, "Show": true},
		DGroup: 3,
		String: func(segment, offset int) (string, bool) {
			if segment != 2 {
				return "", false
			}
			return "made \"up\"\n"[offset-0x20:], true
		},
	}
	got := p.Adopt(odd, "/Ox")
	want := `// 1:0010 OPEN flags=/Ox
extern int __far Count;
static int DAT_1010_0050;
static int __far DAT_1008_0052;
extern void __far Show();

void __far Pick(void)

{
  unsigned long uVar1;
  signed char sVar2;
  
  uVar1 = 1;
  sVar2 = 0;
  *(long __far *)&Count = uVar1;
  DAT_1010_0050 = DAT_1008_0052;
  Show("made \"up\"\n","\"up\"\n");
  Pick();
  return;
}
`
	if got != want {
		t.Errorf("%s", got)
	}
}

const shapes = `// 1:0010

void __cdecl16far Pick(void)

{
  long local_6;
  int local_8 [2];
  
  local_6._2_2_ = local_6._0_2_;
  Count = *(int *)&Count + 1;
  *(undefined1 *)&Count = 0;
  Far(&local_6,unaff_SS,unaff_CS,local_8);
  memcpy(local_8,&Table,4);
  return;
}
`

func TestAdoptKeepsTheDraftCompilable(t *testing.T) {
	p := Program16{Data: map[int]map[int]string{2: {0x10: "Count", 0x20: "Table"}},
		Code: map[string]bool{"Pick": true, "Far": true, "memcpy": true}, DGroup: 3}
	got := p.Adopt(shapes, "/Ox")
	want := `// 1:0010 OPEN flags=/Ox
extern int __far Count;
extern int __far Table;
extern void __far Far();

void __far Pick(void)

{
  long local_6;
  int local_8 [2];
  
  ((int *)&local_6)[1] = ((int *)&local_6)[0];
  Count = Count + 1;
  *(unsigned char __far *)&Count = 0;
  Far(&local_6,local_8);
  memcpy(local_8,&Table,4);
  return;
}
`
	if got != want {
		t.Errorf("%s", got)
	}
}

const pointers = `// 1:0010

void __cdecl16far Pick(void)

{
  undefined4 local_8;
  undefined4 local_c;
  
  local_8 = (int *)CONCAT22(DAT_1010_0050,(int *)0x10);
  local_c = (undefined1 *)CONCAT22(DAT_1010_0050,(undefined1 *)0x999);
  *local_8 = *local_c;
  return;
}
`

func TestAdoptMakesFarPointersOfSelectorAndOffsetPairs(t *testing.T) {
	p := Program16{Data: map[int]map[int]string{2: {0x10: "Table"}}, Code: map[string]bool{"Pick": true}, DGroup: 3}
	got := p.Adopt(pointers, "/Ox")
	want := `// 1:0010 OPEN flags=/Ox
extern int __far Table;

void __far Pick(void)

{
  int __far *local_8;
  unsigned char __far *local_c;
  
  local_8 = (int __far *)&Table;
  local_c = (unsigned char __far *)0x999;
  *local_8 = *local_c;
  return;
}
`
	if got != want {
		t.Errorf("%s", got)
	}
}

const indexed = `// 1:0010

void __cdecl16far Pick(int param_1)

{
  *(undefined1 *)(param_1 + 0x200) = *(undefined1 *)(param_1 + -0x7000);
  *(int *)(param_1 + 0x202) = *(int *)&Far + *(int *)(param_1 + 8);
  return;
}
`

func TestAdoptNamesIndexedDataAndKeepsFarDataFar(t *testing.T) {
	p := Program16{Data: map[int]map[int]string{2: {0x200: "Far", 0x9000: "High"}, 3: {0x202: "Near"}},
		Code: map[string]bool{"Pick": true}, DGroup: 3}
	got := p.Adopt(indexed, "/Ox")
	want := `// 1:0010 OPEN flags=/Ox
extern int __far Far;
extern int __far High;
extern int Near;

void __far Pick(int param_1)

{
  *(unsigned char __far *)((char __far *)&Far + param_1) = *(unsigned char __far *)((char __far *)&High + param_1);
  *(int *)((char *)&Near + param_1) = Far + *(int *)(param_1 + 8);
  return;
}
`
	if got != want {
		t.Errorf("%s", got)
	}
}

const api = `// 1:0010

void __cdecl16far Pick(undefined2 param_1,undefined2 param_2)

{
  SETTHING(param_1);
  LOST();
  Keep((ulong)CONCAT22(param_2,param_1),ZEXT24(param_1));
  return;
}
`

func TestAdoptCallsWhatAHeaderDeclaresByItsOwnName(t *testing.T) {
	p := Program16{Code: map[string]bool{"Pick": true, "Keep": true, "LOST": true}, DGroup: 3,
		Declared: HeaderNames16("sys.h", "BOOL WINAPI SetThing(HWND);\nint     WINAPI Unused(void);\nvoid WINAPI Lost(int, int);\n")}
	got := p.Adopt(api, "/Ox")
	want := `// 1:0010 OPEN flags=/Ox
#include "sys.h"
extern void __far Keep();
extern void __far LOST();

void __far Pick(int param_1,int param_2)

{
  SetThing(param_1);
  LOST();
  Keep((unsigned long)((long)(param_2) << 16 | (unsigned)(param_1)),(unsigned long)(unsigned)(param_1));
  return;
}
`
	if got != want {
		t.Errorf("%s", got)
	}
}

const leftovers = `// 1:0010

void __cdecl16far Pick(void)

{
  undefined2 unaff_SS;
  code *pcVar1;
  int local_4;
  
  pcVar1 = (code *)0x10;
  Keep((ulong)CONCAT22(unaff_SS,&local_4));
  local_4 = unaff_SS;
  (*pcVar1)();
  return;
}
`

func TestAdoptHasNoSegmentRegistersOrDecompilerTypesLeft(t *testing.T) {
	p := Program16{Code: map[string]bool{"Pick": true, "Keep": true}, DGroup: 3}
	got := p.Adopt(leftovers, "/Ox")
	want := `// 1:0010 OPEN flags=/Ox
extern void __far Keep();

void __far Pick(void)

{
  int (__far *pcVar1)();
  int local_4;
  
  pcVar1 = (int (__far *)())0x10;
  Keep((unsigned long)(&local_4));
  local_4 = 0;
  (*pcVar1)();
  return;
}
`
	if got != want {
		t.Errorf("%s", got)
	}
}

const assembled = `// 1:0010

void __cdecl16far Pick(int param_1)

{
  char *unaff_SS;
  undefined4 local_8;
  
  local_8 = (char *)CONCAT22(param_1,(char *)stuff);
  *local_8 = 0;
  return;
}
`

func TestAdoptTypesEveryPointerItAssembles(t *testing.T) {
	got := Program16{Code: map[string]bool{"Pick": true}, DGroup: 3}.Adopt(assembled, "/Ox")
	want := `// 1:0010 OPEN flags=/Ox
void __far Pick(int param_1)

{
  char __far *local_8;
  
  local_8 = (char __far *)((long)(param_1) << 16 | (unsigned)((char *)stuff));
  *local_8 = 0;
  return;
}
`
	if got != want {
		t.Errorf("%s", got)
	}
}

func TestAdoptDeclaresPointersAndResultsAsTheyAreUsed(t *testing.T) {
	p := Program16{
		Data:   map[int]map[int]string{3: {0x20: "Hook"}},
		Code:   map[string]bool{"Pick": true, "Ask": true},
		DGroup: 3,
	}
	got := p.Adopt("// 1:0010\n\nvoid __cdecl16far Pick(void)\n\n{\n  int iVar1;\n  undefined2 unaff_CS;\n  \n  unaff_CS = 0x1008;\n  (*Hook)();\n  iVar1 = *DAT_1010_0046;\n  iVar1 =\n      Ask(1);\n  return;\n}\n", "/Ox")
	want := `// 1:0010 OPEN flags=/Ox
extern void (__far *Hook)();
static int *DAT_1010_0046;
extern int __far Ask();

void __far Pick(void)

{
  int iVar1;
  
  (*Hook)();
  iVar1 = *DAT_1010_0046;
  iVar1 =
      Ask(1);
  return;
}
`
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}
