package foreign

import (
	"reflect"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/draft"
)

const header = `
typedef unsigned int u32;
typedef struct node node, *Pnode;
typedef struct opaque opaque;
typedef struct node colour;
typedef void (*visit)(struct node *, int);
typedef enum kind { FIRST, SECOND = 5, THIRD } kind;
struct point { int x; int y; };
struct node { struct node *next; u32 code; struct point at; opaque *hidden; };
struct unrelated { int z; };
struct vtable { void (*finish)(void); };
struct user { void (*act)(struct distant *); struct distant *far; };
struct owner { struct vtable *vtbl; struct unrelated *other; };
extern int g_count;
extern struct node *g_first;
node * __cdecl node_new(u32 code, char *name);
void __thiscall node_link(node *self, node *next, int how);
int __cdecl use(int);
/* a comment; with a semicolon */
void __cdecl run(colour *c, custom_fn *f);
`

func converted(t *testing.T, src string) string {
	t.Helper()
	f, err := NewFile(src)
	if err != nil {
		t.Fatal(err)
	}
	at := map[string]uint32{"f": 0x401000, "node_new": 0x402000, "node_link": 0x403000, "g_count": 0x410000, "g_first": 0x410004}
	address := func(n string) uint32 {
		if a := at[n]; a != 0 {
			return a
		}
		return 0xe0000000
	}
	s, err := NewHeader(header).Source(f, Names{address, address})
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(strings.Fields(s.String()), " ")
}

func TestAFunctionBecomesASourceOfItsOwn(t *testing.T) {
	for name, c := range map[string]struct {
		src       string
		want, not []string
	}{
		"names and types": {
			"node * __cdecl f(u32 code)\n{\n  node *n;\n  n = node_new(code,\"a\");\n  if (n->code == THIRD) { g_first = n; }\n  return n;\n}\n",
			[]string{"node *__cdecl fn_00401000(unsigned int code)", "n = fn_00402000(code, ", "n->code == 6", "g_00410004 = n", "unsigned int code;", "struct opaque;", "fn_00402000(unsigned int, char *);"},
			[]string{"unrelated", "u32", "struct opaque {"}},
		"a structure whose members nobody uses": {
			"int __cdecl f(node *n)\n{\n  return (int)n;\n}\n",
			[]string{"struct node;"}, []string{"struct node {"}},
		"a method and its calls": {
			"void __thiscall f(node *self,node *other)\n{\n  node_link(other,self,1);\n  self->code = 0;\n}\n",
			[]string{"void node::fn_00401000(node *other)", "->fn_00403000(this, 1)", "this->code = 0", "void fn_00403000(node *, int);", "void fn_00401000(node *);"},
			[]string{"__thiscall", "self"}},
		"what a decompiler writes": {
			"int __cdecl f(int a)\n{\n  short s;\n  s._1_1_ = 3;\n  if (DAT_00410020 == '\\0') { return (int)SUB41(a,0); }\n  return (int)s;\n}\n",
			[]string{"(char *)&s + 1", "extern int g_00410020;", "g_00410020 == 0", "(char)a"}, []string{"SUB41", "_1_1_"}},
		"a member with the name of a type": {
			"u32 __cdecl f(node *n)\n{\n  node local;\n  local.code = n->code;\n  return local.code;\n}\n",
			[]string{"local.code = n->code", "return local.code"}, []string{".int", "->int"}},
		"a member that is a function": {
			"void __cdecl f(owner *o)\n{\n  (*o->vtbl->finish)();\n}\n",
			[]string{"struct vtable {", "struct owner {"}, []string{"struct unrelated {"}},
		"the library": {
			"int __cdecl f(char *s)\n{\n  return strlen(s) + g_count;\n}\n",
			[]string{"#include <string.h>", "strlen(s) + g_00410000", "extern int g_00410000;"}, []string{"fn_e0000000"}},
		"another name of a structure and a function type nobody defines": {
			"void __cdecl f(colour *c)\n{\n  run(c,(custom_fn *)c);\n}\n",
			[]string{"typedef int(__cdecl * function_pointer) (...);", "fn_e0000000(node *, function_pointer);"}, []string{"colour", "custom_fn"}},
		"a call through an address": {
			"int __cdecl f(node *n)\n{\n  return (**(code **)(n->code + 8))(n);\n}\n",
			[]string{"(**(function_pointer *)(n->code + 8))(n)"}, []string{"int **"}},
		"a variable named like its type": {
			"int __cdecl f(node *node)\n{\n  opaque *opaque;\n  opaque = node->hidden;\n  return (int)(opaque *)opaque;\n}\n",
			[]string{"(node *node_)", "opaque *opaque_;", "opaque_ = node_->hidden"}, nil},
		"a method that goes on to another object": {
			"int __thiscall f(node *self)\n{\n  int n;\n  n = 0;\n  while (self) { self = self->next; n = n + 1; }\n  return n;\n}\n",
			[]string{"node *self;", "self = (node *)this;", "self = self->next"}, []string{"this = "}},
		"a call through an untyped pointer": {
			"int __cdecl f(node *n,void *act)\n{\n  return (*act)(n);\n}\n",
			[]string{"(*(function_pointer)act)(n)"}, nil},
		"a function that is handed on": {
			"void __cdecl f(node *n)\n{\n  run(n,use);\n}\n",
			[]string{"fn_e0000000(n, (function_pointer)fn_e0000000)"}, nil},
		"a method of an unknown class": {
			"int __thiscall f(int *self,int a)\n{\n  return *self + a;\n}\n",
			[]string{"int This::fn_00401000(int a)", "*(int *)this + a"}, nil},
		"a structure the header only points to": {
			"void __cdecl f(user *u)\n{\n  (*u->act)(u->far);\n}\n",
			[]string{"struct distant;", "distant *far;"}, nil},
	} {
		got := converted(t, c.src)
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: no %q in\n%s", name, w, got)
			}
		}
		for _, w := range c.not {
			if strings.Contains(got, w) {
				t.Errorf("%s: %q in\n%s", name, w, got)
			}
		}
	}
}

func TestWhatHasNoCIsRefused(t *testing.T) {
	f, err := NewFile("int __cdecl f(int a)\n{\n  return CONCAT31(a,1);\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewHeader(header).Source(f, Names{func(string) uint32 { return 1 }, func(string) uint32 { return 1 }}); err == nil || !strings.Contains(err.Error(), "CONCAT") {
		t.Errorf("%v", err)
	}
	if _, err := NewFile("int x;\n"); err == nil {
		t.Error("a file without a function was taken")
	}
}

func TestPairsSpreadFromALabel(t *testing.T) {
	var files []*File
	for _, src := range []string{
		"int a(void)\n{\n  b(3);\n  c(77);\nLAB_00401005:\n  g_count = 1;\n  return 0;\n}\n",
		"int b(int x)\n{\n  return x * 123;\n}\n",
		"int c(int x)\n{\n  d();\n  return x * 456 + g_count;\n}\n",
		"int d(void)\n{\n  return 999;\n}\n",
		"int lonely(void)\n{\n  return 999;\n}\n",
	} {
		f, err := NewFile(src)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	facts := func(at uint32, calls []uint32, data []uint32, numbers ...int64) *draft.Facts {
		f := &draft.Facts{At: []uint32{at, at + 5}, Calls: calls, Data: map[uint32]bool{}, Numbers: map[int64]int{}}
		for _, d := range data {
			f.Data[d] = true
		}
		for _, n := range numbers {
			f.Numbers[n]++
		}
		return f
	}
	functions, globals := NewHeader(header).Pairs(files, map[uint32]*draft.Facts{
		0x401000: facts(0x401000, []uint32{0x401010, 0x401020}, []uint32{0x410000}, 77),
		0x401010: facts(0x401010, nil, nil, 123),
		0x401020: facts(0x401020, []uint32{0x401030}, []uint32{0x410000, 0x410040}, 456),
		0x401030: facts(0x401030, nil, nil, 999),
		0x401040: facts(0x401040, nil, nil, 999),
	})
	if want := map[string]uint32{"a": 0x401000, "b": 0x401010, "c": 0x401020, "d": 0x401030}; !reflect.DeepEqual(functions, want) {
		t.Errorf("functions %x, want %x", functions, want)
	}
	if want := map[string]uint32{"g_count": 0x410000}; !reflect.DeepEqual(globals, want) {
		t.Errorf("globals %x, want %x", globals, want)
	}
}
