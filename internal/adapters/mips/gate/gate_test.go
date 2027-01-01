package gate

import (
	"context"
	"debug/elf"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/mips/mipsfixture"
)

const (
	address = 0x00100040
	callee  = 0x00123450
	data    = 0x0012fff0 // its low half is negative, so the high half carries
)

// code is a synthetic function: lui, addiu, jal, jr $ra, nop. The call and the address are left for the relocations.
func code(order binary.ByteOrder) []byte {
	return mipsfixture.Words(order, 0x3c040000, 0x24840000, 0x0c000000, 0x03e00008, 0x00000000)
}

func object(order binary.ByteOrder) []byte {
	return mipsfixture.Object(order, code(order),
		[]mipsfixture.Sym{{Name: "f", Text: true, Func: true, Size: 20}, {Name: "D_table"}, {Name: "g"}},
		[]mipsfixture.Rel{{Offset: 0, Type: elf.R_MIPS_HI16, Sym: 1}, {Offset: 4, Type: elf.R_MIPS_LO16, Sym: 1},
			{Offset: 8, Type: elf.R_MIPS_26, Sym: 2}})
}

// linked is what a linker would make of code with g at callee and D_table at data.
func linked() []uint32 {
	return []uint32{0x3c040013, 0x2484fff0, 0x0c000000 | callee>>2, 0x03e00008, 0}
}

// tree makes a scratch tree holding src as f.c and the target beside it, and moves into it.
func tree(t *testing.T, src string, target []byte) string {
	t.Helper()
	dir := t.TempDir()
	for name, raw := range map[string][]byte{"f.c": []byte(src), "target.bin": target, "cc": nil} {
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(dir)
	return dir
}

func config(compiler string) Config {
	return Config{
		Target: "target.bin", Compiler: compiler, CompilerProgram: "cc", Runner: "native",
		Function: Function{Name: "f", Source: "f.c", Address: address, Size: 20},
		Symbols:  map[string]uint32{"g": callee, "D_table": data},
	}
}

var orders = map[string]binary.ByteOrder{"ee-gcc-2.9-991111": binary.LittleEndian, "ido-5.3": binary.BigEndian}

func TestCheck(t *testing.T) {
	cases := []struct {
		name   string
		change func(words []uint32, cfg *Config)
		same   bool
		reason string
	}{
		{name: "equal", same: true, reason: "resolved 3, masked 0"},
		{name: "one changed instruction", change: func(w []uint32, _ *Config) { w[3] = 0x03e00009 },
			reason: "word at 0x0010004c differs"},
		{name: "wrong call target", change: func(_ []uint32, c *Config) { c.Symbols["g"] = callee + 16 },
			reason: `relocation at 0x00100048 to "g"`},
		{name: "wrong data address", change: func(_ []uint32, c *Config) { c.Symbols["D_table"] = data + 4 },
			reason: `to "D_table"`},
		{name: "unknown symbol is masked", change: func(_ []uint32, c *Config) { delete(c.Symbols, "g") },
			reason: "4 masked bytes exceed the limit of 0"},
		{name: "unknown symbol within the limit", same: true, reason: "resolved 2, masked 4",
			change: func(_ []uint32, c *Config) { delete(c.Symbols, "g"); c.MaxMasked = 4 }},
		{name: "a changed opcode under a relocation", change: func(w []uint32, c *Config) {
			delete(c.Symbols, "g")
			c.MaxMasked = 4
			w[2] = 0x08000000 | callee>>2
		}, reason: "word at 0x00100048 differs"},
		{name: "size differs", change: func(_ []uint32, c *Config) { c.Function.Size = 16 }, reason: "size differs"},
	}
	for compiler, order := range orders {
		for _, tc := range cases {
			t.Run(compiler+"/"+tc.name, func(t *testing.T) {
				words := linked()
				cfg := config(compiler)
				if tc.change != nil {
					tc.change(words, &cfg)
				}
				tree(t, "// 0x00100040 MATCH\nvoid f(void) {}\n",
					mipsfixture.Program(order, address, mipsfixture.Words(order, words...)))
				v, err := Check(context.Background(), cfg, &mipsfixture.Compiler{Object: object(order)})
				if err != nil {
					t.Fatal(err)
				}
				if v.Same != tc.same || !strings.Contains(v.Reason, tc.reason) {
					t.Fatalf("Same %v, reason %q; want %v, %q", v.Same, v.Reason, tc.same, tc.reason)
				}
			})
		}
	}
}

func TestCheckROM(t *testing.T) {
	rom := append([]byte{0x80, 0x37, 0x12, 0x40}, make([]byte, 60)...)
	rom = append(rom, mipsfixture.Words(binary.BigEndian, linked()...)...)
	tree(t, "void f(void) {}\n", rom)
	cfg := config("ido-5.3")
	run := &mipsfixture.Compiler{Object: object(binary.BigEndian)}
	if _, err := Check(context.Background(), cfg, run); err == nil || !strings.Contains(err.Error(), "needs an offset") {
		t.Fatalf("no offset: %v", err)
	}
	cfg.Function.Offset, cfg.Function.HasOffset = 64, true
	v, err := Check(context.Background(), cfg, run)
	if err != nil || !v.Same {
		t.Fatalf("%v %q", err, v.Reason)
	}
}

func TestCheckRefusesTheOtherByteOrder(t *testing.T) {
	tree(t, "void f(void) {}\n", mipsfixture.Program(binary.LittleEndian, address, code(binary.LittleEndian)))
	if _, err := Check(context.Background(), config("ido-5.3"), &mipsfixture.Compiler{}); err == nil {
		t.Fatal("a big-endian compiler was accepted for a little-endian target")
	}
}

func TestOpenFunctionMustEndInReturn(t *testing.T) {
	order := binary.LittleEndian
	tree(t, "// 0x00100040 OPEN size=20\nvoid f(void) {}\n",
		mipsfixture.Program(order, address, mipsfixture.Words(order, linked()...)))
	cfg := config("ee-gcc-2.9-991111")
	cfg.Function.Size, cfg.Function.Gap = 0, 32
	v, err := Check(context.Background(), cfg, &mipsfixture.Compiler{Object: object(order)})
	if err != nil || !v.Same {
		t.Fatalf("%v %q", err, v.Reason)
	}
}

func TestAssemblerSourceRefused(t *testing.T) {
	order := binary.LittleEndian
	tree(t, "", mipsfixture.Program(order, address, code(order)))
	for _, name := range []string{"f.s", "f.S", "f.i"} {
		write(t, name, "nop\n")
		cfg := config("ee-gcc-2.9-991111")
		cfg.Function.Source = name
		run := &mipsfixture.Compiler{}
		var refused *RefusedError
		if _, err := Check(context.Background(), cfg, run); !errors.As(err, &refused) || len(run.Calls) != 0 {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A word, a GP-relative load and a high half with no low half.
func TestOtherRelocations(t *testing.T) {
	order := binary.LittleEndian
	obj := mipsfixture.Object(order, mipsfixture.Words(order, 0x00000004, 0x8f820000, 0x3c040000, 0x03e00008),
		[]mipsfixture.Sym{{Name: "f", Text: true, Func: true, Size: 16}, {Name: "D_table"}},
		[]mipsfixture.Rel{{Offset: 0, Type: elf.R_MIPS_32, Sym: 1}, {Offset: 4, Type: elf.R_MIPS_GPREL16, Sym: 1},
			{Offset: 8, Type: elf.R_MIPS_HI16, Sym: 1}})
	tree(t, "void f(void) {}\n", mipsfixture.Program(order, address,
		mipsfixture.Words(order, data+4, 0x8f820010, 0x3c040013, 0x03e00008)))
	cfg := config("ee-gcc-2.9-991111")
	cfg.Function.Size, cfg.MaxMasked = 16, 2
	cfg.Symbols["_gp"] = data - 0x10
	v, err := Check(context.Background(), cfg, &mipsfixture.Compiler{Object: obj})
	if err != nil || !v.Same || v.Resolved != 2 || v.Masked != 2 {
		t.Fatalf("%v %q", err, v.Reason)
	}
	cfg.Symbols["_gp"] = data - 0x20
	v, err = Check(context.Background(), cfg, &mipsfixture.Compiler{Object: obj})
	if err != nil || v.Same || !strings.Contains(v.Reason, "relocation at 0x00100044") {
		t.Fatalf("wrong _gp: %v %q", err, v.Reason)
	}
}

func TestSymbolsFromNames(t *testing.T) {
	c := comparison{cfg: Config{SymbolsFromNames: true, Symbols: map[string]uint32{"D_80000000": 4}}}
	for name, want := range map[string]uint32{"func_80001000_2000": 0x80001000, "D_80002000": 0x80002000, "D_80000000": 4} {
		if got, ok := c.symbol(name); !ok || got != want {
			t.Errorf("%s: %#x %v, want %#x", name, got, ok, want)
		}
	}
	if _, ok := c.symbol("osSendMesg"); ok {
		t.Error("a name with no address resolved")
	}
}

func TestSourceRefused(t *testing.T) {
	for _, src := range []string{
		`void f(void) { asm("nop"); }`,
		`void f(void) { __asm__("nop"); }`,
		`INCLUDE_ASM("asm", f);`,
		"#pragma GLOBAL_ASM(\"f.s\")\n",
		`int x[] __attribute__((section(".text"))) = {1};`,
		"#include \"../x.h\"\n",
		"#include HEADER\n",
		"void f(void) { as\\\nm(\"nop\"); }",
		"/**/ #include \"hidden.h\"\n",
		"#inc\\\nlude \"hidden.h\"\n",
		"??=include \"hidden.h\"\n",
		"#include <deep/outer.h>\n",
		"#if 0\n\" /*\n#endif\n#include \"hidden.h\"\n// */\n",
		"#import \"hidden.h\"\n",
		"#inc??/\nlude \"hidden.h\"\n",
		"#include /* x */ \"hidden.h\"\n",
		"#\finclude \"hidden.h\"\n",
		"#include <deep/top.h>\n",
	} {
		t.Run(src, func(t *testing.T) {
			tree(t, src, mipsfixture.Program(binary.LittleEndian, address, code(binary.LittleEndian)))
			write(t, "hidden.h", `void g(void) { asm("nop"); }`)
			write(t, "inc/deep/outer.h", "#include \"inner.h\"\n")
			write(t, "inc/deep/inner.h", `INCLUDE_ASM("a", b);`)
			// A header that includes a file found only from the top of the tree.
			write(t, "inc/deep/top.h", "#include \"hidden.h\"\n")
			run := &mipsfixture.Compiler{}
			cfg := config("ee-gcc-2.9-991111")
			cfg.IncludeDirs = []string{"inc"}
			_, err := Check(context.Background(), cfg, run)
			var refused *RefusedError
			if !errors.As(err, &refused) || len(run.Calls) != 0 {
				t.Fatalf("err %v, %d compiles", err, len(run.Calls))
			}
		})
	}
}

// Under wine the compiler finds "Hidden.h" in a file called hidden.h. The scan looks for the name as written, so the
// compiler must run where only the files the scan read exist.
func TestCompilerSeesOnlyScannedFiles(t *testing.T) {
	order := binary.LittleEndian
	tree(t, "#include \"Hidden.h\"\nvoid f(void) {}\n", mipsfixture.Program(order, address, mipsfixture.Words(order, linked()...)))
	write(t, "hidden.h", `void g(void) { asm("nop"); }`)
	runs := 0
	run := &mipsfixture.Compiler{Object: object(order), Preprocessed: []byte("void f(void) {}\n"), Look: func(dir string) {
		runs++
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Error(err)
		}
		for _, e := range entries {
			if strings.EqualFold(e.Name(), "Hidden.h") {
				t.Errorf("the compiler could open %s, which the scan never read", e.Name())
			}
		}
	}}
	if _, err := Check(context.Background(), config("ee-gcc-2.9-991111"), run); err != nil {
		t.Fatal(err)
	}
	if runs == 0 {
		t.Fatal("the compiler did not run")
	}
}

// A pasted name, or a directive a macro wrote, shows only in what the preprocessor produces.
func TestPreprocessedTextRefused(t *testing.T) {
	order := binary.LittleEndian
	for _, expanded := range []string{
		"void f(void) { __asm__(\"nop\"); }\n",
		"INCLUDE_ASM(\"a\", f);\n",
		"int x __attribute__((section(\".text\"))) = 1;\n",
		" # include \"x.h\"\n",
		"# define X 1\n",
	} {
		tree(t, "#define J(a,b) a##b\nvoid f(void) { J(__as,m__)(\"nop\"); }\n",
			mipsfixture.Program(order, address, mipsfixture.Words(order, linked()...)))
		run := &mipsfixture.Compiler{Object: object(order), Preprocessed: []byte("# 1 \"f.c\"\n" + expanded)}
		var refused *RefusedError
		if v, err := Check(context.Background(), config("ee-gcc-2.9-991111"), run); !errors.As(err, &refused) {
			t.Errorf("%q: same=%v err=%v", expanded, v.Same, err)
		}
	}
}

func TestStripLineComments(t *testing.T) {
	src := "int a; // it's \\\n still the comment\nchar *s = \"// kept\"; /* // kept */ int b; // gone\n"
	want := "int a; \n\nchar *s = \"// kept\"; /* // kept */ int b; \n"
	if got := string(stripLineComments([]byte(src))); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// write puts a file into the current tree.
func write(t *testing.T, name, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The rest of the tree is not read, and IDO ignores GLOBAL_ASM, so a partly matched project compiles.
func TestUnmatchedAssemblyElsewhere(t *testing.T) {
	order := binary.BigEndian
	tree(t, "#pragma GLOBAL_ASM(\"asm/other.s\")\nvoid f(void) {}\n",
		mipsfixture.Program(order, address, mipsfixture.Words(order, linked()...)))
	write(t, "tools/test.c", `GLOBAL_ASM(".word 1")`)
	v, err := Check(context.Background(), config("ido-5.3"), &mipsfixture.Compiler{Object: object(order)})
	if err != nil || !v.Same {
		t.Fatalf("%v %q", err, v.Reason)
	}
	write(t, "target.bin", string(mipsfixture.Program(binary.LittleEndian, address, code(binary.LittleEndian))))
	var refused *RefusedError
	if _, err := Check(context.Background(), config("ee-gcc-2.9-991111"), &mipsfixture.Compiler{}); !errors.As(err, &refused) {
		t.Fatalf("ee-gcc accepted the pragma: %v", err)
	}
}

func TestSwitches(t *testing.T) {
	ee, ido := compilers["ee-gcc-2.9-991111"], compilers["ido-5.3"]
	if err := ee.CheckSwitches(strings.Fields("-O2 -G0 -fno-builtin -mips3 -DNDEBUG")); err != nil {
		t.Error(err)
	}
	if err := ido.CheckSwitches(strings.Fields("-G0 -Xcpluscomm -signed -Wab,-r4300_mul -woff 649,838 -O2 -mips2 -32")); err != nil {
		t.Error(err)
	}
	for _, bad := range []string{"-B/tmp", "-o", "x.c", "-I/usr", "-Wa,-alh", "-specs=x", "@file", "649"} {
		if ee.CheckSwitches([]string{bad}) == nil || ido.CheckSwitches([]string{bad}) == nil {
			t.Errorf("%q allowed", bad)
		}
	}
}

func TestHeaderFlags(t *testing.T) {
	ee := compilers["ee-gcc-2.9-991111"]
	flags, found, err := headerFlags([]byte("// 0x00100040 MATCH flags=-O2 -G8 size=20\n"), ee.CheckSwitches)
	if err != nil || !found || flags != "-O2 -G8" {
		t.Fatalf("%q %v %v", flags, found, err)
	}
}
