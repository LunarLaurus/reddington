package gate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

func callTo(symbol string) []byte {
	return x86fixture.OMF([]x86fixture.Func{{
		Name: "@f$qv", Code: body, Refs: []x86fixture.Ref{{Offset: 4, Symbol: symbol, Rel: true}},
	}})
}

func TestSymbolsFromNames(t *testing.T) {
	cfg := workspace(t, callTarget(), "void f() { fn_00402000(); }") // the target's call reaches 0x00402000
	cfg.SymbolsFromNames = true

	v, err := Check(context.Background(), cfg, &stubRunner{object: callTo("@fn_00402000$qv")})
	if err != nil || !v.Same || v.Resolved != 1 || v.Masked != 0 || v.Reason != "10 bytes at 0x00401000 (resolved 1, masked 0)" {
		t.Fatalf("name encodes the right address: verdict = %+v, err = %v", v, err)
	}

	v, err = Check(context.Background(), cfg, &stubRunner{object: callTo("@fn_00402010$qv")})
	if err != nil || v.Same || !strings.Contains(v.Reason, "expected address 0x00402010, the target calls address 0x00402000") {
		t.Fatalf("name encodes a wrong address: verdict = %+v, err = %v", v, err)
	}

	for _, bad := range []string{"@fn_0040200$qv", "@fn_004020000$qv", "@fn_0040zz00$qv", "@xfn_00402000$qv", "_printf"} {
		v, err = Check(context.Background(), cfg, &stubRunner{object: callTo(bad)})
		if err != nil || v.Same || v.Masked != 4 || v.Resolved != 0 {
			t.Fatalf("malformed name %q: verdict = %+v, err = %v", bad, v, err)
		}
	}

	// An explicit entry wins over the name.
	cfg.Symbols = map[string]uint32{"@fn_00402010$qv": 0x402000}
	v, err = Check(context.Background(), cfg, &stubRunner{object: callTo("@fn_00402010$qv")})
	if err != nil || !v.Same || v.Resolved != 1 {
		t.Fatalf("explicit entry: verdict = %+v, err = %v", v, err)
	}

	// Off by default.
	cfg.Symbols, cfg.SymbolsFromNames = nil, false
	v, err = Check(context.Background(), cfg, &stubRunner{object: callTo("@fn_00402000$qv")})
	if err != nil || v.Same || v.Masked != 4 {
		t.Fatalf("names off: verdict = %+v, err = %v", v, err)
	}
}

func TestNameResolver(t *testing.T) {
	r := symbolResolver{fromNames: true}
	cases := map[string]struct {
		addr uint32
		ok   bool
	}{
		"@fn_0043f799$qv":         {0x43f799, true},
		"_g_00494af4":             {0x494af4, true},
		"@S@fn_00433706$qv":       {0x433706, true},
		"fn_0043F799":             {0x43f799, true},
		"xfn_0043f799":            {0, false}, // joined to a letter on the left: not a standalone name
		"@fn_0043f799$g_00000001": {0, false}, // two different addresses
		"fn_0043f79":              {0, false},
		"fn_0043f7999":            {0, false},
		"fn_":                     {0, false},
		"":                        {0, false},
	}
	for name, want := range cases {
		addr, ok := r.resolve(name)
		if addr != want.addr || ok != want.ok {
			t.Errorf("%q: got %#x, %v; want %#x, %v", name, addr, ok, want.addr, want.ok)
		}
	}
}

func TestSwitchAllowList(t *testing.T) {
	good := []string{"-3", "-4", "-5", "-O", "-O1", "-O2", "-Od", "-Ot", "-Ob", "-O-b", "-r", "-r-", "-rd", "-v-", "-vi", "-vi-",
		"-K", "-K2", "-a1", "-a2", "-a4", "-a8", "-d", "-f", "-fp", "-ff", "-Z", "-pr", "-C", "-k-", "-x-", "-wxxx", "-w-par", "-w"}
	for _, s := range good {
		if err := checkFlags(families["omf"], []string{s}); err != nil {
			t.Errorf("%s refused: %v", s, err)
		}
	}
	bad := []string{"-E", "-Exxx", "-B", "-S", "-P", "-I.", "-L.", "-DX=1", "-UX", "-oout.obj", "-nout", "-eout.exe", "-lx", "-H", "-M", "-R",
		"-Tx", "-W", "-tWE", "@resp", "f.cpp", "", "-3x", "--help", "-O1;rm", "-wxxxx", "-v", "-g1"}
	for _, s := range bad {
		if err := checkFlags(families["omf"], []string{s}); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
	for _, s := range []string{"/O2", "/Gy", "-O2", "/GR-"} {
		if err := checkFlags(families["coff"], []string{s}); err != nil {
			t.Errorf("%s refused for coff: %v", s, err)
		}
	}
	for _, s := range []string{"/Fo:x", "/Fe", "/I.", "/D", "/FI", "@r", "/link", "/Tc", "/Zi"} {
		if err := checkFlags(families["coff"], []string{s}); err == nil {
			t.Errorf("%q accepted for coff", s)
		}
	}
}

func TestSwitchE(t *testing.T) {
	cfg := workspace(t, body, "int f() { return 0; }")
	cfg.Function.Flags = "-3 -Eevil.exe"
	stub := &stubRunner{object: omfWith(body)}
	if _, err := Check(context.Background(), cfg, stub); err == nil || stub.name != "" {
		t.Fatalf("-E accepted (err %v, compiler ran: %v)", err, stub.name != "")
	}
}

func TestPragmaAndIncludeRules(t *testing.T) {
	refused := []string{
		"#pragma option -Ox\nint f();",
		"  #  pragma  inline\nint f();",
		"#pragma startup init\n",
		"#pragma exit fini\n",
		"#pragma comment(lib, \"x\")\n",
		"#pragma\n",
		"#include \"../x.h\"\n",
		"#include <sub/../../x.h>\n",
		"#include \"/etc/x.h\"\n",
		"#include \"C:\\x.h\"\n",
		"#include \"..\\x.h\"\n",
		"#include MACRO\n",
		"__pragma(pack(1)) int f();",
	}
	for _, src := range refused {
		if ScanSource([]byte(src)) == "" {
			t.Errorf("accepted %q", src)
		}
	}
	allowed := []string{
		"#pragma pack(push, 1)\nstruct S { char a; };\n#pragma pack(pop)\n",
		"#pragma warn -par\n#pragma argsused\nint f(int x) { return 0; }\n",
		"#include \"types.h\"\n#include <sub/dir/x.h>\n",
		"// mentions pragma option in a comment only\nint f();",
	}
	for _, src := range allowed {
		if why := ScanSource([]byte(src)); why != "" {
			t.Errorf("refused %q: %s", src, why)
		}
	}
}

func TestEveryHeaderInTheTreeIsScanned(t *testing.T) {
	cfg := workspace(t, body, "#include \"inc/types.h\"\nint f() { return 0; }")
	if err := os.MkdirAll("inc/deep", 0o755); err != nil {
		t.Fatal(err)
	}
	// The header the source includes is clean; a different header the source never names is not.
	if err := os.WriteFile("inc/types.h", []byte("typedef int T;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stub := &stubRunner{object: omfWith(body)}
	if v, err := Check(context.Background(), cfg, stub); err != nil || !v.Same {
		t.Fatalf("clean tree: verdict = %+v, err = %v", v, err)
	}
	for name, content := range map[string]string{
		"inc/deep/other.h":  "inline int g() { __asm { nop } }\n",
		"inc/types.h":       "#pragma option -B\n",
		"inc/deep/x.INC":    "#include \"../../up.h\"\n",
		"inc/deep/other.cc": "int h() { _emit(1); }\n",
	} {
		if err := os.WriteFile(filepath.FromSlash(name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		stub = &stubRunner{object: omfWith(body)}
		_, err := Check(context.Background(), cfg, stub)
		var re *RefusedError
		if !errors.As(err, &re) || !strings.Contains(err.Error(), filepath.ToSlash(name)) || stub.name != "" {
			t.Errorf("%s: err = %v, compiler ran: %v", name, err, stub.name != "")
		}
		if err := os.Remove(filepath.FromSlash(name)); err != nil {
			t.Fatal(err)
		}
		if name == "inc/types.h" { // restore the clean header
			_ = os.WriteFile("inc/types.h", []byte("typedef int T;\n"), 0o600)
		}
	}
}

func TestWinePath(t *testing.T) {
	cases := map[string]string{
		"/tmp/x86gate-1/out.obj":  `Z:\tmp\x86gate-1\out.obj`,
		"/opt/bc5/BIN/BCC32.EXE":  `Z:\opt\bc5\BIN\BCC32.EXE`,
		"src/f.cpp":               `src\f.cpp`,
		`C:\BC5\INCLUDE`:          `C:\BC5\INCLUDE`,
		"C:/BC5/INCLUDE":          `C:\BC5\INCLUDE`,
		"/":                       `Z:\`,
		"/home/u/work tree/f.cpp": `Z:\home\u\work tree\f.cpp`,
	}
	for in, want := range cases {
		if got := WinePath(in); got != want {
			t.Errorf("WinePath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWineCommandUsesWindowsPaths(t *testing.T) {
	name, args, err := buildCommand(families["omf"], "wine", "/opt/bc5", "/tmp/g/out.obj", "src/f.cpp", []string{"-3"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{`Z:\opt\bc5\BIN\BCC32.EXE`, "-c", "-3", `-IZ:\opt\bc5\INCLUDE`, `-oZ:\tmp\g\out.obj`, `src\f.cpp`}
	if name != "wine" || strings.Join(args, "|") != strings.Join(want, "|") {
		t.Fatalf("wine command = %s %q", name, args)
	}
	name, args, err = buildCommand(families["omf"], "native", "/opt/bc5", "/tmp/g/out.obj", "src/f.cpp", []string{"-3"}, nil)
	if err != nil || name != "/opt/bc5/BIN/BCC32.EXE" || args[len(args)-1] != "src/f.cpp" {
		t.Fatalf("native command = %s %q, %v", name, args, err)
	}
}
