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

// unwine maps a Wine path (drive Z:) back to the host path the way Wine does, on a Unix host.
func unwine(p string) string {
	if filepath.Separator != '/' {
		return p
	}
	// An absolute path is Z:\...; a relative one (a recompiled program's object outside its own directory) has only its
	// backslashes, which name a file with backslashes in it on this host unless they are turned back.
	return strings.ReplaceAll(strings.TrimPrefix(p, "Z:"), "\\", "/")
}

// stubRunner stands in for the compiler: it records the command and writes a fixed object to the -o / /Fo path.
type stubRunner struct {
	object []byte
	fail   error
	out    string
	name   string
	args   []string
	env    []string
	// batch is the batch file a wine compile was run from, read when it was run.
	batch string
	// tmpExists says whether the directory the batch file sets TMP to was there when the compile ran.
	tmpExists bool
}

// batchTmpExists says whether the directory a batch file made by wineTempBatch sets TMP to exists now.
func batchTmpExists(batch string) bool {
	info, err := os.Stat(unwine(setValue(batch, "TMP")))
	return err == nil && info.IsDir()
}

// batchWords returns the words of the program's command line in a batch file made by wineTempBatch: the line that is
// neither the echo, a set, nor the exit. Quotes are removed.
func batchWords(batch string) []string {
	for _, line := range strings.Split(batch, "\r\n") {
		if line == "" || strings.HasPrefix(line, "@echo") || strings.HasPrefix(line, "set ") ||
			strings.HasPrefix(line, "if ") || x86fixture.IsPreprocessLine(line) || strings.HasPrefix(line, "exit ") {
			continue
		}
		var words []string
		var cur strings.Builder
		quoted := false
		for _, r := range line {
			switch {
			case r == '"':
				quoted = !quoted
			case r == ' ' && !quoted:
				words = append(words, cur.String())
				cur.Reset()
			default:
				cur.WriteRune(r)
			}
		}
		return append(words, cur.String())
	}
	return nil
}

// RunEnv records the added environment and runs as Run does.
func (s *stubRunner) RunEnv(ctx context.Context, name string, args, env []string) ([]byte, error) {
	s.env = env
	return s.Run(ctx, name, args)
}

func (s *stubRunner) Run(_ context.Context, name string, args []string) ([]byte, error) {
	if out, done := x86fixture.Preprocess("", name, args); done {
		return out, nil
	}
	s.name, s.args, s.batch, s.tmpExists = name, args, "", false
	if s.fail != nil {
		return []byte(s.out), s.fail
	}
	if name == "wine" && len(args) == 1 && strings.HasSuffix(args[0], ".bat") {
		// A wine compile runs from a batch file: the program's own arguments are the words of its command line.
		raw, err := os.ReadFile(unwine(args[0]))
		if err != nil {
			return nil, err
		}
		s.batch = string(raw)
		s.tmpExists = batchTmpExists(s.batch)
		args = batchWords(s.batch)
	}
	for _, a := range args {
		for _, p := range []string{"-o", "/Fo"} {
			if strings.HasPrefix(a, p) {
				if err := os.WriteFile(unwine(strings.TrimPrefix(a, p)), s.object, 0o600); err != nil {
					return nil, err
				}
			}
		}
	}
	return []byte(s.out), nil
}

var (
	body     = []byte{0x55, 0x8b, 0xec, 0xe8, 0, 0, 0, 0, 0x5d, 0xc3}
	otherBit = []byte{0x55, 0x8b, 0xec, 0xe8, 0, 0, 0, 0, 0x5d, 0xc2}
)

// workspace writes a target PE with code at VA 0x401000 and a source file, and moves into the directory.
func workspace(t *testing.T, code []byte, source string) Config {
	t.Helper()
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile("target.exe", x86fixture.PE(0x400000, code), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("f.cpp", []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	return Config{
		Target:      "target.exe",
		CompilerDir: filepath.ToSlash(filepath.Join(dir, "compiler")),
		Function:    Function{Name: "f", Source: "f.cpp", Address: 0x401000, Size: len(body), Flags: "-3"},
	}
}

func omfWith(code []byte, fixups ...int) []byte {
	return x86fixture.OMF([]x86fixture.Func{{Name: "@f$qv", Code: code, Fixups: fixups}})
}

func TestSame(t *testing.T) {
	cfg := workspace(t, body, "int f() { return 0; }")
	v, err := Check(context.Background(), cfg, &stubRunner{object: omfWith(body)})
	if err != nil || !v.Same || v.Masked != 0 {
		t.Fatalf("verdict = %+v, err = %v", v, err)
	}
	if v.Reason != "10 bytes at 0x00401000 (resolved 0, masked 0)" {
		t.Fatalf("reason = %q", v.Reason)
	}
}

func TestDifferentBytes(t *testing.T) {
	cfg := workspace(t, body, "int f() { return 0; }")
	v, err := Check(context.Background(), cfg, &stubRunner{object: omfWith(otherBit)})
	if err != nil || v.Same {
		t.Fatalf("verdict = %+v, err = %v", v, err)
	}
	if v.Reason != "byte 9 (address 0x00401009) differs" { // no byte values: the line must not copy target bytes
		t.Fatalf("reason = %q", v.Reason)
	}
	if v.Distance == nil || v.Distance.Bytes < 1 {
		t.Fatalf("a mismatch must carry a distance with at least one differing byte, got %+v", v.Distance)
	}
}

func TestMaskedBytesAreCountedAndLimited(t *testing.T) {
	// The target has a different call displacement than the object: only the fixup mask makes them agree.
	target := append([]byte(nil), body...)
	copy(target[4:8], []byte{0x10, 0x20, 0x30, 0x40})
	cfg := workspace(t, target, "int f() { return g(); }")
	stub := &stubRunner{object: omfWith(body, 4)}

	v, err := Check(context.Background(), cfg, stub)
	if err != nil || v.Same || v.Masked != 4 || !strings.Contains(v.Reason, "4 masked bytes exceed the limit of 0") {
		t.Fatalf("default limit: verdict = %+v, err = %v", v, err)
	}
	cfg.MaxMasked = 4
	v, err = Check(context.Background(), cfg, stub)
	if err != nil || !v.Same || v.Masked != 4 || !strings.HasSuffix(v.Reason, "masked 4)") {
		t.Fatalf("limit 4: verdict = %+v, err = %v", v, err)
	}
	// An unmasked difference is still caught when masking is allowed.
	cfg.Function.Size = len(body)
	v, err = Check(context.Background(), cfg, &stubRunner{object: omfWith(otherBit, 4)})
	if err != nil || v.Same {
		t.Fatalf("masked object with another difference: verdict = %+v, err = %v", v, err)
	}
}

func TestCompileFailure(t *testing.T) {
	cfg := workspace(t, body, "int f() {")
	stub := &stubRunner{fail: errors.New("exit status 1"), out: "Error f.cpp 1: Compound statement missing }\nmore"}
	_, err := Check(context.Background(), cfg, stub)
	var ce *CompileError
	if !errors.As(err, &ce) || !strings.Contains(ce.Error(), "Compound statement missing") {
		t.Fatalf("err = %v", err)
	}
}

// A compiler that prints a banner first must not hide the reason: the message carries the first line that reports an error.
func TestCompileErrorNamesTheErrorLineNotTheBanner(t *testing.T) {
	banner := "Microsoft (R) 32-bit C/C++ Optimizing Compiler Version 12.00.8168 for 80x86\n" +
		"Copyright (C) Microsoft Corp 1984-1998. All rights reserved.\n\n"
	for name, tc := range map[string]struct{ out, want string }{
		"msvc":          {banner + "f.cpp\nf.cpp(1) : error C2143: syntax error : missing ';'\n", "f.cpp(1) : error C2143"},
		"colon":         {banner + "f.cpp:1: error: expected ';'\n", "f.cpp:1: error: expected ';'"},
		"no error line": {banner + "something went wrong\n", "Microsoft (R) 32-bit"},
		"empty":         {"", ""},
	} {
		got := (&CompileError{Output: tc.out, Err: errors.New("exit status 2")}).Error()
		if !strings.HasPrefix(got, "compile failed: exit status 2: ") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: %q does not name %q", name, got, tc.want)
		}
		if name != "no error line" && name != "empty" && strings.Contains(got, "Microsoft (R)") {
			t.Errorf("%s: the banner is in %q", name, got)
		}
	}
}

func TestCorruptObjectIsACompileError(t *testing.T) {
	cfg := workspace(t, body, "int f() { return 0; }")
	for name, obj := range map[string][]byte{"truncated": omfWith(body)[:20], "garbage": []byte("not an object"), "none": nil} {
		stub := &stubRunner{object: obj}
		_, err := Check(context.Background(), cfg, stub)
		var ce *CompileError
		if !errors.As(err, &ce) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestNoObjectWritten(t *testing.T) {
	cfg := workspace(t, body, "int f() { return 0; }")
	// A runner that succeeds but writes nothing.
	_, err := Check(context.Background(), cfg, runnerFunc(func() {}))
	var ce *CompileError
	if !errors.As(err, &ce) {
		t.Fatalf("err = %v", err)
	}
}

type runnerFunc func()

func (f runnerFunc) Run(context.Context, string, []string) ([]byte, error) { f(); return nil, nil }

func TestFunctionNotFound(t *testing.T) {
	cfg := workspace(t, body, "int f() { return 0; }")
	cfg.Function.Symbol = "nothing"
	v, err := Check(context.Background(), cfg, &stubRunner{object: omfWith(body)})
	if err != nil || v.Same || !strings.Contains(v.Reason, "function not found") {
		t.Fatalf("verdict = %+v, err = %v", v, err)
	}
}

func TestSingleFunctionFallback(t *testing.T) {
	cfg := workspace(t, body, "int h() { return 0; }")
	cfg.Function.Name = "ww_00401000" // not a substring of the symbol
	v, err := Check(context.Background(), cfg, &stubRunner{object: omfWith(body)})
	if err != nil || !v.Same {
		t.Fatalf("one function, no symbol: verdict = %+v, err = %v", v, err)
	}
	two := x86fixture.OMF([]x86fixture.Func{{Name: "@x$qv", Code: body}, {Name: "@y$qv", Code: body}})
	v, err = Check(context.Background(), cfg, &stubRunner{object: two})
	if err != nil || v.Same {
		t.Fatalf("two functions, no match: verdict = %+v, err = %v", v, err)
	}
}

func TestSizeMismatch(t *testing.T) {
	cfg := workspace(t, append(append([]byte(nil), body...), 0, 0, 0), "int f() { return 0; }")
	cfg.Function.Size = len(body) - 1
	v, err := Check(context.Background(), cfg, &stubRunner{object: omfWith(body)})
	if err != nil || v.Same || !strings.Contains(v.Reason, "size differs") {
		t.Fatalf("shorter declared size: verdict = %+v, err = %v", v, err)
	}
	if v.Distance == nil || v.Distance.Size != 1 {
		t.Fatalf("a size mismatch must still carry a distance, with a size difference of 1, got %+v", v.Distance)
	}
	cfg.Function.Size = len(body) + 1
	v, err = Check(context.Background(), cfg, &stubRunner{object: omfWith(body)})
	if err != nil || v.Same || !strings.Contains(v.Reason, "size differs") {
		t.Fatalf("longer declared size: verdict = %+v, err = %v", v, err)
	}
}

func TestForbiddenTokensAreRefusedBeforeCompile(t *testing.T) {
	for _, src := range []string{
		"int f() { _emit(0x90); }", "int f() { __asm { nop } }", "int f() { asm nop }", "int f() { _asm nop }",
		"__declspec(naked) int f() {}", "int f() { __emit__(1); }", "// .byte 0x90\nint f(){}", "int __based(x) *p;",
	} {
		cfg := workspace(t, body, src)
		stub := &stubRunner{object: omfWith(body)}
		_, err := Check(context.Background(), cfg, stub)
		var re *RefusedError
		if !errors.As(err, &re) {
			t.Errorf("%q: err = %v", src, err)
		}
		if stub.name != "" {
			t.Errorf("%q: the compiler ran", src)
		}
	}
	// The switches are scanned too.
	cfg := workspace(t, body, "int f() { return 0; }")
	cfg.Function.Flags = "-3 -DX=__emit__"
	if _, err := Check(context.Background(), cfg, &stubRunner{object: omfWith(body)}); !errors.As(err, new(*RefusedError)) {
		t.Errorf("a forbidden token in the switches was not refused: %v", err)
	}
	// Whole identifiers only: these contain forbidden letters but are not forbidden.
	if tok := ScanForbidden([]byte("int plasma, nakedness_, basm; int casm() {}")); tok != "" {
		t.Errorf("false positive on %q", tok)
	}
}

func TestBadConfig(t *testing.T) {
	cfg := workspace(t, body, "int f() { return 0; }")
	stub := &stubRunner{object: omfWith(body)}
	cases := map[string]func(*Config){
		"unknown format":   func(c *Config) { c.ObjFormat = "elf" },
		"unknown runner":   func(c *Config) { c.Runner = "docker" },
		"zero size":        func(c *Config) { c.Function.Size = 0 },
		"no compiler dir":  func(c *Config) { c.CompilerDir = "" },
		"negative masked":  func(c *Config) { c.MaxMasked = -1 },
		"missing target":   func(c *Config) { c.Target = "nope.exe" },
		"missing source":   func(c *Config) { c.Function.Source = "nope.cpp" },
		"source with ..":   func(c *Config) { c.Function.Source = "../f.cpp" },
		"address outside":  func(c *Config) { c.Function.Address = 0x900000 },
		"flag not switch":  func(c *Config) { c.Function.Flags = "-3 evil.cpp" },
		"flag output name": func(c *Config) { c.Function.Flags = "-3 -oelsewhere.obj" },
		"flag response":    func(c *Config) { c.Function.Flags = "@resp" },
	}
	for name, mutate := range cases {
		c := cfg
		mutate(&c)
		_, err := Check(context.Background(), c, stub)
		var ce *CompileError
		var re *RefusedError
		if err == nil || errors.As(err, &ce) || errors.As(err, &re) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if err := os.WriteFile("target.exe", []byte("MZ not a pe"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Check(context.Background(), cfg, stub); err == nil {
		t.Error("a target that is not a PE was accepted")
	}
}

func TestFlagsOverride(t *testing.T) {
	cfg := workspace(t, body, "int f() { return 0; }")
	stub := &stubRunner{object: omfWith(body)}
	if _, err := Check(context.Background(), cfg, stub); err != nil {
		t.Fatal(err)
	}
	if !contains(stub.args, "-3") {
		t.Fatalf("base flags missing: %v", stub.args)
	}
	over := "-5 -O2"
	cfg.Flags = &over
	if _, err := Check(context.Background(), cfg, stub); err != nil {
		t.Fatal(err)
	}
	if contains(stub.args, "-3") || !contains(stub.args, "-5") || !contains(stub.args, "-O2") {
		t.Fatalf("override not applied: %v", stub.args)
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func TestCommandLines(t *testing.T) {
	cfg := workspace(t, body, "int f() { return 0; }")
	stub := &stubRunner{object: omfWith(body)}
	if _, err := Check(context.Background(), cfg, stub); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(stub.name, "/compiler/BIN/BCC32.EXE") || stub.args[0] != "-c" || stub.args[len(stub.args)-1] != "f.cpp" {
		t.Fatalf("native Borland: %s %v", stub.name, stub.args)
	}
	if !contains(stub.args, "-I"+cfg.CompilerDir+"/INCLUDE") {
		t.Fatalf("include switch missing: %v", stub.args)
	}
	cfg.Runner = "wine"
	withProgramFile(t, cfg)
	if _, err := Check(context.Background(), cfg, stub); err != nil {
		t.Fatal(err)
	}
	words := batchWords(stub.batch)
	if stub.name != "wine" || len(words) < 2 || !strings.HasSuffix(words[0], `\compiler\BIN\BCC32.EXE`) || words[1] != "-c" {
		t.Fatalf("wine: %s %v\n%s", stub.name, stub.args, stub.batch)
	}
}

func TestCoffFamily(t *testing.T) {
	cfg := workspace(t, body, "int f() { return 0; }")
	cfg.ObjFormat = "coff"
	cfg.Function.Flags = "/O2 /Gy"
	stub := &stubRunner{object: x86fixture.COFF([]x86fixture.Func{{Name: "?f@@YAHXZ", Code: body}})}
	v, err := Check(context.Background(), cfg, stub)
	if err != nil || !v.Same {
		t.Fatalf("verdict = %+v, err = %v", v, err)
	}
	if !strings.HasSuffix(stub.name, "/compiler/bin/cl.exe") || stub.args[0] != "/c" || !contains(stub.args, "/O2") {
		t.Fatalf("cl command: %s %v", stub.name, stub.args)
	}
	var fo bool
	for _, a := range stub.args {
		fo = fo || strings.HasPrefix(a, "/Fo")
	}
	if !fo {
		t.Fatalf("no /Fo switch: %v", stub.args)
	}
}

func TestFunctionList(t *testing.T) {
	good := `
[[function]]
name = "ww_0043c8a4"
source = "src/ww_0043c8a4.cpp"
address = "0x0043c8a4"
size = 11
flags = "-3"
`
	list, err := ParseFunctions([]byte(good))
	if err != nil || len(list) != 1 || list[0].Address != 0x43c8a4 || list[0].Size != 11 || list[0].Flags != "-3" {
		t.Fatalf("list = %+v, err = %v", list, err)
	}
	if _, err := FindFunction(list, "other"); err == nil {
		t.Error("an unknown function name was found")
	}
	bad := map[string]string{
		"dotdot":      strings.Replace(good, "src/ww_0043c8a4.cpp", "src/../x.cpp", 1),
		"absolute":    strings.Replace(good, "src/ww_0043c8a4.cpp", "/etc/x.cpp", 1),
		"drive":       strings.Replace(good, "src/ww_0043c8a4.cpp", "C:/x.cpp", 1),
		"bad address": strings.Replace(good, "0x0043c8a4", "zz", 1),
		"zero size":   strings.Replace(good, "size = 11", "size = 0", 1),
		"unknown key": good + "extra = 1\n",
		"duplicate":   good + good,
	}
	for name, text := range bad {
		if _, err := ParseFunctions([]byte(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
