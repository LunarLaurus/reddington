package gate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reddington/internal/adapters/x86/x86fixture"
	"strings"
	"testing"
)

// setValue returns the value a batch file gives the variable name, or "" when it does not set it.
func setValue(batch, name string) string {
	prefix := `set "` + name + "="
	for _, line := range strings.Split(batch, "\r\n") {
		if strings.HasPrefix(line, prefix) {
			return strings.TrimSuffix(strings.TrimPrefix(line, prefix), `"`)
		}
	}
	return ""
}

// withProgramFile makes the Borland compiler program of cfg exist, as a wine compile requires, and returns its path.
func withProgramFile(t *testing.T, cfg Config) string {
	t.Helper()
	path := filepath.Join(cfg.CompilerDir, "BIN", "BCC32.EXE")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("MZ"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestWineCompilesSetTheirOwnTemp is the test of issue 377: wine gives a Windows program the TMP and TEMP of its prefix
// whatever the host environment says, so a compile must set them inside wine, and each to a directory of its own.
func TestWineCompilesSetTheirOwnTemp(t *testing.T) {
	cfg := workspace(t, body, "int f() { return 0; }")
	cfg.Runner = "wine"
	withProgramFile(t, cfg)
	var temps []string
	for i := 0; i < 2; i++ {
		stub := &stubRunner{object: omfWith(body)}
		if _, err := Check(context.Background(), cfg, stub); err != nil {
			t.Fatal(err)
		}
		if stub.name != "wine" || len(stub.args) != 1 || !strings.HasSuffix(stub.args[0], scratchBatch) {
			t.Fatalf("wine is to run the batch file alone: %s %v", stub.name, stub.args)
		}
		tmp, temp := setValue(stub.batch, "TMP"), setValue(stub.batch, "TEMP")
		if tmp == "" || tmp != temp {
			t.Fatalf("TMP %q and TEMP %q must be set, to one directory:\n%s", tmp, temp, stub.batch)
		}
		if !strings.HasSuffix(tmp, `\tmp`) || !strings.Contains(tmp, scratchPrefix) {
			t.Fatalf("TMP %q is not a directory inside the compile's scratch directory", tmp)
		}
		if !strings.HasSuffix(stub.batch, "exit /b %ERRORLEVEL%\r\n") {
			t.Fatalf("the compiler's exit code is not passed on:\n%s", stub.batch)
		}
		temps = append(temps, tmp)
	}
	if temps[0] == temps[1] {
		t.Fatalf("two compiles were given the same temporary directory %q", temps[0])
	}
}

// TestNativeCompilesNeedNoBatch keeps the native runner as it was: the compiler is run directly.
func TestNativeCompilesNeedNoBatch(t *testing.T) {
	cfg := workspace(t, body, "int f() { return 0; }")
	stub := &stubRunner{object: omfWith(body)}
	if _, err := Check(context.Background(), cfg, stub); err != nil {
		t.Fatal(err)
	}
	if stub.batch != "" || strings.HasSuffix(stub.name, ".bat") {
		t.Fatalf("a native compile ran a batch file: %s %v", stub.name, stub.args)
	}
}

func TestWineTempBatchQuoting(t *testing.T) {
	dir := t.TempDir()
	tmp := `Z:\work dir\.x86gate-1\tmp`
	args := []string{
		`Z:\opt\Microsoft Visual C++\bin\CL.EXE`, "/nologo", "/c", "/O1",
		`/FoZ:\work dir\out.obj`, `/IZ:\inc\`, `/IZ:\inc dir\`, `Z:\src\100%.cpp`, `Z:\src\a&b.cpp`,
	}
	name, wineArgs, err := wineTempBatch(dir, tmp, args)
	if err != nil {
		t.Fatal(err)
	}
	if name != "wine" || len(wineArgs) != 1 {
		t.Fatalf("command %s %v", name, wineArgs)
	}
	raw, err := os.ReadFile(filepath.Join(dir, scratchBatch))
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{
		"@echo off",
		`set "TMP=Z:\work dir\.x86gate-1\tmp"`,
		`set "TEMP=Z:\work dir\.x86gate-1\tmp"`,
		`"Z:\opt\Microsoft Visual C++\bin\CL.EXE" /nologo /c /O1 "/FoZ:\work dir\out.obj" /IZ:\inc\ ` +
			`"/IZ:\inc dir\\" Z:\src\100%%.cpp "Z:\src\a&b.cpp"`,
		"exit /b %ERRORLEVEL%",
		"",
	}, "\r\n")
	if string(raw) != want {
		t.Fatalf("batch file\n got: %q\nwant: %q", raw, want)
	}
}

func TestWineTempBatchRefusesWhatItCannotQuote(t *testing.T) {
	bad := []string{`Z:\a"b.cpp`, "Z:\\a\nb.cpp", "Z:\\a\rb.cpp", "Z:\\a\x00b.cpp", "Z:\\a\x1ab.cpp", "Z:\\a\x01b.cpp",
		"Z:\\a\x1bb.cpp", "Z:\\a\x1fb.cpp"}
	for _, arg := range bad {
		if _, _, err := wineTempBatch(t.TempDir(), `Z:\tmp`, []string{"CL.EXE", arg}); err == nil {
			t.Errorf("argument %q was accepted", arg)
		}
		if _, _, err := wineTempBatch(t.TempDir(), `Z:\tmp`, []string{arg}); err == nil {
			t.Errorf("program %q was accepted", arg)
		}
		if _, _, err := wineTempBatch(t.TempDir(), arg, []string{"CL.EXE"}); err == nil {
			t.Errorf("TMP %q was accepted", arg)
		}
	}
	if _, _, err := wineTempBatch(t.TempDir(), "", []string{"CL.EXE"}); err == nil {
		t.Error("an empty temporary directory was accepted")
	}
}

// batchLine returns the line of a batch file that runs the program.
func batchLine(t *testing.T, raw []byte) string {
	t.Helper()
	lines := strings.Split(string(raw), "\r\n")
	if len(lines) < 5 {
		t.Fatalf("batch file has %d lines: %q", len(lines), raw)
	}
	return lines[3]
}

// TestWineTempBatchLeavesWhatTheInterpreterIgnoresBare checks that a comma, semicolon, equals sign (also as the first
// character of a word), parenthesis, @ and ! are written bare in an argument. It only compares the generated line.
// What it relies on was seen under wine's cmd, and is recorded in the message of commit b098507 and of the commit
// after it: the word "src.asm,out.obj;" quoted reached a program that reads its own command line (the MASM
// assembler) with the quotes and bare reached it unchanged, and a word that starts with , ; or = did too.
func TestWineTempBatchLeavesWhatTheInterpreterIgnoresBare(t *testing.T) {
	dir := t.TempDir()
	args := []string{`Z:\work\masm386-r.exe`, "/Ml", `src.asm,out.obj;`, "/DFOO=1", "-DX=(1)", `Z:\work\a(b)\x.c`, "a!b",
		"@c", ",x", ";y", "=z", ",", "/Fo,x"}
	if _, _, err := wineTempBatch(dir, `Z:\work\tmp`, args); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, scratchBatch))
	if err != nil {
		t.Fatal(err)
	}
	want := `Z:\work\masm386-r.exe /Ml src.asm,out.obj; /DFOO=1 -DX=(1) Z:\work\a(b)\x.c a!b @c ,x ;y =z , /Fo,x`
	if got := batchLine(t, raw); got != want {
		t.Fatalf("command line\n got: %s\nwant: %s", got, want)
	}
}

// TestWineTempBatchQuotesTheProgramName checks that the program's name is quoted when it holds , ; = or a parenthesis.
// The message of commit b098507 records why: under wine's cmd `Z:\work\a,b\probe.exe x` and `Z:\work\p(1)\probe.exe x`
// both failed with "Can't recognize ... as an internal or external command", while the quoted names ran.
func TestWineTempBatchQuotesTheProgramName(t *testing.T) {
	for _, prog := range []string{`Z:\work\a,b\p.exe`, `Z:\work\p(1)\p.exe`, `Z:\work\a;b\p.exe`, `Z:\work\a=b\p.exe`} {
		dir := t.TempDir()
		if _, _, err := wineTempBatch(dir, `Z:\work\tmp`, []string{prog, "x"}); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(filepath.Join(dir, scratchBatch))
		if err != nil {
			t.Fatal(err)
		}
		if got, want := batchLine(t, raw), `"`+prog+`" x`; got != want {
			t.Errorf("command line\n got: %s\nwant: %s", got, want)
		}
	}
}

// TestWineTempBatchRefusesNonASCII checks that a non-ASCII path, argument or TMP is refused with errBatchNonASCII. The
// message of commit b098507 records why: the batch file is read in the OEM code page, under wine's cmd a UTF-8 path
// reached the program as other characters, and "chcp 65001" did not change it.
func TestWineTempBatchRefusesNonASCII(t *testing.T) {
	for _, arg := range []string{"Z:\\work\\caf\u00e9.c", "/IZ:\\inc\\\u00fc dir"} {
		_, _, err := wineTempBatch(t.TempDir(), `Z:\work\tmp`, []string{"CL.EXE", arg})
		if !errors.Is(err, errBatchNonASCII) {
			t.Errorf("%q: err = %v, want errBatchNonASCII", arg, err)
		}
	}
	_, _, err := wineTempBatch(t.TempDir(), "Z:\\work\\t\u00e9mp", []string{"CL.EXE"})
	if !errors.Is(err, errBatchNonASCII) {
		t.Errorf("a non-ASCII TMP: err = %v, want errBatchNonASCII", err)
	}
}

// TestWineTempBatchRefusesALongLine checks that a line over maxBatchLine characters is refused and one at the limit is
// not. The message of commit b098507 records why: under wine's cmd a longer line was cut (175 of 300 arguments arrived)
// and the rest was run as another command.
func TestWineTempBatchRefusesALongLine(t *testing.T) {
	line := func(n int) []string {
		prog := `Z:\work\cl.exe`
		return []string{prog, strings.Repeat("a", n-len(prog)-1)}
	}
	if _, _, err := wineTempBatch(t.TempDir(), `Z:\work\tmp`, line(maxBatchLine)); err != nil {
		t.Fatalf("a line of %d characters was refused: %v", maxBatchLine, err)
	}
	_, _, err := wineTempBatch(t.TempDir(), `Z:\work\tmp`, line(maxBatchLine+1))
	if !errors.Is(err, errBatchLineTooLong) {
		t.Fatalf("a line of %d characters: err = %v, want errBatchLineTooLong", maxBatchLine+1, err)
	}
}

// TestWineTempBatchKeepsATabInsideQuotes checks that a tab stays in a word, which is then quoted, and in TMP. The
// message of commit 5e4a1c8 records why a tab is allowed and the other control characters are not: under
// wine's cmd a tab inside quotes, and in the value of a set line, reached the program unchanged.
func TestWineTempBatchKeepsATabInsideQuotes(t *testing.T) {
	dir := t.TempDir()
	if _, _, err := wineTempBatch(dir, "Z:\\work\\t\tmp", []string{`Z:\work\cl.exe`, "a\tb"}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, scratchBatch))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := setValue(string(raw), "TMP"), "Z:\\work\\t\tmp"; got != want {
		t.Errorf("TMP = %q, want %q", got, want)
	}
	if got, want := batchLine(t, raw), "Z:\\work\\cl.exe \"a\tb\""; got != want {
		t.Errorf("command line\n got: %q\nwant: %q", got, want)
	}
}

// TestWineTempBatchPassesASpacedScratchDirectoryAsOneArgument checks that the one argument wine is given is the batch
// file's path as it stands, with the space in it, which is how exec starts a process (no shell splits it). Under the
// worker image's wine such a path started the batch (see the message of commit 5e4a1c8).
func TestWineTempBatchPassesASpacedScratchDirectoryAsOneArgument(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "scratch dir (1)")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	name, args, err := wineTempBatch(dir, `Z:\work\tmp`, []string{`Z:\work\cl.exe`, "x"})
	if err != nil {
		t.Fatal(err)
	}
	abs, err := filepath.Abs(filepath.Join(dir, scratchBatch))
	if err != nil {
		t.Fatal(err)
	}
	if name != "wine" || len(args) != 1 || args[0] != WinePath(abs) || !strings.Contains(args[0], "scratch dir (1)") {
		t.Fatalf("command %s %q, want wine and the one argument %q", name, args, WinePath(abs))
	}
	if _, err := os.Stat(abs); err != nil {
		t.Fatalf("the batch file is not where wine is told: %v", err)
	}
}

// TestWineCompileWithADirectoryAsProgramIsNamed: a directory where the program should be is reported by name too.
func TestWineCompileWithADirectoryAsProgramIsNamed(t *testing.T) {
	cfg := workspace(t, body, "int f() { return 0; }")
	cfg.Runner = "wine"
	if err := os.MkdirAll(filepath.Join(cfg.CompilerDir, "BIN", "BCC32.EXE"), 0o755); err != nil {
		t.Fatal(err)
	}
	stub := &stubRunner{object: omfWith(body)}
	_, err := Check(context.Background(), cfg, stub)
	var ce *CompileError
	if err == nil || !strings.Contains(err.Error(), "BCC32.EXE") {
		t.Fatalf("err = %v, want an error naming BCC32.EXE", err)
	}
	if !errors.As(err, &ce) || !strings.Contains(err.Error(), "directory") {
		t.Fatalf("err = %v, want a CompileError that says it is a directory", err)
	}
	if stub.name != "" {
		t.Fatalf("a directory was run as the program: %s %v", stub.name, stub.args)
	}
}

// TestWineCompileWithoutProgramIsNamed: a program that does not exist is reported by name, not as the interpreter's
// "not recognized" (exit 9009), and nothing is run.
func TestWineCompileWithoutProgramIsNamed(t *testing.T) {
	cfg := workspace(t, body, "int f() { return 0; }")
	cfg.Runner = "wine"
	stub := &stubRunner{object: omfWith(body)}
	_, err := Check(context.Background(), cfg, stub)
	var ce *CompileError
	if !errors.As(err, &ce) || !strings.Contains(err.Error(), "BCC32.EXE") || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("err = %v, want a CompileError naming the missing BCC32.EXE", err)
	}
	if stub.name != "" {
		t.Fatalf("a missing program was run: %s %v", stub.name, stub.args)
	}
}

// dirBatchStub is a DirRunner that runs a wine compile from its batch file, as stubRunner does, and records the
// working directory it was given and whether the temporary directory the batch file names was there when it ran.
type dirBatchStub struct {
	stubRunner
	dir string
}

func (s *dirBatchStub) RunIn(_ context.Context, dir, name string, args, env []string) ([]byte, error) {
	if out, done := x86fixture.Preprocess(dir, name, args); done {
		return out, nil
	}
	s.dir, s.name, s.args, s.env = dir, name, args, env
	raw, err := os.ReadFile(unwine(args[0]))
	if err != nil {
		return nil, err
	}
	s.batch = string(raw)
	s.tmpExists = batchTmpExists(s.batch)
	for _, w := range batchWords(s.batch) {
		if p, ok := strings.CutPrefix(w, "-o"); ok {
			if p = unwine(p); !filepath.IsAbs(p) {
				p = filepath.Join(dir, p)
			}
			return nil, os.WriteFile(p, s.object, 0o600)
		}
	}
	return nil, fmt.Errorf("no -o word in %q", s.batch)
}

// TestWineRecompiledProgramSetsItsOwnTempInsideWine is issue 377 for a recompiled program. Wine ignores the TMP of the
// process that starts a Windows program whatever form it has (a D: path and a Z: path were both ignored by the
// worker image's wine; see the message of commit 5e4a1c8), so a recompiled program under wine is started
// from a batch file, with TMP and TEMP set to the Z: form of its own temporary directory on the host, not the D: form
// that only a native build maps. Both kinds of runner are covered: the one that runs the compile in a directory of its
// own (what regress --jobs N uses) and the one that does not.
func TestWineRecompiledProgramSetsItsOwnTempInsideWine(t *testing.T) {
	saved := linkEntry
	t.Cleanup(func() { linkEntry = saved })
	// The working directory of a recompiled compile holds a link to every entry of the tree. The stub reads none of them,
	// so an empty file stands in for each, and the test does not need the privilege to make symbolic links.
	linkEntry = func(_, link string) error { return os.WriteFile(link, nil, 0o600) }
	for _, perDir := range []bool{false, true} {
		cfg := workspace(t, body, "int f() { return 0; }")
		cfg.Runner = "wine"
		cfg.CompilerKind = KindRecompiled
		withProgramFile(t, cfg)
		var temps []string
		for i := 0; i < 2; i++ {
			var run Runner
			var base *stubRunner
			var dirStub *dirBatchStub
			if perDir {
				dirStub = &dirBatchStub{stubRunner: stubRunner{object: omfWith(body)}}
				run, base = dirStub, &dirStub.stubRunner
			} else {
				base = &stubRunner{object: omfWith(body)}
				run = base
			}
			if _, err := Check(context.Background(), cfg, run); err != nil {
				t.Fatalf("perDir %v: %v", perDir, err)
			}
			if base.name != "wine" || len(base.args) != 1 || !strings.HasSuffix(base.args[0], scratchBatch) {
				t.Fatalf("perDir %v: a recompiled program under wine is to run from the batch file alone: %s %v",
					perDir, base.name, base.args)
			}
			tmp, temp := setValue(base.batch, "TMP"), setValue(base.batch, "TEMP")
			if tmp == "" || tmp != temp || strings.HasPrefix(tmp, "D:") || !strings.Contains(tmp, scratchPrefix) {
				t.Fatalf("perDir %v: TMP %q and TEMP %q must be one host directory in the scratch directory, not on D:",
					perDir, tmp, temp)
			}
			if perDir {
				if dirStub.dir == "" {
					t.Fatal("the compile ran in the tree, so the per-directory path was not tested")
				}
				host, err := filepath.Abs(filepath.Join(dirStub.dir, scratchTmp))
				if err != nil {
					t.Fatal(err)
				}
				if want := WinePath(host); tmp != want {
					t.Errorf("TMP = %q, want %q (the temporary directory of the working directory)", tmp, want)
				}
			}
			if !base.tmpExists {
				t.Errorf("perDir %v: the directory %q did not exist when the compile ran", perDir, tmp)
			}
			found := false
			for _, e := range base.env {
				found = found || strings.HasPrefix(e, "BORLAND=")
			}
			if !found {
				t.Errorf("perDir %v: the variables of the program's family are gone: %v", perDir, base.env)
			}
			temps = append(temps, tmp)
		}
		if temps[0] == temps[1] {
			t.Errorf("perDir %v: two compiles were given the same temporary directory %q", perDir, temps[0])
		}
	}
}
