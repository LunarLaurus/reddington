package x86gate

import (
	"bytes"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
	"reddington/internal/settings"
)

// writeAt writes a file below the working folder, with its folders.
func writeAt(t *testing.T, name, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
		t.Fatal(err)
	}
	put(t, name, text)
}

// versionTree makes a repository with one version and the named programs, and moves into its top.
func versionTree(t *testing.T, prefixes ...string) {
	t.Helper()
	t.Chdir(t.TempDir())
	var record, hashes strings.Builder
	record.WriteString("[[version]]\nname = \"base\"\ntitle = \"Base\"\n")
	for i, p := range prefixes {
		hash := strings.Repeat(string(rune('a'+i)), 64)
		if i > 0 {
			hashes.WriteString(", ")
		}
		hashes.WriteString(`"` + hash + `"`)
		record.WriteString("\n[[version.file]]\nprefix = \"" + p + "\"\ntitle = \"" + p + "\"\nexe = \"" + p +
			".EXE\"\ncompiler = \"msvc-6.0-8168\"\nsha256 = \"" + hash + "\"\n")
	}
	writeAt(t, ".reddington/scaffold.toml", "sha256 = ["+hashes.String()+"]\n\n"+record.String())
}

func tool(t *testing.T, args ...string) (int, string) {
	t.Helper()
	var out, errs bytes.Buffer
	code := run(args, &out, &errs, &stub{object: x86fixture.OMF([]x86fixture.Func{{Name: "@f$qv", Code: code}})})
	return code, out.String() + errs.String()
}

func TestLintReadsTheProgramOfTheFolder(t *testing.T) {
	versionTree(t, "gm", "ex")
	writeAt(t, "targets/base/gm/src/a.cpp", "int a;\n")
	writeAt(t, "targets/base/ex/src/a.cpp", "int* p = (int*)0x00491488;\n")
	const space = "0x410000-0x4e0000"
	if got, text := tool(t, "lint", "--addresses", space); got != 3 || !strings.Contains(text, "several programs") {
		t.Errorf("from the top: %d %s", got, text)
	}
	if got, text := tool(t, "lint", "--addresses", space, "targets/base/gm"); got != 0 || !strings.HasPrefix(text, "PASS") {
		t.Errorf("a folder named: %d %s", got, text)
	}
	t.Chdir("targets/base/ex")
	if got, text := tool(t, "lint", "--addresses", space); got != 1 || !strings.Contains(text, "targets/base/ex/src/a.cpp line 1") {
		t.Errorf("from the folder: %d %s", got, text)
	}
}

func TestSymbolsWorksFromAProgramFolder(t *testing.T) {
	versionTree(t, "gm", "ex")
	writeAt(t, "orig/base/GM.EXE", string(x86fixture.PE(0x400000, code)))
	writeAt(t, "targets/base/gm/src/f.cpp", "// 0x00401000 MATCH flags=-3 size=10\n// SYMBOL: f\nint f() { return 0; }\n")
	t.Chdir("targets/base/gm")
	got, text := tool(t, "symbols", "--target", "../../../orig/base/GM.EXE", "--compiler-dir", "cc")
	if got != 0 || !strings.Contains(text, "0 symbols from 1 of 1 functions") {
		t.Fatalf("exit %d: %s", got, text)
	}
	if got, text := tool(t, "symbols", "--verify-format"); got != 0 {
		t.Fatalf("verify: exit %d: %s", got, text)
	}
	if _, err := os.Stat("symbols.toml"); err != nil {
		t.Fatalf("the file is not in the program's folder, or the command did not come back: %v", err)
	}
}

// TestTheGateRunsFromAProgramFolder: the list writes its sources from the repository's top, and a path the person gives is
// read from where they stand.
func TestTheGateRunsFromAProgramFolder(t *testing.T) {
	versionTree(t, "gm", "ex")
	writeAt(t, "orig/base/GM.EXE", string(x86fixture.PE(0x400000, code)))
	writeAt(t, "targets/base/gm/src/f.cpp", "int f() { return 0; }\n")
	writeAt(t, "targets/base/gm/functions.toml", strings.Replace(list, "src/f.cpp", "targets/base/gm/src/f.cpp", 1))
	t.Chdir("targets/base/gm")
	gate := []string{"--target", "../../../orig/base/GM.EXE", "--compiler-dir", "cc"}
	if got, text := tool(t, append([]string{"--function", "ww_00401000"}, gate...)...); got != 0 {
		t.Fatalf("one function: exit %d: %s", got, text)
	}
	if got, text := tool(t, append([]string{"regress", "--csv", "out.csv"}, gate...)...); got != 0 {
		t.Fatalf("regress: exit %d: %s", got, text)
	}
	if _, err := os.Stat("out.csv"); err != nil {
		t.Fatalf("the table is not where the person stood: %v", err)
	}
}

func TestTablesGoIntoTheProgramFolder(t *testing.T) {
	versionTree(t, "gm", "ex")
	writeAt(t, "targets/base/ex/ghidra_functions.txt", "")
	t.Chdir("targets/base/ex")
	flags := flag.NewFlagSet("tables", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	set := settings.New(flags, settings.ProcessEnv)
	out := set.String(settings.X86Out.WithDefault("tables"))
	if err := set.Parse(nil); err != nil {
		t.Fatal(err)
	}
	if err := inProgram(set); err != nil {
		t.Fatal(err)
	}
	if filepath.Clean(*out) != filepath.Join("..", "..", "..", "targets", "base", "ex", "tables") {
		t.Fatalf("out = %q", *out)
	}
}
