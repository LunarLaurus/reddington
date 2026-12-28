package x86gate

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

func stitchRun(t *testing.T, s *listStub, extra ...string) (int, string, string) {
	t.Helper()
	args := append([]string{"stitch", "--target", "WIDGET.EXE", "--compiler-dir", "cc", "--out", "stitched.exe"}, extra...)
	var out, errb bytes.Buffer
	code := run(args, &out, &errb, s)
	return code, out.String(), errb.String()
}

func mustRead(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestStitchAllSame(t *testing.T) {
	s := regressTree(t, 3)
	original := mustRead(t, "WIDGET.EXE")
	got, out, errText := stitchRun(t, s, "--report", "report.txt")
	want := "f0 0x00401000 3 STITCHED\n" +
		"f1 0x00401003 3 STITCHED\n" +
		"f2 0x00401006 3 STITCHED\n" +
		"functions stitched: 3\n" +
		"bytes stitched: 9\n" +
		"functions skipped: 0\n" +
		"functions refused: 0\n" +
		"stitched image equals the original: yes, 0 differing bytes\n"
	if got != 0 || out != want || errText != "" {
		t.Fatalf("exit %d\nstdout %q\nwant   %q\nstderr %q", got, out, want, errText)
	}
	if !bytes.Equal(mustRead(t, "stitched.exe"), original) {
		t.Error("the stitched file differs from the original")
	}
	if !bytes.Equal(mustRead(t, "WIDGET.EXE"), original) {
		t.Error("the target changed")
	}
	if string(mustRead(t, "report.txt")) != want {
		t.Error("the report file is not the report")
	}
}

func TestStitchDifferingFunctionsGiveNo(t *testing.T) {
	s := regressTree(t, 3)
	s.objects["f1.cpp"] = x86fixture.OMF([]x86fixture.Func{{Name: "@f1$qv", Code: []byte{0xb0, 0x63, 0xc3}}})
	got, out, _ := stitchRun(t, s)
	if got != 1 || !strings.HasSuffix(out, "stitched image equals the original: no, 1 differing bytes\n") {
		t.Fatalf("exit %d\n%s", got, out)
	}
	if mustRead(t, "stitched.exe")[0x200+4] != 0x63 {
		t.Error("the stitched file does not hold the compiled byte")
	}
}

func TestStitchSkipsUnresolvedAndRefusesBadSizeAndAddress(t *testing.T) {
	s := regressTree(t, 3)
	s.objects["f0.cpp"] = x86fixture.OMF([]x86fixture.Func{{Name: "@f0$qv", Code: []byte{0xe8, 0, 0, 0, 0, 0x90, 0xc3},
		Refs: []x86fixture.Ref{{Offset: 1, Symbol: "_printf", Rel: true}}}})
	list := mustRead(t, ".reddington/functions.toml")
	// f0 becomes a 7-byte call function; the image gets room for it.
	edited := strings.Replace(string(list), "size = 3", "size = 7", 1)
	edited = strings.Replace(edited, "0x00401003", "0x00401010", 1)
	edited = strings.Replace(edited, "0x00401006", "0x00401020", 1)
	if err := os.WriteFile(".reddington/functions.toml", []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	image := append(make([]byte, 0, 64), 0xe8, 0, 0, 0, 0, 0x90, 0xc3)
	image = append(image, make([]byte, 0x30-len(image))...)
	copy(image[0x10:], fnCode(1))
	copy(image[0x20:], fnCode(2))
	if err := os.WriteFile("WIDGET.EXE", x86fixture.PE(0x400000, image), 0o600); err != nil {
		t.Fatal(err)
	}
	got, out, _ := stitchRun(t, s)
	if got != 0 || !strings.Contains(out, `f0 0x00401000 7 SKIPPED unresolved 4-byte fixup to "_printf" at +1`) ||
		!strings.Contains(out, "functions skipped: 1\n") || !strings.Contains(out, "yes, 0 differing bytes") {
		t.Fatalf("skip: exit %d\n%s", got, out)
	}

	// A declared size the object does not have.
	s = regressTree(t, 2)
	list = mustRead(t, ".reddington/functions.toml")
	if err := os.WriteFile(".reddington/functions.toml", []byte(strings.Replace(string(list), "size = 3", "size = 2", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	got, out, _ = stitchRun(t, s)
	if got != 1 || !strings.Contains(out, "f0 0x00401000 2 REFUSED size differs") || !strings.Contains(out, "functions refused: 1\n") {
		t.Fatalf("size: exit %d\n%s", got, out)
	}

	// An address outside the file data.
	s = regressTree(t, 2)
	list = mustRead(t, ".reddington/functions.toml")
	if err := os.WriteFile(".reddington/functions.toml", []byte(strings.Replace(string(list), "0x00401003", "0x00409000", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	got, out, _ = stitchRun(t, s)
	if got != 3 || !strings.Contains(out, "f1 0x00409000 3 REFUSED address 0x00409000") {
		t.Fatalf("address: exit %d\n%s", got, out)
	}
}

func TestStitchCompileFailureIsExit2(t *testing.T) {
	s := regressTree(t, 2)
	s.fail["f1.cpp"] = true
	got, out, _ := stitchRun(t, s)
	if got != 2 || !strings.Contains(out, "f1 0x00401003 3 REFUSED compile failed") {
		t.Fatalf("exit %d\n%s", got, out)
	}
}

func TestStitchNeverWritesOverTheTarget(t *testing.T) {
	s := regressTree(t, 2)
	original := mustRead(t, "WIDGET.EXE")
	for _, out := range []string{"WIDGET.EXE", "./WIDGET.EXE", "sub/../WIDGET.EXE"} {
		var stdout, stderr bytes.Buffer
		args := []string{"stitch", "--target", "WIDGET.EXE", "--compiler-dir", "cc", "--out", out}
		if got := run(args, &stdout, &stderr, s); got != 3 || !strings.Contains(stderr.String(), "same file") || stdout.Len() != 0 {
			t.Errorf("--out %s: exit %d, stdout %q, stderr %q", out, got, stdout.String(), stderr.String())
		}
	}
	if !bytes.Equal(mustRead(t, "WIDGET.EXE"), original) {
		t.Fatal("the target was changed")
	}
	if s.peak != 0 {
		t.Error("the compiler ran before the refusal")
	}
}

func TestStitchFromZeroAndSymbols(t *testing.T) {
	s := regressTree(t, 1)
	target := []byte{0xe8, 0xfb, 0x0f, 0x00, 0x00, 0xc3} // call 0x402000 from 0x401000
	if err := os.WriteFile("WIDGET.EXE", x86fixture.PE(0x400000, append(target, make([]byte, 0x1010)...)), 0o600); err != nil {
		t.Fatal(err)
	}
	list := mustRead(t, ".reddington/functions.toml")
	if err := os.WriteFile(".reddington/functions.toml", []byte(strings.Replace(string(list), "size = 3", "size = 6", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	s.objects["f0.cpp"] = x86fixture.OMF([]x86fixture.Func{{Name: "@f0$qv", Code: []byte{0xe8, 0, 0, 0, 0, 0xc3},
		Refs: []x86fixture.Ref{{Offset: 1, Symbol: "_g", Rel: true}}}})
	if err := os.WriteFile("symbols.toml", []byte("[[symbol]]\nname = \"_g\"\naddress = \"0x00402000\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, out, _ := stitchRun(t, s, "--symbols", "symbols.toml", "--from-zero")
	if got != 0 || !strings.Contains(out, "stitched image equals the original: yes, 0 differing bytes") || !bytes.Equal(mustRead(t, "stitched.exe"), mustRead(t, "WIDGET.EXE")) {
		t.Fatalf("exit %d\n%s", got, out)
	}
	// Without the map the fixup is unresolved: skipped, and from-zero restores the original range.
	got, out, _ = stitchRun(t, s, "--from-zero")
	if got != 0 || !strings.Contains(out, "SKIPPED") || !strings.Contains(out, "functions stitched: 0\n") {
		t.Fatalf("no map: exit %d\n%s", got, out)
	}
}

func TestStitchBadArguments(t *testing.T) {
	s := regressTree(t, 1)
	for name, args := range map[string][]string{
		"no out":             {"stitch", "--target", "WIDGET.EXE", "--compiler-dir", "cc"},
		"no target":          {"stitch", "--compiler-dir", "cc", "--out", "o.exe"},
		"stray argument":     {"stitch", "--target", "WIDGET.EXE", "--compiler-dir", "cc", "--out", "o.exe", "x"},
		"target is not a PE": {"stitch", "--target", "f0.cpp", "--compiler-dir", "cc", "--out", "o.exe"},
	} {
		var out, errb bytes.Buffer
		if got := run(args, &out, &errb, s); got != 3 || out.Len() != 0 || !strings.HasPrefix(errb.String(), "ERROR ") {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", name, got, out.String(), errb.String())
		}
	}
	if _, err := os.Stat("o.exe"); err == nil {
		t.Error("an output file was written for a bad invocation")
	}
}

func TestStitchPrintsNoTargetBytes(t *testing.T) {
	s := regressTree(t, 3)
	s.objects["f1.cpp"] = x86fixture.OMF([]x86fixture.Func{{Name: "@f1$qv", Code: []byte{0xb0, 0x63, 0xc3}}})
	_, out, _ := stitchRun(t, s)
	for _, bad := range []string{"b001c3", "b0 01 c3", "0xb0", "0xc3"} {
		if strings.Contains(strings.ToLower(out), bad) {
			t.Errorf("the report holds target bytes %q:\n%s", bad, out)
		}
	}
}
