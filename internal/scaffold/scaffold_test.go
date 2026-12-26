package scaffold

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/family"
	"reddington/internal/adapters/x86/family/borland"
	"reddington/internal/adapters/x86/family/masm386"
	"reddington/internal/adapters/x86/family/msc386"
	"reddington/internal/adapters/x86/family/msvc"
)

// writePE writes a minimal 32-bit PE whose one code section starts at image base + 0x1000 and is virtualSize bytes long.
func writePE(t *testing.T, dir string, virtualSize uint32) string {
	t.Helper()
	var b bytes.Buffer
	dos := make([]byte, 0x40)
	copy(dos, "MZ")
	binary.LittleEndian.PutUint32(dos[0x3c:], 0x40)
	b.Write(dos)
	b.WriteString("PE\x00\x00")
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(binary.Write(&b, binary.LittleEndian, pe.FileHeader{Machine: pe.IMAGE_FILE_MACHINE_I386, NumberOfSections: 1,
		SizeOfOptionalHeader: uint16(binary.Size(pe.OptionalHeader32{})), Characteristics: 0x0102}))
	must(binary.Write(&b, binary.LittleEndian, pe.OptionalHeader32{Magic: 0x10b, AddressOfEntryPoint: 0x1010,
		ImageBase: 0x400000, SectionAlignment: 0x1000, FileAlignment: 0x200, SizeOfImage: 0x20000, SizeOfHeaders: 0x200,
		NumberOfRvaAndSizes: 16}))
	var name [8]uint8
	copy(name[:], ".text")
	must(binary.Write(&b, binary.LittleEndian, pe.SectionHeader32{Name: name, VirtualSize: virtualSize,
		VirtualAddress: 0x1000, SizeOfRawData: 0x200, PointerToRawData: 0x200, Characteristics: 0x60000020}))
	for b.Len() < 0x400 {
		b.WriteByte(0)
	}
	p := filepath.Join(dir, "GAME.EXE")
	must(os.WriteFile(p, b.Bytes(), 0o644))
	return p
}

func options(t *testing.T, profileID string) Options {
	t.Helper()
	p, ok := family.Lookup(profileID)
	if !ok {
		t.Fatalf("no profile %s", profileID)
	}
	target, err := ReadTarget(writePE(t, t.TempDir(), 0x801e), "ab12")
	if err != nil {
		t.Fatal(err)
	}
	return Options{ID: "game-decomp", Title: "Game", Publisher: "Maker", Build: "Win95 build", Owner: "someone",
		Prefix: "gm", Profile: p, Target: target, Ghidra: []uint32{0x401000, 0x401020, 0x409000}}
}

func read(t *testing.T, dir, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestTheCodeSectionIsReadFromTheTarget(t *testing.T) {
	target, err := ReadTarget(writePE(t, t.TempDir(), 0x801e), "x")
	if err != nil {
		t.Fatal(err)
	}
	if target.CodeStart != 0x401000 || target.CodeEnd != 0x40a000 || target.Name != "GAME.EXE" || target.Size != 0x400 {
		t.Fatalf("got %+v; want code 0x401000 to 0x40a000 (rounded up to the section alignment), GAME.EXE, 1024 bytes", target)
	}
}

func TestAMicrosoftProjectGetsTheCommonFilesAndTheMicrosoftOnes(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	res, err := Write(dir, options(t, "msvc-5.0-sp3"))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Overlay {
		t.Fatal("the msvc family's files were not used")
	}
	for _, name := range []string{".gitignore", "AGENTS.md", "CLAUDE.md", "LICENSE", "NOTICE", "README.md", "STATUS.md",
		".claude/skills/reddington/SKILL.md", "docs/TOOLCHAIN.md", "orig/README.md", ".reddington/functions.toml", "site/index.html", "site/main.js",
		"site/style.css", "tools/progress.py", "tools/publish_pages.py", "tools/function_list.py",
		".github/workflows/pages.yml",
		"ghidra_functions.txt", "src/.gitkeep"} {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(name))); err != nil {
			t.Errorf("%s was not written", name)
		}
	}
	for _, name := range res.Files {
		body := read(t, dir, name)
		if left := placeholder.FindString(body); left != "" {
			t.Errorf("%s still holds %s", name, left)
		}
		if !strings.HasSuffix(name, ".md") {
			continue
		}
		for i, line := range strings.Split(body, "\n") {
			if len(line) > 120 {
				t.Errorf("%s:%d is %d characters long, more than 120", name, i+1, len(line))
			}
		}
	}
	if s := read(t, dir, "docs/TOOLCHAIN.md"); !strings.Contains(s, "Rich header") || !strings.Contains(s, "msvc-5.0-sp3") {
		t.Errorf("the toolchain page is not the Microsoft one:\n%s", s)
	}
	if s := read(t, dir, "STATUS.md"); !strings.Contains(s, "Matched functions: 0, 0 bytes of at most 36,864") {
		t.Errorf("the status line does not count from the first function to the end of the code:\n%s", s)
	}
	if s := read(t, dir, "tools/progress.py"); !strings.Contains(s, "LIBRARY_START = 0x40A000") ||
		!strings.Contains(s, `gm_([0-9a-fA-F]{8})\.cpp$`) {
		t.Error("progress.py does not carry the code end and the file prefix")
	}
	if s := read(t, dir, "AGENTS.md"); !strings.Contains(s, "/O2") || !strings.Contains(s, "orig/GAME.EXE") {
		t.Error("AGENTS.md does not carry the family's default switches and the target")
	}
	if got := read(t, dir, "ghidra_functions.txt"); !strings.HasSuffix(got, "0x00401000\n0x00401020\n0x00409000\n") {
		t.Errorf("the Ghidra list is wrong:\n%s", got)
	}
}

func TestABorlandProjectGetsTheBorlandToolchainPage(t *testing.T) {
	dir := t.TempDir()
	o := options(t, "borland-4.52")
	o.Flags = "-3 -r-"
	if _, err := Write(dir, o); err != nil {
		t.Fatal(err)
	}
	if s := read(t, dir, "docs/TOOLCHAIN.md"); !strings.Contains(s, "TLINK32") || !strings.Contains(s, "`-3 -r-`") {
		t.Errorf("the toolchain page is not the Borland one with the given switches:\n%s", s)
	}
	if _, err := os.Stat(filepath.Join(dir, "tables")); err == nil {
		t.Error("a tables folder was written: Ghidra's per-function records stay out of the repository")
	}
}

func TestEveryRunnableFamilyHasFilesOfItsOwn(t *testing.T) {
	have := map[string]bool{}
	for _, f := range Families() {
		have[f] = true
	}
	for _, p := range family.Profiles {
		if !p.PE() { // the scaffold reads a PE target; a 16-bit project is set up by hand for now
			continue
		}
		if p.Runnable && !have[p.Family] {
			t.Errorf("profile %s is runnable but family %q has no templates/%s folder", p.ID, p.Family, p.Family)
		}
		if p.Runnable && DefaultFlags[p.Family] == "" {
			t.Errorf("family %q has no default switches", p.Family)
		}
	}
}

// The default sets start with the family's starting switches and every family with starting switches has some.
func TestDefaultSetsStartWithTheDefaultFlags(t *testing.T) {
	for fam, flags := range DefaultFlags {
		if sets := DefaultSets[fam]; len(sets) == 0 || sets[0] != flags {
			t.Errorf("%s: DefaultSets = %v, want it to start with %q", fam, sets, flags)
		}
	}
}

// A project's starting switches and the sets the flags generator tries are what its functions are headed with, so each
// must pass its family's own switch check or the gate refuses every function of a new project.
func TestEveryDefaultSwitchSetIsAcceptedByItsFamily(t *testing.T) {
	checkers := map[string]interface{ CheckSwitches([]string) error }{
		"borland": borland.Family{}, "msvc": msvc.Family{}, "msc386": msc386.Family{}, "masm386": masm386.Family{},
	}
	for fam, flags := range DefaultFlags {
		checker, ok := checkers[fam]
		if !ok {
			t.Errorf("family %q has default switches but this test has no checker for it", fam)
			continue
		}
		sets := append([]string{flags}, DefaultSets[fam]...)
		for _, set := range sets {
			if err := checker.CheckSwitches(strings.Fields(set)); err != nil {
				t.Errorf("%s: the default switches %q are refused by the family: %v", fam, set, err)
			}
		}
	}
}

// A scaffolded assembler project records the family's starting switches in its pages; the gate must take them.
func TestAScaffoldedMasm386ProjectRecordsSwitchesItsFamilyAccepts(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	if _, err := Write(dir, options(t, "masm-5.nt")); err != nil {
		t.Fatal(err)
	}
	for file, re := range map[string]*regexp.Regexp{
		"docs/TOOLCHAIN.md": regexp.MustCompile("switches `([^`]*)`"),
		"AGENTS.md":         regexp.MustCompile(`MATCH flags=(.*?) size=`),
	} {
		m := re.FindStringSubmatch(read(t, dir, file))
		if m == nil {
			t.Fatalf("%s records no switches", file)
		}
		if err := (masm386.Family{}).CheckSwitches(strings.Fields(m[1])); err != nil {
			t.Errorf("%s records %q, which the family refuses: %v", file, m[1], err)
		}
	}
}

func TestWhatCannotBeScaffoldedIsRefused(t *testing.T) {
	cases := map[string]func(o *Options){
		"not runnable":   func(o *Options) { p, _ := family.Lookup("watcom-8.5"); o.Profile = p },
		"bad prefix":     func(o *Options) { o.Prefix = "Bad_" },
		"bad id":         func(o *Options) { o.ID = "Game Decomp" },
		"no ghidra list": func(o *Options) { o.Ghidra = nil },
		"no title":       func(o *Options) { o.Title = " " },
		"template mark":  func(o *Options) { o.Publisher = "@@X@@" },
		"converted flag": func(o *Options) { o.Flags = "C:/Program Files/Git/O1" },
	}
	for name, change := range cases {
		o := options(t, "msvc-5.0-sp3")
		change(&o)
		if _, err := Write(t.TempDir(), o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "keep"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Write(dir, options(t, "msvc-5.0-sp3")); err == nil || !strings.Contains(err.Error(), "not empty") {
		t.Errorf("a folder with files in it was written into: %v", err)
	}
}

func TestAGhidraListIsReadSortedWithCommentsSkipped(t *testing.T) {
	got, err := ParseGhidra([]byte("# starts\n0x00401020\n\n0x00401000\n"))
	if err != nil || len(got) != 2 || got[0] != 0x401000 || got[1] != 0x401020 {
		t.Fatalf("got %v, %v", got, err)
	}
	if _, err := ParseGhidra([]byte("zz\n")); err == nil {
		t.Fatal("a line that is not an address was accepted")
	}
}

// TestTheMainLineLeavesOutLibraryCodeAmongTheProgramsOwn runs the scaffolded progress.py. Microsoft's linker places a
// static library's objects among the program's own, so a run-time library function below the library's start must not
// count towards the main line, neither as a function nor with its bytes.
func TestTheMainLineLeavesOutLibraryCodeAmongTheProgramsOwn(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is not installed")
	}
	dir := filepath.Join(t.TempDir(), "out")
	if _, err := Write(dir, options(t, "msvc-5.0-sp3")); err != nil {
		t.Fatal(err)
	}
	table := "address,end,size,kind,name\n" +
		"0x00401000,0x00401020,32,program,fn_00401000\n" +
		"0x00401020,0x00401060,64,rtl,_atexit\n" +
		"0x00409000,0x0040a000,4096,program,fn_00409000\n"
	if err := os.MkdirAll(filepath.Join(dir, "tables"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tables", "functions.csv"), []byte(table), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(python, "-I", filepath.Join(dir, "tools", "progress.py"), "--json").Output()
	if err != nil {
		t.Fatalf("progress.py: %v\n%s", err, out)
	}
	var got struct {
		ProgramFunctions int `json:"program_functions"`
		ProgramBytes     int `json:"program_bytes"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got.ProgramFunctions != 2 || got.ProgramBytes != 0x9000-64 {
		t.Fatalf("main line: %d functions, %d bytes; want 2 and %d (the code from 0x401000 to 0x40a000 without _atexit)",
			got.ProgramFunctions, got.ProgramBytes, 0x9000-64)
	}
	if s := read(t, dir, "tools/progress.py"); !strings.Contains(s, `BASIS = {"main": "contributor-claimed"`) {
		t.Error("the main line is marked as the maintainer's figure before the maintainer has repeated it")
	}
}
