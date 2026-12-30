package queue

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const functionsCSV = "address,size,kind,detail,file\n" +
	"0x00410100,20,game,,small.cpp\n" +
	"0x00410200,50,game,,known.cpp\n" +
	"0x00410300,40,game,,known.cpp\n" +
	"0x00410700,5,game,\"destructor, inline or made by the compiler\",twin.cpp\n" +
	"0x00440f00,30,game,,gadget.cpp\n" +
	"0x00460000,10,mfc,,mfc.cpp\n"

const queueCSV = "order,group,address,size,file,name,like,percent\n" +
	"1,D,0x00410100,20,small.cpp,fn_00410100,,\n" +
	"2,C,0x00410200,50,known.cpp,cKnown::a,0x00410100,95\n" +
	"3,C,0x00410300,40,known.cpp,cKnown::b,,\n" +
	"4,D,0x00440f00,30,gadget.cpp,cGadget::a,,\n"

func project1(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for name, text := range map[string]string{
		".reddington/queue.toml": "dir = \"game\"\n[[area]]\ndir = \"gadgets\"\nfrom = \"0x00440e20\"\nto = \"0x0045d354\"\n",
		"tables/functions.csv":   functionsCSV,
		"tables/queue.csv":       queueCSV,
		"src/ww_00410100.cpp":    "// 0x00410100 OPEN flags=-3 size=20\n",
	} {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func do(root string, args ...string) (int, string) {
	var out, errs bytes.Buffer
	code := Run(root, Root, args, &out, &errs)
	return code, out.String() + errs.String()
}

func want(t *testing.T, root string, code int, word string, args ...string) {
	t.Helper()
	if got, text := do(root, args...); got != code || !strings.Contains(text, word) {
		t.Errorf("%q: exit %d %q, want %d with %q", args, got, text, code, word)
	}
}

// A file named for one address is that function's own, whatever the project's prefix: it starts no file for the others
// of the original's file.
func TestAFileNamedForAnAddressStartsNoFileUnderAnyPrefix(t *testing.T) {
	for _, name := range []string{"ww_00410200.cpp", "tl_00410200.cpp", "loa_00410200.c"} {
		root := project1(t)
		path := filepath.Join(root, "src", "lone", name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("// 0x00410200 OPEN flags=-3 size=50\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		want(t, root, 0, "src/game/known.cpp", "claim", "0x00410300", "ann")
	}
}

func TestClaimsKeepAFileToOnePerson(t *testing.T) {
	root := project1(t)
	want(t, root, 2, "needs a name", "claim", "0x00410200", "")
	want(t, root, 0, "src/game/known.cpp", "claim", "0x00410200", "ann")
	want(t, root, 1, "is taken", "claim", "0x00410300", "bob")
	want(t, root, 0, "src/gadgets/gadget.cpp", "claim", "0x00440f00", "bob")
	want(t, root, 2, "say what is known", "stuck", "0x00410100", "ann", "")
	want(t, root, 0, "is stuck by ann", "stuck", "0x00410100", "ann", "a: b\nc")
	raw, err := os.ReadFile(filepath.Join(root, "claims", "0x00410100.txt"))
	if err != nil || !strings.Contains(string(raw), "note: a: b c\n") {
		t.Errorf("%q %v", raw, err)
	}
	// Three are claimed or stuck, and the fourth is in a file ann holds.
	want(t, root, 0, "0 free", "list", "0")
	want(t, root, 0, "file is taken", "list")
	want(t, root, 0, "claimed by ann", "list")
	want(t, root, 0, "free again", "release", "0x00410200")
	want(t, root, 1, "there is no claim", "release", "0x00410200")
	want(t, root, 1, "is no item", "claim", "0x00460000", "ann")
	want(t, root, 1, "is no item", "claim", "0x00410700", "ann")
}

// Tables written by `map` call the program's own code "program"; older ones say "game".
func TestARowOfKindProgramIsAnItem(t *testing.T) {
	root := project1(t)
	path := filepath.Join(root, "tables", "functions.csv")
	if err := os.WriteFile(path, []byte(strings.ReplaceAll(functionsCSV, ",game,", ",program,")), 0o600); err != nil {
		t.Fatal(err)
	}
	want(t, root, 0, "OK tables/queue.csv: 4 functions", "check")
	want(t, root, 0, "src/game/known.cpp", "claim", "0x00410200", "ann")
}

func TestCheckRefusesAnUnsoundQueue(t *testing.T) {
	root := project1(t)
	want(t, root, 0, "OK tables/queue.csv: 4 functions", "check")
	for row, word := range map[string]string{
		"0x00460000,10": "is no function", "0x00410700,5": "written by the compiler", "0x00410100,21": "another size",
		"0x00410100,20,x.cpp,n,,\n2,D,0x00410100,20": "is there twice",
	} {
		text := "order,group,address,size,file,name,like,percent\n1,D," + row + ",x.cpp,n,,\n"
		if err := os.WriteFile(filepath.Join(root, "tables", "queue.csv"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		want(t, root, 1, word, "check")
	}
	if err := os.Remove(filepath.Join(root, "tables", "queue.csv")); err != nil {
		t.Fatal(err)
	}
	want(t, root, 2, "SETUP tables/queue.csv is missing", "check")
}
