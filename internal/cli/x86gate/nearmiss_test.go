package x86gate

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/gate"
)

func TestNearmissKeepsTheNearestOfWhatIsStillOpen(t *testing.T) {
	t.Chdir(t.TempDir())
	write := func(name, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	entry := func(name, addr string) string {
		return "[[function]]\nname = \"" + name + "\"\nsource = \"src/" + name + ".cpp\"\naddress = \"" + addr + "\"\nsize = 9\nflags = \"/O1\"\n\n"
	}
	// an old report has no column for what is left
	write("one/search.csv", "address,size,verdict,first,best,tried,flags,file\n0x00401000,9,DIFFERENT,9.0,7.0,5,/O2 /Gr,nearest/a.cpp\n"+
		"0x00402000,9,DIFFERENT,9.0,3.0,5,/O2,nearest/b.cpp\n0x00403000,9,DIFFERENT,9.0,30.0,5,/O2,nearest/c.cpp\n0x00404000,9,DIFFERENT,9.0,1.0,5,/O2,nearest/d.cpp\n0x00405000,9,REFUSED,0.0,0.0,0,/O2,\n")
	write("two/search.csv", "address,size,verdict,first,best,tried,flags,file,left\n0x00401000,9,DIFFERENT,9.0,2.0,5,/O2 /Gr,nearest/a.cpp,\"-inc r32; +ret\"\n"+
		"0x00402000,9,SAME,9.0,0.0,5,/O2,accepted/b.cpp,\n0x00406000,9,DIFFERENT,9.0,4.0,5,/O2,nearest/f.cpp,\"-inc r32; +ret\"\n")
	for _, f := range []string{"one/nearest/a.cpp", "one/nearest/b.cpp", "one/nearest/c.cpp", "one/nearest/d.cpp", "two/nearest/a.cpp", "two/nearest/f.cpp"} {
		write(f, "// "+f+"\n")
	}
	write("have.toml", entry("d", "0x00404000"))
	write("drafts.toml", entry("x", "0x00401000")+entry("y", "0x00403000"))
	write("src/x.cpp", "// draft x\n")
	write("src/y.cpp", "// draft y\n")
	var stdout, stderr bytes.Buffer
	args := []string{"nearmiss", "--run", "one", "--run", "two", "--functions", "have.toml", "--drafts", "drafts.toml", "--out", "near"}
	if c := run(args, &stdout, &stderr, copyStub{}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	if want := "    2  -inc r32; +ret\n2 near misses of functions that are still open, from 2 runs\n"; stdout.String() != want {
		t.Errorf("said\n%s", stdout.String())
	}
	list, _ := os.ReadFile("near/functions.toml")
	golden(t, "nearmiss", string(list),
		symbolRow("near_00401000", "fn_00401000", "src/near_00401000.cpp", 0x401000, 9, "/O2 /Gr")+
			symbolRow("near_00401000_1", "fn_00401000", "src/near_00401000_1.cpp", 0x401000, 9, "/O2 /Gr")+
			symbolRow("near_00401000_2", "fn_00401000", "src/near_00401000_2.cpp", 0x401000, 9, "/O1")+
			symbolRow("near_00406000", "fn_00406000", "src/near_00406000.cpp", 0x406000, 9, "/O2"))
	fns, err := gate.LoadFunctions("near/functions.toml", "")
	if err != nil || len(fns) != 4 {
		t.Fatalf("%d entries, %v", len(fns), err)
	}
	for i, want := range []string{"// two/nearest/a.cpp\n", "// one/nearest/a.cpp\n", "// draft x\n", "// two/nearest/f.cpp\n"} {
		text, err := os.ReadFile(filepath.Join("near", fns[i].Source))
		if err != nil || string(text) != want {
			t.Errorf("entry %d is %q (%v), want %q", i, text, err, want)
		}
	}
	if fns[0].Address != 0x401000 || fns[0].Flags != "/O2 /Gr" || fns[2].Flags != "/O1" {
		t.Errorf("entries %+v", fns)
	}
	table, _ := os.ReadFile("near/nearmiss.csv")
	if !strings.Contains(string(table), "0x00401000,9,2.0,-inc r32; +ret,") {
		t.Errorf("table\n%s", table)
	}
	write("bad/search.csv", "a,b\n1,2\n")
	for _, bad := range [][]string{args, {"nearmiss", "--out", "n2"}, {"nearmiss", "--run", "none", "--out", "n2"}, {"nearmiss", "--run", "bad", "--out", "n2"}} {
		if c := run(bad, &stdout, &stderr, copyStub{}); c != 3 {
			t.Errorf("%v: exit %d, want 3", bad, c)
		}
	}
}
