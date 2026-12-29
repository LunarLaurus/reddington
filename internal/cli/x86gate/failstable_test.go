package x86gate

import (
	"os"
	"path/filepath"
	"testing"

	"reddington/internal/adapters/x86/gate"
)

func TestTheFailureTableNamesWhatDoesNotPass(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tables", "check_fail.csv")
	failed := func(address uint32, source string) gate.Result {
		return gate.Result{
			Function: gate.Function{Address: address, Source: source},
			Err:      &gate.CompileError{},
		}
	}
	results := []gate.Result{failed(0x00401020, "src/b.cpp"), failed(0x00401000, "src/a.cpp")}
	if err := writeFailsTable(path, results); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	why := verdictWord[classCompileFailed]
	want := "address,file,why,class_in_exe,class_in_file\n" +
		"0x00401000,src/a.cpp," + why + ",,\n" +
		"0x00401020,src/b.cpp," + why + ",,\n"
	if string(got) != want {
		t.Fatalf("table:\n%s\nwant:\n%s", got, want)
	}
}
