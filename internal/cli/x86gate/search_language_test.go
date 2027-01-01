package x86gate

import (
	"os"
	"testing"

	"reddington/internal/adapters/x86/gate"
)

// draft writes a .cpp and a .c source for one address. They were searched as one list under the first one's extension,
// so the C drafts were never compiled as C.
func TestDraftsOfOneFunctionAreSearchedInTheirOwnLanguage(t *testing.T) {
	t.Chdir(t.TempDir())
	var fns []gate.Function
	for _, name := range []string{"a.cpp", "b.cpp", "c.c"} {
		if err := os.WriteFile(name, []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
		fns = append(fns, gate.Function{Name: name, Source: name, Address: 0x401000, Size: 4})
	}
	work := draftsOf(fns, "")
	if len(work) != 1 || len(work[0].texts) != 2 || work[0].other == nil || len(work[0].other.texts) != 1 {
		t.Fatalf("%+v", work)
	}
	res, from, err := searchBoth(work[0], func(w *drafts) (searched, error) {
		if gate.SourceExt(w.fn.Source) == ".c" {
			return searched{word: "SAME", source: "c", tried: 2}, nil
		}
		return searched{word: "DIFFERENT", source: "cpp", best: 1, tried: 3}, nil
	})
	if err != nil || res.source != "c" || res.tried != 5 || from.fn.Source != "c.c" {
		t.Errorf("%v %+v from %s", err, res, from.fn.Source)
	}
}
