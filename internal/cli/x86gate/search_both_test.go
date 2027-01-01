package x86gate

import (
	"os"
	"testing"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/permute"
)

// When neither language ends equal, the nearer of the two results is the one written, and what both tried is counted.
func TestSearchBothKeepsTheNearerOfTwoDifferentResults(t *testing.T) {
	cases := []struct {
		name       string
		order      []string // the first source decides which language is searched first
		cpp, c     float64
		wantFrom   string
		wantSource string
	}{
		{"C nearer, C second", []string{"a.cpp", "b.c"}, 3, 1, "b.c", "c"},
		{"C farther, C second", []string{"a.cpp", "b.c"}, 1, 3, "a.cpp", "cpp"},
		{"C nearer, C first", []string{"b.c", "a.cpp"}, 3, 1, "b.c", "c"},
		{"C farther, C first", []string{"b.c", "a.cpp"}, 1, 3, "a.cpp", "cpp"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			var fns []gate.Function
			for _, name := range tc.order {
				if err := os.WriteFile(name, []byte(name), 0o600); err != nil {
					t.Fatal(err)
				}
				fns = append(fns, gate.Function{Name: name, Source: name, Address: 0x401000, Size: 4})
			}
			work := draftsOf(fns, "")
			res, from, err := searchBoth(work[0], func(w *drafts) (searched, error) {
				if gate.SourceExt(w.fn.Source) == ".c" {
					return searched{word: "DIFFERENT", source: "c", best: tc.c, tried: 2,
						rewrites: map[string]permute.Record{"swap": {Tried: 2, Nearer: 1, Kept: 1}, "c-only": {Tried: 5}}}, nil
				}
				return searched{word: "DIFFERENT", source: "cpp", best: tc.cpp, tried: 3,
					rewrites: map[string]permute.Record{"swap": {Tried: 4, Nearer: 2, Kept: 3}}}, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if res.source != tc.wantSource || from.fn.Source != tc.wantFrom {
				t.Errorf("kept %q from %s, want %q from %s", res.source, from.fn.Source, tc.wantSource, tc.wantFrom)
			}
			if res.tried != 5 {
				t.Errorf("tried %d, want the 2 of C and the 3 of C++", res.tried)
			}
			if got, want := res.rewrites["swap"], (permute.Record{Tried: 6, Nearer: 3, Kept: 4}); got != want {
				t.Errorf("swap %+v, want %+v", got, want)
			}
			if got, want := res.rewrites["c-only"], (permute.Record{Tried: 5}); got != want {
				t.Errorf("c-only %+v, want %+v", got, want)
			}
		})
	}
}

// Two results at the same distance keep the first language's.
func TestSearchBothKeepsTheFirstOfTwoAsNearResults(t *testing.T) {
	t.Chdir(t.TempDir())
	var fns []gate.Function
	for _, name := range []string{"a.cpp", "b.c"} {
		if err := os.WriteFile(name, []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
		fns = append(fns, gate.Function{Name: name, Source: name, Address: 0x401000, Size: 4})
	}
	res, from, err := searchBoth(draftsOf(fns, "")[0], func(w *drafts) (searched, error) {
		return searched{word: "DIFFERENT", source: w.fn.Source, best: 2}, nil
	})
	if err != nil || res.source != "a.cpp" || from.fn.Source != "a.cpp" {
		t.Errorf("%v: kept %q from %s", err, res.source, from.fn.Source)
	}
}
