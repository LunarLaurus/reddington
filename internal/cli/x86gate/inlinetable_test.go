package x86gate

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/gate"
)

func TestTheInlineTableListsEachProvedInlineFunctionOnceByAddress(t *testing.T) {
	dtor := gate.InlineProof{Name: "@cConnection@$bdtr$qv", Address: 0x0043af27, Size: 233}
	knot := gate.InlineProof{Name: "@cKnot@$bdtr$qv", Address: 0x0043ceb9, Size: 20}
	results := []gate.Result{
		{Function: gate.Function{Name: "ww_b"}, Verdict: gate.Verdict{Same: true, Inline: []gate.InlineProof{knot, dtor}}},
		{Function: gate.Function{Name: "ww_a"}, Verdict: gate.Verdict{Same: true, Inline: []gate.InlineProof{dtor}}},
		// A masked proof loses to a complete one, and a function that is not SAME proves nothing.
		{Function: gate.Function{Name: "ww_0"}, Verdict: gate.Verdict{Same: true,
			Inline: []gate.InlineProof{{Name: knot.Name, Address: knot.Address, Size: knot.Size, Masked: 4}}}},
		{Function: gate.Function{Name: "ww_c"}, Verdict: gate.Verdict{Same: false,
			Inline: []gate.InlineProof{{Name: "@Other$qv", Address: 0x00401000, Size: 8}}}},
		{Function: gate.Function{Name: "ww_d"}, Err: errors.New("compile failed"),
			Verdict: gate.Verdict{Same: true, Inline: []gate.InlineProof{{Name: "@Gone$qv", Address: 0x00402000, Size: 8}}}},
	}
	path := filepath.Join(t.TempDir(), "tables", "inline.csv")
	if err := writeInlineTable(path, results, summarize(results)); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	want := []string{
		"address,size,masked,name,via",
		"0x0043af27,233,0,@cConnection@$bdtr$qv,ww_a",
		"0x0043ceb9,20,0,@cKnot@$bdtr$qv,ww_b",
	}
	if len(lines) != 4 || !strings.HasPrefix(lines[0], "# reddington-x86gate regress, ") ||
		!strings.HasSuffix(lines[0], "; 2 inline functions proved") || strings.Join(lines[1:], "\n") != strings.Join(want, "\n") {
		t.Fatalf("table:\n%s", raw)
	}
}
