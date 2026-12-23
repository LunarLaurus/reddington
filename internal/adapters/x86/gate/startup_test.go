package gate

import (
	"testing"

	"reddington/internal/adapters/x86/object"
)

// staticObjectModule is what Borland C++ writes for a file that only defines a static object: no public code symbol, a
// start-up function of 46 bytes at _TEXT:0 and an exit function of 20 bytes after it, named by the _INIT_ and _EXIT_
// records.
func staticObjectModule() *object.Object {
	code := make([]byte, 0x2e+0x14)
	record := func(name string, at byte) *object.Segment {
		return &object.Segment{Name: name, Class: "INITDATA", Length: 6, Data: []byte{0, 0x20, at, 0, 0, 0},
			Mask: make([]bool, 6), Fixups: []object.Fixup{{Offset: 2, Width: 4, TargetSegment: 1}}}
	}
	return &object.Object{Format: "omf", Segments: []*object.Segment{
		{Name: "_TEXT", Class: "CODE", Code: true, Length: uint32(len(code)), Data: code, Mask: make([]bool, len(code))},
		record("_INIT_", 0), record("_EXIT_", 0x2e),
		{Name: "_BSS", Class: "BSS", Length: 1}}, Publics: []object.Public{{Name: "_g_004a2558", Segment: 3}}}
}

func TestAStaticObjectFileGivesTheStartupOrExitFunctionOfTheDeclaredSize(t *testing.T) {
	for size, want := range map[int]string{46: "_INIT_", 20: "_EXIT_"} {
		f, err := Select(staticObjectModule(), Function{Name: "ww_00410394", Symbol: "fn_00410394", Size: size})
		if err != nil || f.Name != want {
			t.Errorf("size %d: %q, %v; want %s", size, f.Name, err, want)
		}
	}
	if f, err := Select(staticObjectModule(), Function{Name: "ww_00410394", Symbol: "fn_00410394", Size: 30}); err == nil {
		t.Errorf("a size neither function has gave %q", f.Name)
	}
	if f, err := Select(staticObjectModule(), Function{Name: "ww_00410394", Symbol: "@S@f$qv", Size: 46}); err == nil {
		t.Errorf("a declared symbol that is not spelled with an address gave %q", f.Name)
	}
}
