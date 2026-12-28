package gate

import (
	"errors"
	"testing"

	"reddington/internal/adapters/x86/object"
)

// The fixture of codeseg_test.go holds, in .text$x: routine 0 is the unwind funclet (2 bytes at ehFunclet), routine 1 is
// the rest, ending in the jump to the frame handler (12 bytes at ehFunclet+2), which loads the table.
const cleanupHandlerAt = ehFunclet + 2

func cleanupCompare(t *testing.T, tg ehTarget, index string, address uint32, size int, syms map[string]uint32) Verdict {
	t.Helper()
	img, _ := tg.image(t)
	bytes, err := img.ReadAt(address, size)
	if err != nil {
		t.Fatal(err)
	}
	v, err := compare(ehObject(), Function{Name: "h", Symbol: "?f@@YAXXZ|cleanup:" + index, Address: address, Size: size}, img,
		bytes, 0, symbolResolver{explicit: syms})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestACleanupRoutineIsGatedByTheListedPositionAndItsBytes(t *testing.T) {
	if v := cleanupCompare(t, goodTarget(), "0", ehFunclet, 2, ehSyms); !v.Same || v.Masked != 0 {
		t.Fatalf("the unwind funclet: %+v", v)
	}
	if v := cleanupCompare(t, goodTarget(), "1", cleanupHandlerAt, 12, ehSyms); !v.Same || v.Masked != 0 {
		t.Fatalf("the handler: %+v", v)
	}
}

func TestAHandlerGatedAsACleanupRoutineIsStillCheckedAgainstTheTarget(t *testing.T) {
	cases := map[string]func(*ehTarget){
		"the handler loads another table": func(tg *ehTarget) { tg.tableAddr = ehTable + 4 },
		"the handler jumps elsewhere":     func(tg *ehTarget) { tg.jumpTo = ehLib + 0x10 },
		"the table differs":               func(tg *ehTarget) { tg.tableMagic = 0x21 },
		"the table names another funclet": func(tg *ehTarget) { tg.tableFunclet = ehFunclet + 2 },
	}
	for name, change := range cases {
		tg := goodTarget()
		change(&tg)
		if v := cleanupCompare(t, tg, "1", cleanupHandlerAt, 12, ehSyms); v.Same {
			t.Errorf("%s: gated SAME", name)
		}
	}
	// The library's frame handler stays masked until the map places it, as it does for the parent. The gate reaches the jump
	// twice (the routine's own fixup, and the walk of the chain from the routine), so it counts the four bytes twice: stricter
	// than the parent's count, never looser.
	if v := cleanupCompare(t, goodTarget(), "1", cleanupHandlerAt, 12, nil); v.Same || v.Masked < 4 {
		t.Errorf("an unplaced frame handler: %+v", v)
	}
}

func TestACleanupSymbolThatNamesNothingIsNotFound(t *testing.T) {
	obj := ehObject()
	for name, symbol := range map[string]string{
		"a routine past the end":      "?f@@YAXXZ|cleanup:2",
		"a parent the object lacks":   "?g@@YAXXZ|cleanup:0",
		"an index too big for an int": "?f@@YAXXZ|cleanup:99999999999999999999",
	} {
		if _, err := Select(obj, Function{Name: "h", Symbol: symbol}); !errors.Is(err, object.ErrNotFound) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	// A parent with no clean-up segment behind it has no routine.
	plain := &object.Object{Segments: []*object.Segment{{Name: ".text", Code: true, Length: 1, Data: []byte{0xc3},
		Mask: []bool{false}}}, Publics: []object.Public{{Name: "?f@@YAXXZ", Segment: 0, Offset: 0}}}
	if _, err := Select(plain, Function{Name: "h", Symbol: "?f@@YAXXZ|cleanup:0"}); !errors.Is(err, object.ErrNotFound) {
		t.Errorf("a parent with no .text$x: err = %v", err)
	}
}

func TestACleanupSegmentThatDoesNotDecodeIsNotFound(t *testing.T) {
	if _, err := routineEnds(&object.Segment{Length: 1, Data: []byte{0xd6}, Mask: []bool{false}}); !errors.Is(err, object.ErrNotFound) {
		t.Errorf("err = %v", err)
	}
}
