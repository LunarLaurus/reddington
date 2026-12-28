package gate

import (
	"context"
	"fmt"
	"os"
	"reflect"
	"testing"

	"reddington/internal/adapters/x86/object"
	"reddington/internal/adapters/x86/x86fixture"
)

// checkWithSuggestions gates a function whose call is to symbol, with the collector on or off.
func checkWithSuggestions(t *testing.T, symbol string, syms map[string]uint32, collect bool) (Verdict, *Suggestions) {
	t.Helper()
	cfg := workspace(t, callTarget(), "void f() { g(); }") // the target's call reaches 0x00402000
	cfg.Symbols = syms
	if collect {
		cfg.Suggestions = &Suggestions{}
	}
	v, err := Check(context.Background(), cfg, &stubRunner{object: callTo(symbol)})
	if err != nil {
		t.Fatal(err)
	}
	return v, cfg.Suggestions
}

func TestACallTheMapLacksIsSuggestedFromTheTargetsBytes(t *testing.T) {
	v, s := checkWithSuggestions(t, "_printf", nil, true)
	if v.Same || v.Masked != 4 {
		t.Fatalf("verdict = %+v", v)
	}
	if got, want := s.Lines(), []string{"SUGGEST _printf 0x00402000"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("lines = %q, want %q", got, want)
	}
}

func TestACollectorNeverChangesAVerdict(t *testing.T) {
	for name, syms := range map[string]map[string]uint32{"unmapped": nil, "mapped right": {"_printf": 0x402000},
		"mapped wrong": {"_printf": 0x402010}} {
		with, _ := checkWithSuggestions(t, "_printf", syms, true)
		without, _ := checkWithSuggestions(t, "_printf", syms, false)
		if !reflect.DeepEqual(with, without) {
			t.Errorf("%s: with a collector %+v, without %+v", name, with, without)
		}
	}
}

func TestAnExceptionTableDescriptorTheMapLacksIsSuggested(t *testing.T) {
	cfg := workspace(t, loadTable(0x402010), "int f() { return 0; }")
	if err := os.WriteFile("target.exe", x86fixture.PEWithData(0x400000, loadTable(0x402010), tableImage()), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Function.Size = len(loadTable(tableOffset))
	cfg.Suggestions = &Suggestions{}
	obj := x86fixture.OMFModule([]x86fixture.Func{{Name: "@f$qv", Code: loadTable(tableOffset), SelfRefs: tableCode}}, tableModule())
	v, err := Check(context.Background(), cfg, &stubRunner{object: obj})
	if err != nil || v.Same {
		t.Fatalf("verdict = %+v, err = %v", v, err)
	}
	if got, want := cfg.Suggestions.Lines(), []string{"SUGGEST @$xt$T 0x00404000"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("lines = %q, want %q", got, want)
	}
}

func TestAnExceptionHandlerTheMapLacksIsSuggestedAtTheLibrarysAddress(t *testing.T) {
	img, fn := goodTarget().image(t)
	s := &Suggestions{}
	_, err := compare(ehObject(), Function{Name: "f", Symbol: "?f@@YAXXZ", Address: ehFunc, Size: 6}, img, fn, 4,
		symbolResolver{suggest: s})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := s.Lines(), []string{"SUGGEST ___CxxFrameHandler 0x" + hex8(ehLib)}; !reflect.DeepEqual(got, want) {
		t.Fatalf("lines = %q, want %q", got, want)
	}
}

func TestACallInsideAnInlineFunctionTheMapLacksIsSuggested(t *testing.T) {
	dtorCall := []byte{0x55, 0x8b, 0xec, 0xe8, 0, 0, 0, 0, 0x5d, 0xc3}
	fx := object.Fixup{Offset: 4, Width: 4, Relative: true, Symbol: baseName}
	obj := inlineObject(communalSeg(dtorName, dtorCall, fx), communalSeg(baseName, baseBytes))
	img, target := targetImage(t, callerOf(tDtorAt, tBaseAt), baseBytes)
	s := &Suggestions{}
	r := symbolResolver{explicit: map[string]uint32{dtorName: tDtorAt}, suggest: s}
	if _, err := compare(obj, inlineFunction(), img, target, 0, r); err != nil {
		t.Fatal(err)
	}
	if got, want := s.Lines(), []string{"SUGGEST " + baseName + " 0x" + hex8(tBaseAt)}; !reflect.DeepEqual(got, want) {
		t.Fatalf("lines = %q, want %q", got, want)
	}
}

func hex8(v uint32) string { return fmt.Sprintf("%08x", v) }

func TestAMappedCallIsNotSuggested(t *testing.T) {
	_, s := checkWithSuggestions(t, "_printf", map[string]uint32{"_printf": 0x402010}, true)
	if got := s.Lines(); len(got) != 0 {
		t.Fatalf("a name the map holds was suggested: %q", got)
	}
}
