package gate

import (
	"context"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

// A member function (a destructor, a constructor) cannot carry the address in its name, so the list entry's address-spelled symbol
// (fn_XXXXXXXX) is not in the object. The gate then takes the object's only code function. Nothing else is loosened.

func onlyFunctionCheck(t *testing.T, symbol string, funcs []x86fixture.Func) Verdict {
	t.Helper()
	cfg := workspace(t, body, "int f() { return 0; }")
	cfg.Function.Symbol = symbol
	v, err := Check(context.Background(), cfg, &stubRunner{object: x86fixture.OMF(funcs)})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	return v
}

func TestTheObjectsOnlyFunctionIsSelectedWhenTheAddressSpelledSymbolIsAbsent(t *testing.T) {
	v := onlyFunctionCheck(t, "fn_00401000", []x86fixture.Func{{Name: "@Owner@$bdtr$qv", Code: body}})
	if !v.Same {
		t.Fatalf("verdict = %+v", v)
	}
}

func TestTwoCodeFunctionsAreRefusedWithTheirCount(t *testing.T) {
	v := onlyFunctionCheck(t, "fn_00401000", []x86fixture.Func{
		{Name: "@Owner@$bdtr$qv", Code: body}, {Name: "@Owner@helper$qv", Code: body}})
	if v.Same || !strings.Contains(v.Reason, "2 code functions") {
		t.Fatalf("an object with two functions: %+v", v)
	}
}

func TestAnObjectWithNoCodeFunctionIsRefused(t *testing.T) {
	v := onlyFunctionCheck(t, "fn_00401000", nil)
	if v.Same || !strings.Contains(v.Reason, "0 code functions") {
		t.Fatalf("an empty object: %+v", v)
	}
}

func TestTheNamedFunctionWinsOverAnotherOne(t *testing.T) {
	other := append([]byte(nil), body...)
	other[1] ^= 0xff
	v := onlyFunctionCheck(t, "fn_00401000", []x86fixture.Func{
		{Name: "@fn_00401000$qv", Code: body}, {Name: "@Owner@helper$qv", Code: other}})
	if !v.Same {
		t.Fatalf("the named function was not chosen: %+v", v)
	}
}

func TestOnlyAnAddressSpelledSymbolFallsBack(t *testing.T) {
	for _, symbol := range []string{"f", "Owner", "fn_0040100", "fn_004010000", "xfn_00401000", "fn_0040100g"} {
		v := onlyFunctionCheck(t, symbol, []x86fixture.Func{{Name: "@Owner@$bdtr$qv", Code: body}})
		if symbol == "Owner" {
			continue // a substring of the compiler's name is the existing rule and is found
		}
		if v.Same {
			t.Errorf("symbol %q fell back to the only function: %+v", symbol, v)
		}
	}
}

func TestTheOnlyFunctionStillHasToEqualTheOriginal(t *testing.T) {
	wrong := append([]byte(nil), body...)
	wrong[1] ^= 0xff
	v := onlyFunctionCheck(t, "fn_00401000", []x86fixture.Func{{Name: "@Owner@$bdtr$qv", Code: wrong}})
	if v.Same || v.FirstDiff == nil {
		t.Fatalf("a different function matched: %+v", v)
	}
}
