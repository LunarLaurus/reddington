package gate

import (
	"strings"
	"testing"
)

func zeroResult(source string, base uint32) Result {
	return Result{Function: Function{Name: source + "-fn", Source: source},
		Verdict: Verdict{Same: true, Reason: "ok", ZeroBases: map[string]uint32{"_BSS": base}}}
}

func TestFunctionsOfOneSourceMustAgreeOnAZeroFilledBase(t *testing.T) {
	results := []Result{zeroResult("a.cpp", 0x402010), zeroResult("a.cpp", 0x402020), zeroResult("b.cpp", 0x402030),
		zeroResult("c.cpp", 0x402040), zeroResult("c.cpp", 0x402040)}
	agreeZeroBases(results)
	for i, want := range []bool{false, false, true, true, true} {
		if results[i].Verdict.Same != want {
			t.Errorf("result %d (%s): Same = %v, want %v (%s)", i, results[i].Function.Source, results[i].Verdict.Same, want,
				results[i].Verdict.Reason)
		}
	}
	want := "the functions of a.cpp put segment _BSS at 2 different addresses (0x00402010, 0x00402020)"
	if results[0].Verdict.Reason != want {
		t.Errorf("reason = %q, want %q", results[0].Verdict.Reason, want)
	}
}

func TestADifferentOrFailedResultTakesNoPartInTheAgreement(t *testing.T) {
	other := zeroResult("a.cpp", 0x402020)
	other.Verdict.Same = false
	results := []Result{zeroResult("a.cpp", 0x402010), other}
	agreeZeroBases(results)
	if !results[0].Verdict.Same || strings.Contains(results[0].Verdict.Reason, "different addresses") {
		t.Errorf("a DIFFERENT result changed a SAME one: %+v", results[0].Verdict)
	}
}
