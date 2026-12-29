package draft

import "testing"

func TestADecoratedNameSaysHowAFunctionIsCalled(t *testing.T) {
	for name, want := range map[string]struct {
		n            int
		object, pops bool
	}{
		"?Set@CThing@@QAEXHH@Z":               {2, true, true},
		"??0CThing@@QAE@PAVCOther@@@Z":        {1, true, true},
		"??1CThing@@UAE@XZ":                   {0, true, true},
		"?Find@CThing@@SGPAV1@PAX@Z":          {1, false, true},
		"?Swap@CThing@@QAEPAVCItem@@PAV2@H@Z": {2, true, true},
		"?Make@@YAHH@Z":                       {1, false, false},
	} {
		n, object, pops, ok := decorated(name)
		if !ok || n != want.n || object != want.object || pops != want.pops {
			t.Errorf("%s: %d %v %v %v", name, n, object, pops, ok)
		}
	}
}
