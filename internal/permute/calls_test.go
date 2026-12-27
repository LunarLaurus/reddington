package permute

import "testing"

func TestAnArgumentThatWasPassedOverGoes(t *testing.T) {
	f := parsed(t, "int __stdcall fn_00402000(int, int, int, int);\nint f(int a) { return fn_00402000(a, 0, 7, 0); }")
	got := map[string]bool{}
	for _, w := range table {
		if w.name == "wide-argument" {
			for _, e := range changes(f, w, map[string]bool{}) {
				got[e.text] = true
			}
		}
	}
	want := parsed(t, "int fn_00402000(int, __int64);\nint f(int a) { return fn_00402000(a, 7); }").String()
	if !got[want] {
		t.Errorf("not made:\n%s\nof %d", want, len(got))
	}

}
