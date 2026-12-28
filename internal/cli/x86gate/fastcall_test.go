package x86gate

import "testing"

// draft and adopt read a function as fastcall when its switch set says so, and as it stands otherwise.
func TestFastcallSetFindsTheSwitchAsAWholeWord(t *testing.T) {
	for set, want := range map[string]bool{
		"":                 false,
		"/O2":              false,
		"/O2 /Gr":          true,
		"/Gr /O2":          true,
		"-Gr":              true,
		"/Gr-":             false,
		"/GrX":             false,
		"/Gz":              false,
		"/O2 /Zp1":         false,
		"-3 -ps -pr":       false,
		"/Ox /Gr /Oy-":     true,
		"/O2  /Gr  ":       true,
		"/D\"/Gr\" /O2":    false,
		"/FIGr /O2":        false,
		"/Fo/Gr.obj /O2":   false,
		"/O2 /GR":          false,
		"/GX /Gr /GF /Gy ": true,
	} {
		if got := fastcallSet(set); got != want {
			t.Errorf("%q: %v, want %v", set, got, want)
		}
	}
}
