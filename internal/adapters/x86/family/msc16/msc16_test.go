package msc16

import (
	"reflect"
	"testing"
)

func TestTheCommandLineUsesRelativePathsAndTheCompilerBesideItsToolset(t *testing.T) {
	var f Family
	if got := f.Executable("c7", "/"); got != "c7/msc7.exe" {
		t.Errorf("executable %q", got)
	}
	got := f.Args("c7", ".x86gate-1/out.obj", "src/simantw/ABS.c", "/", []string{"/AM", "/G2", "/Ox", "/Gs"}, []string{"include"})
	want := []string{"/c", "/AM", "/G2", "/Ox", "/Gs", "/Iinclude", "/Fo.x86gate-1/out.obj", "src/simantw/ABS.c"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("args %q, want %q", got, want)
	}
	if !f.RelativePaths() {
		t.Error("the recompiled C 7.0 maps only the current directory: the gate must pass relative paths")
	}
}

func TestOnlyCodeGenerationSwitchesAreAllowed(t *testing.T) {
	var f Family
	for _, ok := range [][]string{{"/AM", "/G2", "/Ox", "/Gs"}, {"/AL", "/Oxaw"}, {"/AS", "/Od"}, {"/Gw", "/GA", "/GEa"},
		{"/Zp1", "/FPi"}, {"/FPc87", "/W3", "/J"}, {"/G0", "/Gc", "/Gr", "/Gt64"}, {"-AM", "-Ox"}} {
		if err := f.CheckSwitches(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"/Fo..\\x.obj", "/Iinclude", "/DX=1", "/Fa", "@resp", "/Bx", "/link", "/E", "/Tcfile", "/Zi"} {
		if err := f.CheckSwitches([]string{bad}); err == nil {
			t.Errorf("%q allowed", bad)
		}
	}
}
