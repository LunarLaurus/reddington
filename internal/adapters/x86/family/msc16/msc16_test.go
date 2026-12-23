package msc16

import (
	"reflect"
	"testing"
)

func TestTheCommandLineUsesRelativePathsAndTheToolsetIsNamedInTheCompilerDirectory(t *testing.T) {
	var f Family
	if got := f.RecompiledEnv("/c7"); !reflect.DeepEqual(got, []string{"TOOLSET=/c7/toolset"}) {
		t.Errorf("environment %q", got)
	}
	got := f.Args("c7", ".x86gate-1/out.obj", "src/simantw/ABS.c", "/", []string{"/AM", "/G2", "/Ox", "/Gs"}, []string{"include"})
	want := []string{"/c", "/AM", "/G2", "/Ox", "/Gs", "/Iinclude", "/Fo.x86gate-1/out.obj", "src/simantw/ABS.c"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("args %q, want %q", got, want)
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
