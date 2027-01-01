package borland

import (
	"reflect"
	"testing"
)

// TestRecompiledEnv holds the environment both recompiled programs need: the BCC32 host reads BORLAND, and the generic
// host that cpp32-r is built on reads TOOLSET.
func TestRecompiledEnv(t *testing.T) {
	want := []string{"BORLAND=/bc", "TOOLSET=/bc"}
	if got := (Family{}).RecompiledEnv("/bc"); !reflect.DeepEqual(got, want) {
		t.Errorf("RecompiledEnv = %q, want %q", got, want)
	}
}

func TestSwitchAllowList(t *testing.T) {
	good := []string{"-3", "-4", "-5", "-G", "-O", "-O1", "-O2", "-Od", "-Ot", "-Ob", "-O-b", "-r", "-r-", "-rd", "-v-", "-vi", "-vi-",
		"-K", "-K2", "-a1", "-a2", "-a4", "-a8", "-d", "-f", "-fp", "-ff", "-Z", "-pr", "-C", "-k-", "-x-", "-wxxx", "-w-par", "-w"}
	for _, s := range good {
		if err := (Family{}).CheckSwitches([]string{s}); err != nil {
			t.Errorf("%s refused: %v", s, err)
		}
	}
	bad := []string{"-Gx", "-E", "-Exxx", "-B", "-S", "-P", "-I.", "-L.", "-DX=1", "-UX", "-oout.obj", "-nout", "-eout.exe", "-lx", "-H", "-M", "-R",
		"-Tx", "-W", "-tWE", "@resp", "f.cpp", "", "-3x", "--help", "-O1;rm", "-wxxxx", "-v", "-g1"}
	for _, s := range bad {
		if err := (Family{}).CheckSwitches([]string{s}); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}
