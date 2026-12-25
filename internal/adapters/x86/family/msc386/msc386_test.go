package msc386

import (
	"slices"
	"testing"
)

func TestTheSourceIsAlwaysNamedAsC(t *testing.T) {
	got := Family{}.Args("tool", "tmp/out.obj", "src/a.cpp", "/", []string{"/G3", "/Ox"}, []string{"include"})
	want := []string{"/c", "/G3", "/Ox", "/Iinclude", "/Fotmp/out.obj", "/Tcsrc/a.cpp"}
	if !slices.Equal(got, want) {
		t.Fatalf("Args = %q, want %q", got, want)
	}
}
