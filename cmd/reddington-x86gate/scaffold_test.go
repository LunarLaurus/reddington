package main

import (
	"bytes"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/gate"
)

func TestScaffoldRefusesMissingArgumentsAndUnknownCompilers(t *testing.T) {
	cases := map[string][]string{
		"no arguments":     {"scaffold"},
		"unknown compiler": {"scaffold", "--out", t.TempDir(), "--target", "x.exe", "--compiler", "nope", "--ghidra", "g"},
		"missing target": {"scaffold", "--out", t.TempDir(), "--target", t.TempDir() + "/none.exe", "--compiler",
			"msvc-5.0-sp3", "--ghidra", "g"},
	}
	for name, args := range cases {
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr, gate.ExecRunner{}); code != 3 {
			t.Errorf("%s: exit %d, want 3", name, code)
		}
		if !strings.HasPrefix(stderr.String(), "ERROR scaffold") {
			t.Errorf("%s: %q does not name the scaffold", name, stderr.String())
		}
	}
}
