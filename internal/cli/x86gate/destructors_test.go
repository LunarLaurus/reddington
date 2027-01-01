package x86gate

import (
	"bytes"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/gate"
)

func TestDestructorsNeedsATableAndAnOutputFolder(t *testing.T) {
	var out, errs bytes.Buffer
	code := run([]string{"destructors", "--target", "x.exe", "--compiler-dir", "bcc"}, &out, &errs, nil)
	if code == 0 || !strings.Contains(errs.String(), "destructors: --out is required") {
		t.Fatalf("code %d, %q", code, errs.String())
	}
}

func TestDestructorsTakeTheSwitchesTheListUsesMost(t *testing.T) {
	fns := []gate.Function{{Flags: "-3"}, {Flags: "-3 -r-"}, {Flags: "-3 -r-"}}
	if got, err := destructorFlags(nil, fns); err != nil || got != "-3 -r-" {
		t.Errorf("from the list: %q %v", got, err)
	}
	if got, err := destructorFlags([]string{"-4"}, fns); err != nil || got != "-4" {
		t.Errorf("given: %q %v", got, err)
	}
	if _, err := destructorFlags([]string{"-3", "-4"}, fns); err == nil {
		t.Error("two sets were taken")
	}
	if _, err := destructorFlags(nil, nil); err == nil {
		t.Error("switches were made up for an empty list")
	}
}

func TestHeldNamesTheDestructorsAFunctionCallsOrPushes(t *testing.T) {
	// call rel32 to 0x2000 from 0x1000, then push offset 0x3000
	code := []byte{0xe8, 0xfb, 0x0f, 0, 0, 0x68, 0x00, 0x30, 0, 0, 0xc3}
	got := heldClasses(code, 0x1000, map[uint32]string{0x2000: "Called", 0x3000: "Pushed", 0x4000: "Other", 0x1000: "Own"})
	if len(got) != 2 || !got["Called"] || !got["Pushed"] {
		t.Fatalf("held %v", got)
	}
}

func TestDestructorClassesComeFromTheDeclaredSymbols(t *testing.T) {
	got := destructorClasses(map[string]uint32{"@Folder@$bdtr$qv": 0x10, "@%List$t4Item%@$bdtr$qv": 0x20, "@Folder@v0$qv": 0x30})
	if len(got) != 1 || got[0x10] != "Folder" {
		t.Fatalf("classes %v", got)
	}
}
