package family

import (
	"strings"
	"testing"
)

func TestTheProfileTableIsConsistent(t *testing.T) {
	seen := map[string]bool{}
	defaults := map[string]string{}
	for _, p := range Profiles {
		if p.ID == "" || p.Product == "" || p.Family == "" {
			t.Errorf("%+v: id, product and family must be set", p)
		}
		if seen[p.ID] {
			t.Errorf("%s is listed twice", p.ID)
		}
		seen[p.ID] = true
		if strings.ToLower(p.ID) != p.ID || strings.ContainsAny(p.ID, " _") {
			t.Errorf("%s: an id is lower case with hyphens", p.ID)
		}
		if p.Runnable {
			if p.Family != "borland" && p.Family != "msvc" && p.Family != "msc16" && p.Family != "msc386" && p.Family != "masm386" &&
				p.Family != "masm16" && p.Family != "ml16" {
				t.Errorf("%s is runnable but family %s has no package", p.ID, p.Family)
			}
			if p.ObjFormat != "omf" && p.ObjFormat != "coff" {
				t.Errorf("%s is runnable but writes %q", p.ID, p.ObjFormat)
			}
		} else {
			if p.Note == "" {
				t.Errorf("%s is a frame without a reason", p.ID)
			}
			if p.Default || len(p.CompIDs) > 0 || len(p.Required) > 0 {
				t.Errorf("%s is a frame but carries facts only a runnable profile may hold", p.ID)
			}
		}
		if p.Default {
			if other, ok := defaults[p.ObjFormat]; ok {
				t.Errorf("%s and %s are both the default for %s", other, p.ID, p.ObjFormat)
			}
			defaults[p.ObjFormat] = p.ID
		}
	}
	for _, format := range []string{"omf", "coff"} {
		if _, ok := defaults[format]; !ok {
			t.Errorf("no default profile for %s", format)
		}
	}
}

func TestLookupAndDefault(t *testing.T) {
	if p, ok := Lookup("msvc-7.1"); !ok || p.Family != "msvc" {
		t.Errorf("msvc-7.1: %+v %v", p, ok)
	}
	if _, ok := Lookup("msvc-99"); ok {
		t.Error("an unknown id was found")
	}
	if p, err := DefaultFor("omf"); err != nil || p.ID != "borland" {
		t.Errorf("omf default: %+v %v", p, err)
	}
	if len(IDs()) != len(Profiles) {
		t.Error("IDs lost an entry")
	}
}

func TestCl386Of1991TargetsPEAndRunsRecompiledOnly(t *testing.T) {
	p, ok := Lookup("msc-6.0-386")
	if !ok || !p.Runnable || !p.PE() || p.ObjFormat != "omf" || len(p.Programs) != 2 || !p.Programs[1].Recompiled {
		t.Fatalf("msc-6.0-386 = %+v, %v", p, ok)
	}
}

func TestTheReleaseBuildOfVisualCpp6IsRunnable(t *testing.T) {
	// Measured with the compiler tree of the Visual Studio 6.0 Enterprise disc (C1, C1XX, C2 and CL 12.00.8168).
	p, ok := Lookup("msvc-6.0-8168")
	if !ok || !p.Runnable {
		t.Fatalf("msvc-6.0-8168 must be runnable: %+v", p)
	}
	want := map[uint32]bool{0x000a1fe8: true, 0x000b1fe8: true}
	if len(p.CompIDs) != len(want) {
		t.Fatalf("comp.ids %#x, want the C and C++ stamps of build 8168", p.CompIDs)
	}
	for _, id := range p.CompIDs {
		if !want[id] {
			t.Errorf("unexpected comp.id %#08x", id)
		}
	}
}

func TestBorland402IsRunnableWithItsRecompiledProgram(t *testing.T) {
	p, ok := Lookup("borland-4.02")
	if !ok || !p.Runnable || p.Family != "borland" || len(p.Programs) != 3 || !p.Programs[2].Recompiled {
		t.Fatalf("borland-4.02 = %+v, %v", p, ok)
	}
}
