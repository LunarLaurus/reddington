package lift

import (
	"testing"

	"reddington/internal/adapters/x86/family"
)

// shape is what a dialect says about the compiler it spells for, written out in full so that a change of any field of
// any profile shows as a failing row.
type shape struct {
	name       string
	deadJump   bool
	arguments  bool
	blocks     bool
	alsoC      bool
	noBool     bool
	stackThis  bool
	frameless  string
	intrinsics string
	sets       int
}

var (
	genericShape = shape{name: "generic", blocks: true}
	borlandShape = shape{name: "borland", deadJump: true, arguments: true, blocks: true, alsoC: true, stackThis: true,
		frameless: "-k-", sets: 6}
	olderBorlandShape = shape{name: "borland", deadJump: true, arguments: true, blocks: true, alsoC: true, noBool: true,
		stackThis: true, frameless: "-k-", sets: 6}
	mscShape       = shape{name: "msc", blocks: true, noBool: true, intrinsics: "/Oi", sets: 5}
	msvcShape      = shape{name: "msvc", blocks: true, sets: 5}
	olderMsvcShape = shape{name: "msvc", blocks: true, noBool: true, sets: 5}
)

// pinned is the dialect each catalog id has, with the family the catalog gives it, and each is the dialect that the
// catalog row names. The catalog rows whose family is not the dialect's are kept: msc-5.1, msc-6.0 and quickc
// are Microsoft C compilers filed under family msvc, and their rows name the msc dialect. The msvc-4.x rows are
// pre-bool on purpose: Visual C++ 4.2 names bool only as an int the headers define, and takes it as a type from 5.0.
var pinned = []struct {
	family string
	shape  shape
	ids    []string
}{
	{"borland", olderBorlandShape, []string{"borland", "borland-4.52", "borland-4.02", "borland-4.0", "borland-4.5",
		"borland-4.51", "borland-cpp-2.0", "borland-cpp-3.1", "turbo-c-2.0", "turbo-c-3.1"}},
	{"borland", borlandShape, []string{"borland-5.0", "borland-5.01", "borland-5.02", "cbuilder-1", "cbuilder-3",
		"cbuilder-4", "cbuilder-5", "cbuilder-6", "bcc-5.5", "bcc-5.5.1"}},
	{"msvc", msvcShape, []string{"msvc", "msvc-5.0-sp3", "msvc-6.0", "msvc-6.0-sp5pp", "msvc-6.0-8966", "msvc-6.0-8799",
		"msvc-6.0-8447", "msvc-6.0-8168", "msvc-7.0", "msvc-7.1", "msvc-8.0", "msvc-9.0", "msvc-10.0", "msvc-11.0"}},
	{"msvc", olderMsvcShape, []string{"msvc-1.5", "msvc-1.52", "msvc-2.0", "msvc-4.0", "msvc-4.1", "msvc-4.2"}},
	{"msvc", mscShape, []string{"msc-5.1", "msc-6.0", "quickc"}},
	{"msc386", mscShape, []string{"msc-6.0-386"}},
	{"msc16", mscShape, []string{"msc-7.0"}},
	{"masm386", genericShape, []string{"masm-5.nt"}},
	{"masm16", genericShape, []string{"masm-5.10"}},
	{"ml16", genericShape, []string{"masm-6.15"}},
	{"watcom", genericShape, []string{"watcom-9.5", "watcom-10.0", "watcom-10.0a", "watcom-10.5", "watcom-10.6",
		"watcom-11.0", "watcom-11.0c", "open-watcom", "watcom-6.5", "watcom-8.5"}},
	{"dmc", genericShape, []string{"digital-mars", "symantec-cpp", "zortech-cpp"}},
	{"visualage", genericShape, []string{"visualage-cpp"}},
	{"gcc", genericShape, []string{"mingw-gcc", "djgpp"}},
}

func shapeOf(d Dialect) shape {
	return shape{name: d.Name, deadJump: d.DeadJump, arguments: d.Arguments, blocks: d.Blocks, alsoC: d.AlsoC,
		noBool: d.NoBool, stackThis: d.StackThis, frameless: d.Frameless, intrinsics: d.Intrinsics, sets: len(d.Switches())}
}

// Every profile of the catalog has the dialect that is pinned for it, down to each field: Borland, the Microsoft
// compilers and the families that have none (Watcom, MASM and the rest, which are not searchable and so spelled as
// generic C).
func TestEveryCatalogProfileHasItsPinnedDialect(t *testing.T) {
	seen := map[string]bool{}
	for _, group := range pinned {
		for _, id := range group.ids {
			if seen[id] {
				t.Errorf("%s is pinned twice", id)
			}
			seen[id] = true
			p, ok := family.Lookup(id)
			if !ok {
				t.Errorf("%s is pinned but is not in the catalog", id)
				continue
			}
			if p.Family != group.family {
				t.Errorf("%s: catalog family %q, pinned %q", id, p.Family, group.family)
			}
			if got := shapeOf(DialectFor(id)); got != group.shape {
				t.Errorf("%s: dialect %+v, pinned %+v", id, got, group.shape)
			}
		}
	}
	for _, p := range family.Profiles {
		if !seen[p.ID] {
			t.Errorf("%s is in the catalog and not pinned", p.ID)
		}
	}
}

// The gate asks the dialect for line numbers and for batches of spellings, where it once asked the family: every
// profile a compiler can run with has both when it is a Visual C++ profile, a Borland C++ one has line numbers only, and
// no other has either, the 16-bit and 386 Microsoft C profiles included, which are not known to take them.
func TestLineInfoAndBatchesBelongToTheVisualCPlusPlusProfilesThatRun(t *testing.T) {
	for _, p := range family.Profiles {
		if !p.Runnable {
			continue
		}
		d := DialectFor(p.ID)
		wantLine := ""
		switch p.Family {
		case "msvc":
			wantLine = "/Zd"
		case "borland":
			wantLine = "-y"
		}
		if d.LineInfo != wantLine || d.Batches != (p.Family == "msvc") {
			t.Errorf("%s (family %s): line info %q, batches %v", p.ID, p.Family, d.LineInfo, d.Batches)
		}
	}
	for _, id := range []string{"msc-7.0", "msc-6.0-386"} {
		if d := DialectFor(id); d.LineInfo != "" || d.Batches {
			t.Errorf("%s: line info %q, batches %v", id, d.LineInfo, d.Batches)
		}
	}
}

// The flags generator varies the switch set of a source header for the 16-bit Microsoft C profile and for no other.
func TestOnlyTheSixteenBitMicrosoftCProfileVariesItsHeaderSet(t *testing.T) {
	for _, p := range family.Profiles {
		if p.VariedSets != (p.Family == "msc16") {
			t.Errorf("%s (family %s): varied sets %v", p.ID, p.Family, p.VariedSets)
		}
	}
	if p, ok := family.Lookup("msc-6.0-386"); !ok || p.VariedSets {
		t.Errorf("msc-6.0-386 shares the msc dialect and is not varied: %+v", p)
	}
}

// Every row of the catalog names a dialect that exists, so that no profile is spelled for by the start of its id.
func TestEveryCatalogProfileNamesADialect(t *testing.T) {
	for _, p := range family.Profiles {
		if _, ok := named[p.Dialect]; !ok {
			t.Errorf("%s names dialect %q, which is not one", p.ID, p.Dialect)
		}
	}
}

// The name the catalog gives is what decides, and not the start of the id: a profile whose id begins like another
// family's has the dialect its own row names.
func TestTheCatalogRowDecidesTheDialectAndNotTheStartOfTheID(t *testing.T) {
	if got := DialectFor("msc-5.1").Name; got != "msc" {
		t.Errorf("msc-5.1 (family msvc): %q", got)
	}
	if got := DialectFor("quickc").Name; got != "msc" {
		t.Errorf("quickc has no start of id that says msc: %q", got)
	}
	if got := DialectFor("msvc-1.5"); !got.NoBool || got.Name != "msvc" {
		t.Errorf("msvc-1.5: %+v", got)
	}
}

// An id that is not in the catalog, such as a compiler a project names before the catalog has it, is given the dialect
// the start of the id gave before the catalog named its dialects, which is pinned here id by id; one that starts like
// none is generic.
func TestAnIdOfNoRowIsGivenTheDialectItsStartGave(t *testing.T) {
	for id, want := range map[string]shape{
		"borland-9.9": olderBorlandShape, "msvc-9.9": msvcShape, "msc-9.9": mscShape,
		"bcc-5.6": borlandShape, "cbuilder-2": borlandShape, "cbuilder-9": borlandShape,
		"turbo-c-1.0": olderBorlandShape, "turbo-c-9": olderBorlandShape, "quickc-2": mscShape,
		"borland-5.03": borlandShape, "borland-5.x": borlandShape, "msvc-4.3": olderMsvcShape,
		"msvc-2.1": olderMsvcShape, "msvc-3.0": msvcShape,
	} {
		if got := shapeOf(DialectFor(id)); got != want {
			t.Errorf("%s: %+v, want %+v", id, got, want)
		}
	}
}

// An id the catalog does not hold is an unknown compiler: nothing is tried on it that one compiler's habit would spell.
func TestAnIdOfNoProfileHasTheGenericDialect(t *testing.T) {
	for _, id := range []string{"", "gcc-4", "clang", "watcom"} {
		if got := shapeOf(DialectFor(id)); got != genericShape {
			t.Errorf("%q: dialect %+v, want %+v", id, got, genericShape)
		}
	}
}
