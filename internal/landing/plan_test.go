package landing

import (
	"fmt"
	"reflect"
	"testing"
)

func unit(file string, addrs ...uint32) Unit {
	u := Unit{File: file, Source: []byte("// 0x00000000 MATCH flags=-3 size=1\n")}
	for _, a := range addrs {
		u.Functions = append(u.Functions, Function{Name: fmt.Sprintf("p_%08x", a), Address: a, Size: 4, Flags: "-3"})
	}
	return u
}

func files(units []Unit) []string {
	var out []string
	for _, u := range units {
		out = append(out, u.File)
	}
	return out
}

func TestThePlanTakesUnitsInAddressOrderUpToTheCap(t *testing.T) {
	var units []Unit
	for i := 0; i < 30; i++ {
		units = append(units, unit(fmt.Sprintf("p_%08x.cpp", 0x401000+i*0x10), uint32(0x401000+i*0x10)))
	}
	plan := MakePlan(Batch{Units: units}, Base{}, 25)
	if len(plan.Take) != 25 || len(plan.Deferred) != 5 || plan.Take[24].File != units[24].File || plan.Deferred[0].File != units[25].File {
		t.Fatalf("take %d, deferred %d", len(plan.Take), len(plan.Deferred))
	}
	again := MakePlan(Batch{Units: units}, Base{}, 25)
	if !reflect.DeepEqual(files(plan.Take), files(again.Take)) {
		t.Fatal("the plan is not deterministic")
	}
}

func TestTheCapCountsFunctionsAndAFileMovesWhole(t *testing.T) {
	units := []Unit{
		unit("a.cpp", 0x401000, 0x401100),                               // 2 functions
		unit("b.cpp", 0x402000, 0x402100, 0x402200),                     // 3 functions: does not fit in the 4 left after a and c
		unit("c.cpp", 0x403000, 0x403100),                               // 2 functions
		unit("d.cpp", 0x404000),                                         // 1 function
		unit("e.cpp", 0x405000, 0x405100, 0x405200, 0x405300, 0x405400), // 5 on its own: over the cap of 4
	}
	plan := MakePlan(Batch{Units: units}, Base{}, 4)
	if got, want := files(plan.Take), []string{"a.cpp", "c.cpp"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("take = %v, want %v", got, want)
	}
	if got, want := files(plan.Deferred), []string{"b.cpp", "d.cpp"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("deferred = %v, want %v", got, want)
	}
	total := 0
	for _, u := range plan.Take {
		total += u.Count()
	}
	if total > 4 {
		t.Fatalf("%d functions in a plan capped at 4", total)
	}
	if len(plan.Skipped) != 1 || plan.Skipped[0].File != "e.cpp" {
		t.Fatalf("skipped = %+v: a file larger than the cap can never land", plan.Skipped)
	}
}

func TestAFileAlreadyOnTheBaseIsSkipped(t *testing.T) {
	units := []Unit{unit("a.cpp", 0x401000), unit("b.cpp", 0x402000), unit("c.cpp", 0x403000, 0x403100)}
	base := Base{Files: map[string]bool{"a.cpp": true}, Addresses: map[uint32]bool{0x403100: true}}
	plan := MakePlan(Batch{Units: units}, base, 25)
	if got, want := files(plan.Take), []string{"b.cpp"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("take = %v, want %v", got, want)
	}
	if len(plan.Skipped) != 2 {
		t.Fatalf("skipped = %+v", plan.Skipped)
	}
}

func TestAUnitWithARefusedFunctionIsSkippedAndTakesNoSlot(t *testing.T) {
	units := []Unit{unit("a.cpp", 0x401000), unit("b.cpp", 0x402000, 0x402100), unit("c.cpp", 0x403000)}
	base := Base{Refused: map[string]bool{"p_00402100": true}}
	plan := MakePlan(Batch{Units: units}, base, 2)
	if got, want := files(plan.Take), []string{"a.cpp", "c.cpp"}; !reflect.DeepEqual(got, want) || len(plan.Deferred) != 0 {
		t.Fatalf("take = %v, deferred %d", got, len(plan.Deferred))
	}
	want := []Skip{{"b.cpp", "the ledger holds p_00402100 as refused"}}
	if !reflect.DeepEqual(plan.Skipped, want) {
		t.Fatalf("skipped = %+v", plan.Skipped)
	}
}

func TestTheFunctionsOfAPlanAreCounted(t *testing.T) {
	plan := MakePlan(Batch{Units: []Unit{unit("a.cpp", 1, 2), unit("b.cpp", 3)}}, Base{}, 25)
	if plan.Functions() != 3 {
		t.Fatalf("functions = %d", plan.Functions())
	}
}
