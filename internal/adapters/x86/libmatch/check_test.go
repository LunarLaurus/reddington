package libmatch

import "testing"

func TestCheckPassesWhenEveryFoundRowIsInTheTable(t *testing.T) {
	found := []Row{{0x1000, "_a"}, {0x1020, "_b"}}
	table := []TableRow{{0x1000, "_a"}, {0x1020, "_b"}, {0x1040, "_c"}, {0x1060, "_d"}}
	c := CheckAgainst(found, table)
	if !c.OK() || c.Found != 2 || len(c.Differences) != 0 || c.OnlyInTable != 2 {
		t.Fatalf("check = %+v", c)
	}
}

func TestCheckReportsAnotherNameAndAMissingAddress(t *testing.T) {
	found := []Row{{0x1020, "_b"}, {0x1000, "_a"}, {0x1080, "_z"}}
	table := []TableRow{{0x1000, "_other"}, {0x1000, "_alias"}, {0x1020, "_b"}}
	c := CheckAgainst(found, table)
	if c.OK() || len(c.Differences) != 2 {
		t.Fatalf("check = %+v", c)
	}
	if d := c.Differences[0]; d.Row.Address != 0x1000 || len(d.Names) != 2 || d.Names[0] != "_alias" || d.Names[1] != "_other" {
		t.Fatalf("first difference = %+v", d)
	}
	if d := c.Differences[1]; d.Row.Address != 0x1080 || len(d.Names) != 0 {
		t.Fatalf("second difference = %+v", d)
	}
}

func TestACheckThatComparedNothingDoesNotPass(t *testing.T) {
	if c := CheckAgainst(nil, []TableRow{{0x1000, "_a"}}); c.OK() || c.Found != 0 || c.OnlyInTable != 1 {
		t.Fatalf("check = %+v", c)
	}
	if c := CheckAgainst(nil, nil); c.OK() {
		t.Fatalf("an empty check passed: %+v", c)
	}
}

func TestACheckCountsADuplicateTableRowOnce(t *testing.T) {
	c := CheckAgainst([]Row{{0x1000, "_a"}}, []TableRow{{0x1000, "_a"}, {0x1040, "_c"}, {0x1040, "_c"}})
	if !c.OK() || c.OnlyInTable != 1 {
		t.Fatalf("check = %+v", c)
	}
}
