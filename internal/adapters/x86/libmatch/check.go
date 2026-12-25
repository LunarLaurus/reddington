package libmatch

import "sort"

// TableRow is one row of a table that a result is checked against: an address and the name the table gives it.
type TableRow struct {
	Address uint32
	Name    string
}

// Difference is a found row that the table does not hold.
type Difference struct {
	Row Row
	// Names are the names the table gives that address; empty when the table has no row there.
	Names []string
}

// Check is what comparing a result with a table found.
type Check struct {
	// Found is how many rows were compared.
	Found int
	// Differences are the found rows that are not rows of the table, in address order.
	Differences []Difference
	// OnlyInTable is how many rows the table holds that the result does not.
	OnlyInTable int
}

// OK reports whether the check passes: something was compared and every found row is a row of the table. A check that
// compared nothing does not pass.
func (c Check) OK() bool { return c.Found > 0 && len(c.Differences) == 0 }

// CheckAgainst compares found with table. Every found row must be a row of the table at the same address with the same
// name; rows only the table has are allowed and counted.
func CheckAgainst(found []Row, table []TableRow) Check {
	names := map[uint32]map[string]bool{}
	for _, t := range table {
		if names[t.Address] == nil {
			names[t.Address] = map[string]bool{}
		}
		names[t.Address][t.Name] = true
	}
	c := Check{Found: len(found)}
	matched := map[TableRow]bool{}
	for _, r := range found {
		if names[r.Address][r.Name] {
			matched[TableRow(r)] = true
			continue
		}
		d := Difference{Row: r}
		for n := range names[r.Address] {
			d.Names = append(d.Names, n)
		}
		sort.Strings(d.Names)
		c.Differences = append(c.Differences, d)
	}
	sort.Slice(c.Differences, func(i, j int) bool { return c.Differences[i].Row.Address < c.Differences[j].Row.Address })
	seen := map[TableRow]bool{}
	for _, t := range table {
		if !matched[t] && !seen[t] {
			c.OnlyInTable++
		}
		seen[t] = true
	}
	return c
}
