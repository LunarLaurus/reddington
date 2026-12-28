package x86gate

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// sizeNote is what a fault ends with when the code is longer or shorter than the target's: how many bytes, after a
// semicolon.
var sizeNote = regexp.MustCompile(`(?:^|; )size[+-]\d+$`)

// faultOf is the fault a function is grouped under in faults.csv: what the search says is left, without the difference
// in length, because functions with the same instructions wanting the same rewrite are one group whatever their sizes
// are. Code that has the target's instructions and only another length is "order", as the search says of it before the
// size is added, so it is grouped with the code that has them in another order.
func faultOf(left string) string {
	if fault := sizeNote.ReplaceAllString(left, ""); fault != "" {
		return fault
	}
	return left
}

// faultOrder is the faults, the most shared first.
func faultOrder(faults map[string][]string) []string {
	names := make([]string, 0, len(faults))
	for f := range faults {
		names = append(names, f)
	}
	sort.Slice(names, func(i, j int) bool {
		if a, b := len(faults[names[i]]), len(faults[names[j]]); a != b {
			return a > b
		}
		return names[i] < names[j]
	})
	return names
}

// faultTable is faults.csv, which search and nearmiss both write: the top row is the next rule to write.
func faultTable(faults map[string][]string) string {
	var b strings.Builder
	b.WriteString("count,fault,addresses\n")
	for _, f := range faultOrder(faults) {
		fmt.Fprintf(&b, "%d,%s,%s\n", len(faults[f]), csvField(f), csvField(strings.Join(faults[f], " ")))
	}
	return b.String()
}
