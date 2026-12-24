package landing

import (
	"fmt"
	"strings"
)

// DefaultLimit is the most functions one landing pull request holds.
const DefaultLimit = 25

// Base is what the project's main branch already holds.
type Base struct {
	// Files are the source file names under the source directory.
	Files map[string]bool
	// Addresses are the addresses of the functions the project's list already holds.
	Addresses map[uint32]bool
}

// Skip is a unit that cannot land in this run, and why.
type Skip struct {
	File   string `json:"file"`
	Reason string `json:"reason"`
}

// Plan is what one run lands.
type Plan struct {
	// Take are the units that go into the pull request, in address order.
	Take []Unit
	// Deferred are units that did not fit under the cap: a later run takes them.
	Deferred []Unit
	// Skipped are units that cannot land at all in this run.
	Skipped []Skip
}

// Functions is the number of functions in the units taken.
func (p Plan) Functions() int {
	n := 0
	for _, u := range p.Take {
		n += u.Count()
	}
	return n
}

// MakePlan chooses the units of one pull request. The cap counts functions, not files, and a file moves whole. Units come
// in address order, so a rerun after a merge continues where this one stopped. A unit whose file or any of whose addresses
// the base holds is skipped, which makes a rerun of a merged batch land nothing. A unit larger than the cap on its own is
// skipped, because no run could ever take it; a unit that merely does not fit in what is left is deferred.
func MakePlan(b Batch, base Base, limit int) Plan {
	var plan Plan
	used := 0
	for _, u := range b.Units {
		switch {
		case base.Files[u.File]:
			plan.Skipped = append(plan.Skipped, Skip{u.File, "the file is already on the base"})
		case holdsAny(base.Addresses, u):
			plan.Skipped = append(plan.Skipped, Skip{u.File, "the list already holds one of its functions"})
		case u.Count() > limit:
			plan.Skipped = append(plan.Skipped, Skip{u.File, fmt.Sprintf("it holds %d functions, more than the cap of %d", u.Count(), limit)})
		case used+u.Count() > limit:
			plan.Deferred = append(plan.Deferred, u)
		default:
			plan.Take = append(plan.Take, u)
			used += u.Count()
		}
	}
	return plan
}

func holdsAny(have map[uint32]bool, u Unit) bool {
	for _, f := range u.Functions {
		if have[f.Address] {
			return true
		}
	}
	return false
}

// Names lists the files of units, for a report.
func Names(units []Unit) string {
	var names []string
	for _, u := range units {
		names = append(names, u.File)
	}
	return strings.Join(names, ", ")
}
