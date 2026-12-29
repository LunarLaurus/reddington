package permute

import "reddington/internal/csrc"

// keeping are the rewrites whose tree form cannot change what a function does. The others may drop a statement, move one
// across another or change a type, which is fine for finding an equal source (all its bytes are judged) and wrong for a
// draft that is kept although it is not equal.
var keeping = map[string]bool{"sink-case-tail": true, "lift-case-tail": true,
	"mirror-cmp": true, "compound": true, "join-conditions": true, "split-condition": true, "flip-if": true,
	"flip-conditional": true, "unwrap-else": true, "shift-form": true, "regroup": true, "conditional-value": true,
	"value-condition": true, "case-exit": true, "guard-loop": true, "gather-locals": true, "pair-local": true,
}

// keepsMeaning says whether a rewrite may be used when a search has to keep what a function does.
func keepsMeaning(name string) bool { return keeping[name] }

// Simplify takes out what a search leaves behind and no programmer writes: "x + 0", "0 + x", "x - 0", "x * 1" and "0 * 0".
// It says whether it changed anything.
func Simplify(f *csrc.File) (*csrc.File, bool) {
	c := &change{f: f.Clone()}
	number := func(e *csrc.Expr, n string) bool { return e.Op == csrc.Number && e.Text == n }
	for changed := false; ; changed = true {
		done := true
		for _, s := range c.allSlots() {
			e := *s.at
			if e.Op == csrc.Binary && len(e.Kids) == 2 {
				a, b := e.Kids[0], e.Kids[1]
				switch {
				case (e.Text == "+" || e.Text == "-") && number(b, "0"), e.Text == "*" && number(b, "1"):
					*s.at, done = a, false
				case e.Text == "+" && number(a, "0"), e.Text == "*" && number(a, "1"):
					*s.at, done = b, false
				case e.Text == "*" && number(a, "0") && number(b, "0"):
					*s.at, done = a, false
				}
			}
			if !done {
				break // the slots below the one replaced are stale
			}
		}
		if done {
			if changed {
				tidy(c.f)
			}
			return c.f, changed
		}
	}
}
