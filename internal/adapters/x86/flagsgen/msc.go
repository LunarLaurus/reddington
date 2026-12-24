package flagsgen

import (
	"fmt"
	"strings"
)

// mscOptimisations are the optimisation switches of Microsoft C 7.0 the generator tries in place of the one a header
// declares, in the fixed order that defines shard positions.
var mscOptimisations = []string{"/Ox", "/Os", "/Ot", "/Od", "/O1", "/O2"}

// mscPrologue is the switch that turns off stack probes; the generator tries a set with and without it.
const mscPrologue = "/Gs"

// NewVaried builds the generator for the function whose source is at the path source, for a 16-bit Microsoft C target (the
// msc16 family: TargetFor("msc-7.0")). It varies the switch set the source header already declares, one switch at a time:
// the optimisation switch (mscOptimisations) and /Gs. The memory model and the processor are kept, since they say what the
// program is, not how it was tuned. A header with no flags= has nothing to vary, so the project's own start sets are the
// candidates; with none of those either, it is an error. The sets then go to New, which checks every one against the
// target's switch list, so a set the gate would refuse is never proposed.
func NewVaried(base map[string][]byte, source string, start []string, target Target) (*Generator, error) {
	if source == "" {
		return nil, fmt.Errorf("x86 %s: the function's source path is required", Kind)
	}
	text, ok := base[source]
	if !ok {
		return nil, fmt.Errorf("x86 %s: source %q is not in the base tree", Kind, source)
	}
	current, found, err := target.headerFlags(text)
	if err != nil {
		return nil, fmt.Errorf("x86 %s: %s: %w", Kind, source, err)
	}
	sets := mscSets(current, start)
	if !found && len(sets) == 0 {
		return nil, fmt.Errorf("x86 %s: %s has no flags= in its header and the project has no switch sets to start from", Kind, source)
	}
	return New(base, source, sets, target)
}

// mscSets lists the sets to try: the start sets when the header declares none, else the header's set with its
// optimisation switch replaced by each of mscOptimisations, then with /Gs flipped. A set appears once.
func mscSets(current string, start []string) []string {
	if strings.TrimSpace(current) == "" {
		return start
	}
	tokens := strings.Fields(current)
	at := -1
	for i, t := range tokens {
		if len(t) > 2 && (t[0] == '/' || t[0] == '-') && t[1] == 'O' {
			at = i
			break
		}
	}
	seen := map[string]bool{current: true}
	var out []string
	add := func(ts []string) {
		if s := strings.Join(ts, " "); !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, opt := range mscOptimisations {
		var ts []string
		if at >= 0 {
			ts = append(ts, tokens...)
			ts[at] = opt
		} else {
			ts = append(append(ts, tokens...), opt)
		}
		add(ts)
	}
	var flipped []string
	for _, t := range tokens {
		if t != mscPrologue {
			flipped = append(flipped, t)
		}
	}
	if len(flipped) == len(tokens) {
		flipped = append(flipped, mscPrologue)
	}
	add(flipped)
	return out
}
