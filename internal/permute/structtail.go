package permute

import (
	"regexp"
	"strings"

	"reddington/internal/csrc"
)

// structTail takes the last field off a structure that stands as a local, when nothing reads or writes it. A reader of
// machine code sizes such a structure from the room in the frame and can put one field too many, which moves every slot.
func structTail(c *change) bool {
	text := c.f.String()
	var can []*csrc.Item
	for _, it := range c.f.Items {
		if it.Kind != csrc.Struct || len(it.Members) < 2 {
			continue
		}
		words := strings.Fields(it.Head)
		if len(words) != 2 {
			continue // a base class or anything else: the size is not the members' alone
		}
		last := it.Members[len(it.Members)-1].Name
		if !strings.HasPrefix(last, "unk") || regexp.MustCompile(`(\.|->)\s*`+regexp.QuoteMeta(last)+`\b`).MatchString(text) {
			continue
		}
		// declared by value somewhere in a body: "S2 name;" at the start of a line
		if regexp.MustCompile(`(?m)^\s+` + regexp.QuoteMeta(words[1]) + `\s+\w+\s*;`).MatchString(text) {
			can = append(can, it)
		}
	}
	if len(can) == 0 {
		return false
	}
	it := can[c.r.Intn(len(can))]
	it.Members = it.Members[:len(it.Members)-1]
	return true
}
