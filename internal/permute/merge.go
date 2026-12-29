package permute

import (
	"strings"

	"reddington/internal/csrc"
)

// hunk is a change of a text: lines from up to to of the old one become put.
type hunk struct {
	from, to int
	put      []string
}

// hunks is how b differs from a, in order.
func hunks(a, b []string) []hunk {
	head := 0
	for head < len(a) && head < len(b) && a[head] == b[head] {
		head++
	}
	tail := 0
	for tail < len(a)-head && tail < len(b)-head && a[len(a)-1-tail] == b[len(b)-1-tail] {
		tail++
	}
	x, y := a[head:len(a)-tail], b[head:len(b)-tail]
	// how long the longest common subsequence of x[i:] and y[j:] is
	common := make([][]int32, len(x)+1)
	for i := range common {
		common[i] = make([]int32, len(y)+1)
	}
	for i := len(x) - 1; i >= 0; i-- {
		for j := len(y) - 1; j >= 0; j-- {
			if x[i] == y[j] {
				common[i][j] = common[i+1][j+1] + 1
			} else {
				common[i][j] = max(common[i+1][j], common[i][j+1])
			}
		}
	}
	var out []hunk
	for i, j := 0, 0; i < len(x) || j < len(y); {
		if i < len(x) && j < len(y) && x[i] == y[j] {
			i, j = i+1, j+1
			continue
		}
		h := hunk{from: head + i}
		for (i < len(x) || j < len(y)) && (i == len(x) || j == len(y) || x[i] != y[j]) {
			if j == len(y) || i < len(x) && common[i+1][j] >= common[i][j+1] {
				i++
			} else {
				h.put = append(h.put, y[j])
				j++
			}
		}
		h.to = head + i
		out = append(out, h)
	}
	return out
}

// merge makes both changes, from base to a and from base to b, to one text. It fails when they touch the same lines.
func merge(base, a, b string) (string, bool) {
	old := strings.Split(base, "\n")
	x, y := hunks(old, strings.Split(a, "\n")), hunks(old, strings.Split(b, "\n"))
	var out []string
	at := 0
	take := func(h hunk) {
		out = append(append(out, old[at:h.from]...), h.put...)
		at = h.to
	}
	for len(x) > 0 || len(y) > 0 {
		switch {
		case len(x) == 0:
			take(y[0])
			y = y[1:]
		case len(y) == 0:
			take(x[0])
			x = x[1:]
		case x[0].from == y[0].from && x[0].to == y[0].to && strings.Join(x[0].put, "\n") == strings.Join(y[0].put, "\n"):
			take(x[0]) // both made the same change
			x, y = x[1:], y[1:]
		case x[0].to < y[0].from:
			take(x[0])
			x = x[1:]
		case y[0].to < x[0].from:
			take(y[0])
			y = y[1:]
		default:
			return "", false
		}
	}
	return strings.Join(append(out, old[at:]...), "\n"), true
}

// knownOf is the type names of the headers a file's source includes: none for a file that is not there.
func knownOf(f *csrc.File) []string {
	if f == nil {
		return nil
	}
	return f.Known
}

// together adds to the nearest spelling what brought others nearer than the spelling they were made from. In a long function
// most changes have nothing to do with each other, and one batch finds several.
func together(nearest entry, better []entry) []entry {
	var out []entry
	now := nearest.text
	known := knownOf(nearest.file)
	for _, e := range better {
		if e.text == nearest.text || e.from == "" {
			continue
		}
		t, ok := merge(e.from, now, e.text)
		if !ok || t == now {
			continue
		}
		f, err := csrc.ParseWith(t, known)
		if err != nil {
			continue
		}
		now = t
		out = append(out, entry{text: t, file: f})
	}
	return out
}
