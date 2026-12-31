// Package dtor finds how a Borland source declares destructors. A class's destructor compiles to different code, both
// in the function itself and in the inline functions the compiler writes beside it, as the classes it is built from
// declare theirs out of line, inline or not at all. The class records name the classes; only the compiler can say which
// declaration each one had, so the forms are searched.
package dtor

import (
	"regexp"
	"slices"
	"strings"
)

// Form is how one class declares its destructor.
type Form int

const (
	// Inline declares an empty body in the class.
	Inline Form = iota
	// Implicit declares no destructor.
	Implicit
	// Declared declares it without a body, so it is compiled elsewhere.
	Declared
	// Body declares the statements given for the class.
	Body
)

// Known is what the caller knows of one class's destructor body.
type Known struct {
	Declare    string // a member declaration the statements need
	Statements string
}

// Declarations is a header of class declarations, cut into the block of each class.
type Declarations struct {
	blocks map[string]string
	order  []string
}

var (
	block   = regexp.MustCompile(`(?ms)^(?:class \w+;\n)*(?:// 0x\w+ size 0x\w+\n(?:class|struct) (\w+)|template <class T> class (\w+))[^\n]*\{\n.*?^\};\n`)
	word    = regexp.MustCompile(`\w+`)
	member  = regexp.MustCompile(`(?m)^    (\w+)(?:<\w+>)? m\w+`)
	address = regexp.MustCompile(`(?m)  // 0x[0-9a-f]{8}$`)
	blame   = regexp.MustCompile(`@%?(\w+)(?:\$[^%@ ]*%)?@(?:\$bdtr\$qv|3\b)`)
)

// Parse reads a header as reddington-x86gate typeinfo --classes writes it.
func Parse(header string) *Declarations {
	d := &Declarations{blocks: map[string]string{}}
	for _, m := range block.FindAllStringSubmatch(header, -1) {
		name := m[1] + m[2]
		d.blocks[name] = m[0]
		d.order = append(d.order, name)
	}
	return d
}

// Needs lists the classes a class is built from and itself, in the order the header declares them. It is empty when the
// header does not declare the class.
func (d *Declarations) Needs(name string) []string {
	need := map[string]bool{}
	var add func(string)
	add = func(n string) {
		b, ok := d.blocks[n]
		if !ok || need[n] {
			return
		}
		need[n] = true
		head, body, _ := strings.Cut(b, "{")
		if _, after, ok := strings.Cut(head, " "+n); ok {
			for _, w := range word.FindAllString(after, -1) {
				add(w)
			}
		}
		for _, m := range member.FindAllStringSubmatch(body, -1) {
			add(m[1])
		}
	}
	add(name)
	var out []string
	for _, n := range d.order {
		if need[n] {
			out = append(out, n)
		}
	}
	return out
}

// Write gives the declarations a class needs, each class's destructor in its form. A class without a form keeps it
// declared.
func (d *Declarations) Write(name string, forms map[string]Form, known map[string]Known) string {
	var out strings.Builder
	out.WriteString("#pragma pack(1)\n")
	for _, n := range d.Needs(name) {
		b := d.blocks[n]
		form, ok := forms[n]
		if !ok {
			form = Declared
		}
		line := regexp.MustCompile(`(?m)^    (virtual )?~` + n + `\(\);[^\n]*\n`)
		found := line.FindStringSubmatch(b)
		virtual := found == nil || found[1] != ""
		prefix := ""
		if virtual {
			prefix = "virtual "
		}
		body := ""
		switch form {
		case Inline:
			body = "{}"
		case Body:
			body = "{ " + known[n].Statements + " }"
		}
		// A destructor no base declares keeps its place in the virtual table only while it is declared.
		if form == Implicit && found != nil && virtual && !strings.Contains(strings.SplitN(b, "{", 2)[0], " : ") {
			body = "{}"
		}
		switch {
		case form == Implicit && body == "":
			b = line.ReplaceAllString(b, "")
		case body != "" && found != nil:
			b = line.ReplaceAllLiteralString(b, "    "+prefix+"~"+n+"() "+body+"\n")
		case body != "":
			b = strings.Replace(b, "public:\n", "public:\n    virtual ~"+n+"() "+body+"\n", 1)
		}
		if k := known[n]; k.Declare != "" {
			b = strings.Replace(b, "public:\n", "public:\n    "+k.Declare+"\n", 1)
		}
		out.WriteString(address.ReplaceAllString(b, ""))
	}
	out.WriteString("#pragma pack()\n")
	return out.String()
}

// Score is what the gate says of one set of forms. Distance orders the ones that differ; less is nearer.
type Score struct {
	Same     bool
	Distance int
	Reason   string
}

// Blamed names the class whose inline code or table a gate's reason line says differs, or "".
func Blamed(reason string) string {
	if m := blame.FindStringSubmatch(reason); m != nil {
		return m[1]
	}
	return ""
}

// Result is the nearest set of forms a search tried.
type Result struct {
	Forms map[string]Form
	Score Score
	Tried int
}

// Search tries the two uniform starts (every class inline, every class implicit) and then every change of one class in a
// set already tried: in turn the nearest such set and the oldest, so that a set which looks nearer and leads nowhere
// cannot shut out the others. Of equally near ones the newest is taken, which follows a chain of blame. The blamed class is changed first. It stops when one is the same or limit sets have been
// tried. held are the classes to start as declared.
func Search(names []string, held map[string]bool, known map[string]Known, limit int, try func(map[string]Form) Score) Result {
	var best Result
	seen := map[string]bool{}
	type node struct {
		forms []Form
		score Score
	}
	var open []node
	// run tries one set, once, and says whether the search is over.
	run := func(forms []Form) bool {
		key := make([]byte, len(forms))
		named := map[string]Form{}
		for i, f := range forms {
			key[i] = byte('0' + f) //nolint:gosec // G115: a Form is one of four small constants
			named[names[i]] = f
		}
		if seen[string(key)] || best.Tried >= limit {
			return best.Tried >= limit
		}
		seen[string(key)] = true
		score := try(named)
		best.Tried++
		if best.Forms == nil || score.Same || score.Distance < best.Score.Distance {
			best.Forms, best.Score = named, score
		}
		open = append(open, node{forms, score})
		return score.Same
	}
	for _, other := range []Form{Inline, Implicit} {
		forms := make([]Form, len(names))
		for i, n := range names {
			switch {
			case held[n]:
				forms[i] = Declared
			case known[n].Statements != "":
				forms[i] = Body
			default:
				forms[i] = other
			}
		}
		if run(forms) {
			return best
		}
	}
	// inline and implicit before declared: they are what a source mostly says
	usual := []Form{Inline, Implicit, Body, Declared}
	for turn := 0; len(open) > 0; turn++ {
		at := 0
		if turn%2 == 0 {
			for i := range open {
				if open[i].score.Distance <= open[at].score.Distance {
					at = i
				}
			}
		}
		from := open[at]
		open = slices.Delete(open, at, at+1)
		blamed := slices.Index(names, Blamed(from.score.Reason))
		change := func(i int, f Form) bool {
			if f == from.forms[i] || f == Body && known[names[i]].Statements == "" {
				return false
			}
			next := slices.Clone(from.forms)
			next[i] = f
			return run(next)
		}
		if blamed >= 0 {
			for _, f := range usual {
				if change(blamed, f) {
					return best
				}
			}
		}
		for _, f := range usual {
			for i := range names {
				if change(i, f) {
					return best
				}
			}
		}
	}
	return best
}
