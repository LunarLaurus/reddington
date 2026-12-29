package progress

import (
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"reddington/internal/tools/headers"
	"reddington/internal/tools/scores"
)

// The kind a function's row carries in the report beside its state, for a page that draws it. A matched, an open but
// unscored and an untried function carry none.
const (
	kindNone    = 0
	kindPartial = 3
	kindStub    = 4
	kindASM     = 5
	kindStated  = 6 // assembly stated as matched with no sign that a person wrote it: it is open
)

// standIn marks a source whose types are not known.
const standIn = "STAND-IN"

// claim is one header line of a source: the function it names and what it says of it.
type claim struct {
	address string // 0x00401000, or segment:offset
	state   string // MATCH, OPEN or STUB
	path    string
	asm     bool
}

// standing is how one function stands.
type standing struct {
	kind    int
	matched bool
	open    bool // an open source with no score of its present text
	score   int  // the total of the lanes' points
	lanes   []any
	subs    []any // inserted, deleted and moved, inside the order lane
	types   bool  // its source holds STAND-IN: the types are unknown
}

// scoreBook is what the project's score tables say.
type scoreBook struct {
	rows  map[string]scores.Row
	signs map[string]scores.Sign
}

func loadScoreBook(tables string) (scoreBook, error) {
	rows, err := scores.Read(filepath.Join(tables, "scores.csv"))
	if err != nil {
		return scoreBook{}, err
	}
	signs, err := scores.ReadSigns(filepath.Join(tables, "asm.csv"))
	if err != nil {
		return scoreBook{}, err
	}
	return scoreBook{rows, signs}, nil
}

// onlyProgram is the program the score table is about, when it is about one; otherwise "".
func (b scoreBook) onlyProgram() (program string) {
	for _, r := range b.rows {
		if program != "" && !strings.EqualFold(program, r.Program) {
			return ""
		}
		program = r.Program
	}
	return program
}

// standings says how each function a source claims stands, by scores.Key of the program and address. When two sources
// claim one function, a match wins, then a score, then the first in order.
func (b scoreBook) standings(program string, claims []claim) (map[string]standing, error) {
	sorted := append([]claim(nil), claims...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].path < sorted[j].path })
	type source struct {
		hash  string
		types bool
	}
	read := map[string]source{}
	out := map[string]standing{}
	for _, c := range sorted {
		s, seen := read[c.path]
		if !seen {
			text, err := headers.ReadText(c.path)
			if err != nil {
				return nil, err
			}
			// The hash is of the bytes as they are, as the gate's side takes it; the text above has bad bytes replaced.
			hash, err := hashFile(c.path)
			if err != nil {
				return nil, err
			}
			s = source{hash, strings.Contains(text, standIn)}
			read[c.path] = s
		}
		key := scores.Key(program, c.address)
		now := standing{types: s.types}
		switch {
		case c.state == "STUB":
			now.kind = kindStub
		case c.state == "MATCH" && c.asm:
			sign, ok := b.signs[key]
			if ok && sign.Signed && sign.SourceHash == s.hash {
				now.kind = kindASM
			} else {
				now.kind, now.open = kindStated, true
			}
		case c.state == "MATCH":
			now.matched = true
		default:
			row, ok := b.rows[key]
			if ok && row.SourceHash == s.hash {
				now.kind, now.score = kindPartial, row.Total()
				for _, l := range row.Lanes() {
					now.lanes = append(now.lanes, l.Count)
				}
				for len(now.lanes) > 0 && now.lanes[len(now.lanes)-1] == 0 { // the lanes a row ends without are 0
					now.lanes = now.lanes[:len(now.lanes)-1]
				}
				now.subs = []any{row.Inserted, row.Deleted, row.Moved}
			} else {
				now.open = true
			}
		}
		if old, taken := out[key]; !taken || rankStanding(now) > rankStanding(old) {
			out[key] = now
		}
	}
	return out, nil
}

func rankStanding(s standing) int {
	switch {
	case s.matched:
		return 4
	case s.kind == kindASM:
		return 3
	case s.kind == kindPartial:
		return 2
	case s.open:
		return 1
	}
	return 0
}

// hashFile is the source hash of a file, as scores.SourceHash takes it.
func hashFile(path string) (string, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: a source file of the project
	if err != nil {
		return "", err
	}
	return scores.SourceHash(data), nil
}

// Sizes gives the size of each function of tables/functions.csv by its address; empty when there is no such table.
func Sizes(tables string) (map[uint32]int, error) {
	code, err := LoadTables(tables, math.MaxInt32, math.MaxInt32)
	if err != nil || code == nil {
		return nil, err
	}
	out := map[uint32]int{}
	for _, f := range code.Functions {
		out[uint32(f.VA)] = f.Size //nolint:gosec // G115: an address of a 32-bit program
	}
	return out, nil
}

// programStates counts how the functions of one program of the module file stand. Its function starts are those of its
// tables' own code; a program without tables has none known.
func (p *Project) programStates(root string, m map[string]any, claims []claim) (Obj, error) {
	tables := str(m["tables"])
	var code *CodeMap
	if tables == "" {
		tables = "tables"
	} else {
		var err error
		if code, err = p.loadTables(filepath.Join(root, tables)); err != nil {
			return nil, err
		}
	}
	book, err := loadScoreBook(filepath.Join(root, tables))
	if err != nil {
		return nil, err
	}
	program := str(m["file"])
	all, err := book.standings(program, claims)
	if err != nil {
		return nil, err
	}
	if code == nil {
		return tally(all, nil), nil
	}
	var starts []string
	for _, f := range code.Functions {
		key := scores.Key(program, "0x"+hex8(f.VA))
		if f.Part == "program" {
			starts = append(starts, key)
		} else {
			delete(all, key) // a library function is counted with its library
		}
	}
	return tally(all, starts), nil
}

// tally counts the standings of one program. starts are the keys of its function starts, nil when they are not known:
// then the functions nobody has tried cannot be counted and are null.
func tally(all map[string]standing, starts []string) Obj {
	var matched, partial, unscored, stub, signed, stated, types int
	for _, s := range all {
		switch {
		case s.matched:
			matched++
		case s.kind == kindPartial:
			partial++
		case s.kind == kindStub:
			stub++
		case s.kind == kindASM:
			signed++
		case s.kind == kindStated:
			unscored++
			stated++ // a part of the open ones, shown so that the lower figure of matches is explained
		default:
			unscored++
		}
		if s.types {
			types++
		}
	}
	var functions, untried any
	if starts != nil {
		missing := map[string]bool{}
		for _, key := range starts {
			if _, ok := all[key]; !ok {
				missing[key] = true
			}
		}
		functions, untried = len(all)+len(missing), len(missing)
	}
	return Obj{{"functions", functions}, {"matched", matched}, {"partial", partial}, {"open_unscored", unscored}, {"stub", stub},
		{"asm_signed", signed}, {"asm_stated", stated}, {"not_attempted", untried}, {"types_unknown", types}}
}
