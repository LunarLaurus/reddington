package progress

// A version's page and the landing page carry what one program's page shows, added up over their programs, and each
// program's own curve and map. The sums are read back from the programs' reports, so the levels cannot disagree.

import (
	"encoding/json"
	"os"
	"slices"
	"sort"
	"time"
)

// helpShown is how many source files the added-up "where to help" list holds.
const helpShown = 12

// partReport is one part's figures in a program's report.
type partReport struct {
	Key          string `json:"key"`
	Label        string `json:"label"`
	Basis        string `json:"basis"`
	Functions    int    `json:"functions"`
	Bytes        int    `json:"bytes"`
	Matched      int    `json:"matched"`
	MatchedBytes int    `json:"matched_bytes"`
	Passed       *int   `json:"passed"`
	PassedBytes  *int   `json:"passed_bytes"`
}

func (p *partReport) add(q partReport) {
	p.Functions, p.Bytes = p.Functions+q.Functions, p.Bytes+q.Bytes
	p.Matched, p.MatchedBytes = p.Matched+q.Matched, p.MatchedBytes+q.MatchedBytes
	p.Passed, p.PassedBytes = sumKnown(p.Passed, q.Passed), sumKnown(p.PassedBytes, q.PassedBytes)
	if p.Basis != q.Basis {
		p.Basis = "mixed"
	}
}

// sumKnown adds two figures; one that nobody knows leaves the sum unknown.
func sumKnown(a, b *int) *int {
	if a == nil || b == nil {
		return nil
	}
	n := *a + *b
	return &n
}

func (p partReport) obj() Obj {
	known := func(v *int) any {
		if v == nil {
			return nil
		}
		return *v
	}
	return Obj{{"key", p.Key}, {"label", p.Label}, {"basis", p.Basis}, {"functions", p.Functions}, {"bytes", p.Bytes},
		{"matched", p.Matched}, {"matched_bytes", p.MatchedBytes}, {"passed", known(p.Passed)},
		{"passed_bytes", known(p.PassedBytes)}}
}

// unitReport is what is read back from one program's report.
type unitReport struct {
	Overall struct {
		MatchedBytes int `json:"matched_bytes"`
		ProgramBytes int `json:"program_bytes"`
	} `json:"overall"`
	Bands []struct {
		Label   string `json:"label"`
		Matched int    `json:"matched"`
		Total   int    `json:"total"`
	} `json:"bands"`
	Flags []struct {
		Flags string `json:"flags"`
		Count int    `json:"count"`
	} `json:"flags"`
	Ranges  [][2]int `json:"ranges"`
	Regions struct {
		Program struct {
			Start int `json:"start"`
			End   int `json:"end"`
		} `json:"program"`
	} `json:"regions"`
	Parts   []partReport `json:"parts"`
	Made    *partReport  `json:"made"`
	Modules []struct {
		Name         string `json:"name"`
		Count        int    `json:"count"`
		Matched      int    `json:"matched"`
		Bytes        int    `json:"bytes"`
		MatchedBytes int    `json:"matched_bytes"`
	} `json:"modules"`
	Help *struct {
		Order []int `json:"order"`
	} `json:"help"`
	States  map[string]*int `json:"states"`
	History [][]any         `json:"history"`
}

// unitResult is one program's report and where its page is.
type unitResult struct {
	version, prefix, title, label string
	report                        unitReport
}

func readUnitReport(name string) (unitReport, error) {
	var r unitReport
	b, err := os.ReadFile(name) //nolint:gosec // G304: the report this run wrote
	if err != nil {
		return r, err
	}
	return r, json.Unmarshal(b, &r)
}

// aggregate gives the sections of a page over several programs, as keys of its report.
func aggregate(units []unitResult) Obj {
	out := Obj{{"bands", sumBands(units)}, {"flags", sumFlags(units)}, {"history", sumHistory(units)}}
	if states := sumStates(units); states != nil {
		out = append(out, KV{"states", states})
	}
	var parts []partReport
	var made *partReport
	without := []any{}
	for _, u := range units {
		if len(u.report.Parts) == 0 {
			without = append(without, u.label)
			continue
		}
		for _, p := range u.report.Parts {
			if i := slices.IndexFunc(parts, func(q partReport) bool { return q.Key == p.Key }); i >= 0 {
				parts[i].add(p)
			} else {
				parts = append(parts, p)
			}
		}
		if m := u.report.Made; m != nil {
			if made == nil {
				first := *m
				made = &first
			} else {
				made.add(*m)
			}
		}
	}
	if len(parts) > 0 {
		rows := []any{}
		for _, p := range parts {
			rows = append(rows, p.obj())
		}
		out = append(out, KV{"parts", rows})
		if made != nil {
			out = append(out, KV{"made", made.obj()})
		}
	}
	list := []any{}
	for _, u := range units {
		list = append(list, u.obj())
	}
	return append(out, KV{"parts_missing", without}, KV{"help", sumHelp(units)}, KV{"units", list})
}

// obj is the program's own row of a page over several programs.
func (u unitResult) obj() Obj {
	ranges := []any{}
	for _, r := range u.report.Ranges {
		ranges = append(ranges, []any{r[0], r[1]})
	}
	named, done := 0, 0
	for _, m := range u.report.Modules {
		if m.Name != "" {
			named++
			if m.Matched >= m.Count {
				done++
			}
		}
	}
	history := []any{}
	for _, point := range u.report.History {
		history = append(history, point)
	}
	out := Obj{{"version", u.version}, {"prefix", u.prefix}, {"title", u.title}, {"label", u.label},
		{"matched_bytes", u.report.Overall.MatchedBytes}, {"bytes", u.report.Overall.ProgramBytes},
		{"source_files", named}, {"source_files_matched", done}, {"history", history}, {"ranges", ranges},
		{"region", Obj{{"start", u.report.Regions.Program.Start}, {"end", u.report.Regions.Program.End}}}}
	if u.report.States != nil {
		out = append(out, KV{"states", statesObj(u.report.States)})
	}
	return out
}

// stateKeys are the figures of a states row, in the order tally writes them.
var stateKeys = []string{"functions", "matched", "partial", "open_unscored", "stub", "asm_signed", "asm_stated",
	"not_attempted", "types_unknown"}

func statesObj(s map[string]*int) Obj {
	out := Obj{}
	for _, k := range stateKeys {
		var v any
		if s[k] != nil {
			v = *s[k]
		}
		out = append(out, KV{k, v})
	}
	return out
}

// sumStates adds the states of the programs that report them; a figure one of them does not know stays unknown.
func sumStates(units []unitResult) Obj {
	var total map[string]*int
	for _, u := range units {
		switch {
		case u.report.States == nil:
		case total == nil:
			total = map[string]*int{}
			for _, k := range stateKeys {
				total[k] = u.report.States[k]
			}
		default:
			for _, k := range stateKeys {
				total[k] = sumKnown(total[k], u.report.States[k])
			}
		}
	}
	if total == nil {
		return nil
	}
	return statesObj(total)
}

func sumBands(units []unitResult) []any {
	var labels []string
	matched, total := map[string]int{}, map[string]int{}
	for _, u := range units {
		for _, b := range u.report.Bands {
			if !slices.Contains(labels, b.Label) {
				labels = append(labels, b.Label)
			}
			matched[b.Label] += b.Matched
			total[b.Label] += b.Total
		}
	}
	out := []any{}
	for _, l := range labels {
		out = append(out, Obj{{"label", l}, {"matched", matched[l]}, {"total", total[l]}})
	}
	return out
}

func sumFlags(units []unitResult) []any {
	count := map[string]int{}
	for _, u := range units {
		for _, f := range u.report.Flags {
			count[f.Flags] += f.Count
		}
	}
	var flags []string
	for f := range count {
		flags = append(flags, f)
	}
	sort.Slice(flags, func(i, j int) bool {
		if count[flags[i]] != count[flags[j]] {
			return count[flags[i]] > count[flags[j]]
		}
		return flags[i] < flags[j]
	})
	out := []any{}
	for _, f := range flags {
		out = append(out, Obj{{"flags", f}, {"count", count[f]}})
	}
	return out
}

// sumHistory adds the programs' curves: at each time one of them changed, the latest point of every one.
func sumHistory(units []unitResult) []any {
	type change struct {
		at             time.Time
		text           string
		unit           int
		matched, bytes int
	}
	var changes []change
	for i, u := range units {
		for _, point := range u.report.History {
			if len(point) != 3 {
				continue
			}
			text, _ := point[0].(string)
			matched, _ := point[1].(float64)
			bytes, _ := point[2].(float64)
			at, err := time.Parse(time.RFC3339, text)
			if err != nil {
				continue
			}
			changes = append(changes, change{at, text, i, int(matched), int(bytes)})
		}
	}
	sort.SliceStable(changes, func(i, j int) bool { return changes[i].at.Before(changes[j].at) })
	now := make([][2]int, len(units))
	var points [][3]any
	for i, c := range changes {
		now[c.unit] = [2]int{c.matched, c.bytes}
		if i+1 < len(changes) && changes[i+1].at.Equal(c.at) {
			continue
		}
		var matched, bytes int
		for _, n := range now {
			matched, bytes = matched+n[0], bytes+n[1]
		}
		if last := len(points) - 1; last < 0 || points[last][1] != matched || points[last][2] != bytes {
			points = append(points, [3]any{c.text, matched, bytes})
		}
	}
	step := max(1, (len(points)+historyPoints-1)/historyPoints)
	out := []any{}
	for i := (len(points) - 1) % step; i >= 0 && i < len(points); i += step { // the newest point is always there
		out = append(out, []any{points[i][0], points[i][1], points[i][2]})
	}
	return out
}

// sumHelp lists the source files to work on next over the programs: each program's first, then each one's second, and of
// one rank the one with the least code left.
func sumHelp(units []unitResult) []any {
	type file struct {
		rank, left, bytes int
		unit              unitResult
		name              string
	}
	var files []file
	for _, u := range units {
		if u.report.Help == nil {
			continue
		}
		for rank, i := range u.report.Help.Order {
			if i < 0 || i >= len(u.report.Modules) {
				continue
			}
			m := u.report.Modules[i]
			files = append(files, file{rank, m.Count - m.Matched, m.Bytes - m.MatchedBytes, u, m.Name})
		}
	}
	sort.SliceStable(files, func(i, j int) bool {
		if files[i].rank != files[j].rank {
			return files[i].rank < files[j].rank
		}
		return files[i].bytes < files[j].bytes
	})
	out := []any{}
	for _, f := range files[:min(len(files), helpShown)] {
		out = append(out, Obj{{"version", f.unit.version}, {"prefix", f.unit.prefix}, {"label", f.unit.label},
			{"name", f.name}, {"left", f.left}, {"bytes_left", f.bytes}})
	}
	return out
}
