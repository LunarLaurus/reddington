package progress

import (
	"fmt"
	"strings"
)

// SummaryJSON is the summary as the --json mode prints it: the counts, the problems and the parts.
func SummaryJSON(s Summary, problems []string, own *Summary) Obj {
	list := []any{}
	for _, p := range problems {
		list = append(list, p)
	}
	parts := Obj{}
	if own != nil {
		for _, k := range append(append([]string(nil), partKeys...), "made") {
			parts = append(parts, KV{k, own.Parts[k].obj()})
		}
	}
	return Obj{{"matched", s.Matched}, {"matched_bytes", s.MatchedBytes}, {"open", s.Open}, {"program_functions", s.ProgramFunctions},
		{"program_bytes", s.ProgramBytes}, {"library_functions", s.LibraryFunctions}, {"thunk_functions", s.ThunkFunctions},
		{"percent", s.Percent}, {"problems", list}, {"parts", parts}}
}

// Text is what the default mode prints after the verdict: the counts, the table rows, the notes and the problems.
func Text(s Summary, own *Summary, rows, notes, problems []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "matched: %d functions, %s bytes of %s (%.2f percent); open: %d\n", s.Matched, commas(s.MatchedBytes),
		commas(s.ProgramBytes), s.Percent, s.Open)
	fmt.Fprintf(&b, "program functions: %d; library: %d; import thunks: %d\n", s.ProgramFunctions, s.LibraryFunctions, s.ThunkFunctions)
	if own != nil {
		fmt.Fprintf(&b, "own code: %d functions, %s bytes of %s (%.2f percent); open: %d\n", own.Matched, commas(own.MatchedBytes),
			commas(own.ProgramBytes), own.Percent, own.Open)
		b.WriteString(strings.Join(rows, "\n") + "\n")
	}
	for _, n := range notes {
		b.WriteString("note: " + n + "\n")
	}
	for _, p := range problems {
		b.WriteString("PROBLEM " + p + "\n")
	}
	return b.String()
}
