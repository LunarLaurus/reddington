package prgate

import (
	"fmt"
	"strings"

	"reddington/internal/adapters/x86/gate"
)

// StatusContext is the name of the commit status the verifier posts.
const StatusContext = "reddington/gate"

// The labels the verifier adds. A repository that has not got them keeps its pull request unlabelled.
const (
	labelPassed   = "reddington/passed"
	labelRefused  = "reddington/refused"
	labelOperator = "reddington/needs-operator"
)

// maxRows is the most functions a comment lists.
const maxRows = 50

// Status is the state and the description of the commit status.
func (d Decision) Status() (state, description string) {
	gains, refused := d.count()
	switch {
	case d.Passed:
		return "success", fmt.Sprintf("%d function(s) gain, none is lost", gains)
	case d.NeedsOperator:
		return "failure", "no function gains: waits for the operator"
	case len(d.Refusals) > 0:
		return "failure", "refused before the gate ran"
	}
	return "failure", fmt.Sprintf("%d function(s) refused", refused)
}

// Label is the label that goes with the status.
func (d Decision) Label() string {
	switch {
	case d.Passed:
		return labelPassed
	case d.NeedsOperator:
		return labelOperator
	}
	return labelRefused
}

func (d Decision) count() (gains, refused int) {
	for _, f := range d.Findings {
		switch f.Outcome {
		case OutcomeGain:
			gains++
		case OutcomeRefused:
			refused++
		}
	}
	return gains, refused
}

// Comment is the text posted on the pull request. It is built from addresses, names of the project's own lists, the
// gate's verdict words and counts, the position of the first difference and fixed phrases. No text of the gate, the
// compiler or the contributor goes into it, so it cannot hold bytes of the target or a path of this host.
func (d Decision) Comment(head string) string {
	var b strings.Builder
	state, description := d.Status()
	fmt.Fprintf(&b, "Reddington gate, commit %.12s: **%s**, %s.\n", head, state, description)
	if len(d.Findings) > 0 {
		same := 0
		for _, f := range d.Findings {
			if f.Claim.Head != nil && f.Claim.Head.Verdict == verdictSame {
				same++
			}
		}
		fmt.Fprintf(&b, "%d function(s) judged, %d SAME at this commit.\n", len(d.Findings), same)
	}
	for _, r := range d.Refusals {
		fmt.Fprintf(&b, "\n- %s", r)
	}
	if len(d.Refusals) > 0 {
		b.WriteString("\n")
	}
	var rows []string
	// Refusals come first, so that a long list is cut at its least interesting end.
	for _, want := range []Outcome{OutcomeRefused, OutcomeGain} {
		for _, f := range d.Findings {
			if f.Outcome == want {
				rows = append(rows, tableRow(f))
			}
		}
	}
	if len(rows) > 0 {
		b.WriteString("\n| function | header | verdict | order | size | slots | regs_local | regs_eval | bytes | first difference | result |\n")
		b.WriteString("|---|---|---|---|---|---|---|---|---|---|---|\n")
		for i, r := range rows {
			if i == maxRows {
				fmt.Fprintf(&b, "\nand %d more.\n", len(rows)-maxRows)
				break
			}
			b.WriteString(r)
		}
	}
	return b.String()
}

func tableRow(f Finding) string {
	verdict, first := "-", "-"
	lane := [6]string{"-", "-", "-", "-", "-", "-"}
	if h := f.Claim.Head; h != nil {
		verdict = word(h.Verdict)
		if h.FirstDiff != nil && *h.FirstDiff >= 0 {
			first = fmt.Sprintf("+0x%x", *h.FirstDiff)
		}
		if d, ok := gate.ParseDistance("DISTANCE " + h.Distance); ok {
			for i, v := range []int{d.Order, d.Size, d.Slots, d.RegsLocal, d.RegsEval, d.Bytes} {
				lane[i] = fmt.Sprint(v)
			}
			// The gate compares no bytes of a function of another length, so there is no position to name.
			if h.FirstDiff == nil && d.Size > 0 {
				first = "length differs"
			}
		}
	}
	return fmt.Sprintf("| `%s` 0x%08x | %s | %s | %s | %s | %s |\n", f.Claim.Name, f.Claim.Address, f.Claim.HeadState,
		verdict, strings.Join(lane[:], " | "), first, f.Why)
}

// word lets only the gate's own verdict words through.
func word(verdict string) string {
	switch verdict {
	case verdictSame, verdictMoved, verdictDifferent, "REFUSED", "COMPILE-FAILED", "ERROR":
		return verdict
	}
	return "?"
}
