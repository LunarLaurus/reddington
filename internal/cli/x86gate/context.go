package x86gate

import (
	"errors"
	"strings"

	"reddington/internal/adapters/x86/gate"
)

// below puts the standard headers named in front of a source, those it does not include already.
func below(headers []string, text string) string {
	var b strings.Builder
	for _, h := range headers {
		if l := "#include <" + h + ">\n"; !strings.Contains("\n"+text, "\n"+l) {
			b.WriteString(l)
		}
	}
	return b.String() + text
}

// settle runs the whole gate on a source as it is and then below each set of headers, and returns the first that is equal. A
// compiler that settles ties by how much was declared before a function gives a bare source other code than one in a file
// with its headers. With no equal one, the verdict and the source are those of the source as it is.
func settle(cfg gate.Config, fn gate.Function, text string, contexts [][]string, runner gate.Runner) (gate.Verdict, string, error) {
	first, err := checkText(cfg, fn, text, runner)
	if err != nil || equal(first) {
		return first, text, err
	}
	for _, headers := range contexts {
		with := below(headers, text)
		if with == text {
			continue
		}
		v, err := checkText(cfg, fn, with, runner)
		var refused *gate.CompileError
		if errors.As(err, &refused) {
			continue // a name of the source is one of the header's
		}
		if err != nil {
			return first, text, err
		}
		if equal(v) {
			return v, with, nil
		}
	}
	return first, text, nil
}

func equal(v gate.Verdict) bool { return v.Same && v.Masked == 0 || v.Moved }
