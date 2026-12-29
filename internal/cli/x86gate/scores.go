package x86gate

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/tools/scores"
)

// writeScores records the counts of every function of a run in the score table, and the hand-written sign of every one
// written in assembly in asm.csv beside it. Every count of a SAME function is 0 and some of a DIFFERENT one are not; one
// that is SAME-MOVED (regress does not count it as SAME), did not compile, was refused or was not found has no row, and its old row is dropped. The tables hold names and
// figures only.
func writeScores(path, target string, results []gate.Result) error {
	program := filepath.Base(target)
	var looked []string
	var rows []scores.Row
	var signs []scores.Sign
	for _, r := range results {
		address := r.Function.AddressText
		looked = append(looked, scores.Key(program, address))
		source, err := os.ReadFile(r.Function.Source)
		if err != nil {
			return fmt.Errorf("regress: --scores: %w", err)
		}
		hash := scores.SourceHash(source)
		if strings.EqualFold(filepath.Ext(r.Function.Source), ".asm") {
			signs = append(signs, scores.Sign{Program: program, Address: address, Signed: gate.HandWritten(target, r.Function),
				SourceHash: hash})
		}
		row := scores.Row{Program: program, Address: address, SourceHash: hash}
		switch classify(r) {
		case classSame:
		case classDifferent:
			if r.Verdict.Distance == nil {
				continue
			}
			row.Distance = *r.Verdict.Distance
		default:
			continue
		}
		rows = append(rows, row)
	}
	if err := scores.Update(path, looked, rows); err != nil {
		return fmt.Errorf("regress: --scores: %w", err)
	}
	if len(signs) > 0 {
		if err := scores.UpdateSigns(filepath.Join(filepath.Dir(path), "asm.csv"), looked, signs); err != nil {
			return fmt.Errorf("regress: --scores: %w", err)
		}
	}
	return nil
}
