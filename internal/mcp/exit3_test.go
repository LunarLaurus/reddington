package mcp

import (
	"context"
	"strings"
	"testing"

	"reddington/internal/protocol"
	"reddington/internal/worker"
)

type exitRunner struct {
	exit   int
	output string
}

func (e exitRunner) Run(context.Context, string, []string) (int, string, error) {
	return e.exit, e.output, nil
}

// TestASetupProblemInTheLocalGateSignsNothing runs the worker's real scorer with a gate that answers exit 3 (bad arguments or
// files, not a verdict): submit must return the problem and send nothing.
func TestASetupProblemInTheLocalGateSignsNothing(t *testing.T) {
	for _, c := range []struct {
		exit   int
		output string
		want   string
	}{{3, "ERROR the function list does not match the given SHA-256", "exit 3"}, {9, "gate crashed", "exit code 9"}} {
		f := newFakeServer(t)
		_, priv := testKey(t)
		b, _ := scoringBackend(t, f, &recordingScorer{}, fixedKey{priv})
		b.Scoring.Scorer = func(project, function string, _ protocol.RunData) (Scorer, error) {
			return worker.FuncBytesScorer{
				Command: "gate --function {function}", Values: map[string]string{"function": function}, Runner: exitRunner{c.exit, c.output},
			}, nil
		}
		if _, err := b.Call("claim", map[string]any{"project": "ww", "function": "fn_a"}); err != nil {
			t.Fatal(err)
		}
		_, err := b.Call("submit", map[string]any{"project": "ww", "function": "fn_a", "lease_id": "L1"})
		if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "nothing was submitted") {
			t.Fatalf("exit %d: err = %v", c.exit, err)
		}
		if _, ok := f.posts["/result"]; ok {
			t.Fatalf("exit %d: a row was signed and sent", c.exit)
		}
	}
}
