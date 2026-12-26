package gate

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// helperEnv names the part of TestHelperHoldsOutput a process plays: "parent" starts a child that keeps the output and
// exits with status 0 at once; "child" keeps the output for longer than stopGrace and exits; "fail" exits with status 3.
const helperEnv = "X86GATE_TEST_HELPER"

// childHolds is how long the child keeps the output: long enough past stopGrace that a Run which waited for the child
// would break the test's time bound.
const childHolds = stopGrace + 6*time.Second

// waitBound is the longest Run may take when the child holds the output: well past stopGrace, so a loaded host does not
// break it, and well short of childHolds, so a Run that waited for the child does.
const waitBound = stopGrace + 3*time.Second

// TestHelperHoldsOutput is not a test: it is the program the runner tests start.
func TestHelperHoldsOutput(t *testing.T) {
	switch os.Getenv(helperEnv) {
	case "parent":
		child := exec.Command(os.Args[0], "-test.run=^TestHelperHoldsOutput$") //nolint:gosec // G204: this test binary
		child.Env = append(os.Environ(), helperEnv+"=child")
		child.Stdout, child.Stderr = os.Stdout, os.Stderr
		if err := child.Start(); err != nil {
			os.Exit(2)
		}
		_, _ = os.Stdout.WriteString("compiled\n")
		os.Exit(0)
	case "child":
		time.Sleep(childHolds)
		os.Exit(0)
	case "fail":
		_, _ = os.Stdout.WriteString("error C2143\n")
		os.Exit(3)
	}
}

func helper(t *testing.T, role string) (string, []string, []string) {
	t.Helper()
	if os.Getenv(helperEnv) != "" {
		t.Skip("inside a helper")
	}
	return os.Args[0], []string{"-test.run=^TestHelperHoldsOutput$"}, []string{helperEnv + "=" + role}
}

// TestACompileWhoseChildKeepsTheOutputHasRun is the #373 regress failure: the compiler exits with status 0, but a
// process it started (under wine, a wine process) keeps the output open past stopGrace. Run must report the compile as
// run, with the compiler's output, come back soon after stopGrace, and count it in HeldOutputs. Both Run and RunIn.
func TestACompileWhoseChildKeepsTheOutputHasRun(t *testing.T) {
	name, args, env := helper(t, "parent")
	runners := map[string]func() ([]byte, error){
		"RunIn": func() ([]byte, error) { return ExecRunner{}.RunIn(context.Background(), "", name, args, env) },
		"Run": func() ([]byte, error) {
			t.Setenv(helperEnv, "parent") // Run passes the inherited environment on
			return ExecRunner{}.Run(context.Background(), name, args)
		},
	}
	for _, which := range []string{"RunIn", "Run"} {
		before := HeldOutputs()
		start := time.Now()
		out, err := runners[which]()
		took := time.Since(start)
		if err != nil {
			t.Errorf("%s: a compile that exited with status 0 failed: %v", which, err)
		}
		if !strings.Contains(string(out), "compiled") {
			t.Errorf("%s: the compiler's output is lost: %q", which, out)
		}
		if took > waitBound {
			t.Errorf("%s waited %v for the child; want about stopGrace (%v)", which, took, stopGrace)
		}
		if got := HeldOutputs() - before; got != 1 {
			t.Errorf("%s: HeldOutputs grew by %d; want 1", which, got)
		}
		// The child outlives Run; on Windows it holds the test binary open until it exits, so the test waits for it.
		time.Sleep(time.Until(start.Add(childHolds + time.Second)))
	}
}

// TestAFailedCompileStillFails keeps the other side: a compiler that exits with an error status is still a failure.
func TestAFailedCompileStillFails(t *testing.T) {
	name, args, env := helper(t, "fail")
	out, err := ExecRunner{}.RunIn(context.Background(), "", name, args, env)
	if err == nil || !strings.Contains(string(out), "C2143") {
		t.Fatalf("a compile that exited with status 3: err %v, output %q", err, out)
	}
}
