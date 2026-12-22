package worker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestHelperProcess is not a test: the runner tests start the test binary as the child process and select a behaviour by
// the first argument after "--".
func TestHelperProcess(t *testing.T) {
	if os.Getenv("REDDINGTON_HELPER_PROCESS") != "1" {
		return
	}
	args := os.Args
	for i, a := range args {
		if a == "--" {
			args = args[i+1:]
			break
		}
	}
	switch args[0] {
	case "exit":
		var code int
		_, _ = fmt.Sscan(args[1], &code)
		fmt.Print("out-text")
		fmt.Fprint(os.Stderr, "err-text")
		os.Exit(code)
	case "pwd":
		wd, _ := os.Getwd()
		fmt.Print(wd)
	case "args":
		for _, a := range args[1:] {
			fmt.Printf("[%s]", a)
		}
	case "sleep":
		time.Sleep(30 * time.Second)
	case "flood":
		chunk := strings.Repeat("x", 1024)
		for i := 0; i < 2048; i++ {
			fmt.Print(chunk)
		}
		fmt.Print("END")
	}
	os.Exit(0)
}

// helper builds the argv that runs the test binary as the child in the given mode.
func helper(mode string, args ...string) []string {
	return append([]string{os.Args[0], "-test.run=^TestHelperProcess$", "--", mode}, args...)
}

func helperEnv(t *testing.T) { t.Helper(); t.Setenv("REDDINGTON_HELPER_PROCESS", "1") }

func TestExecRunnerReportsExitCodeAndCombinedOutput(t *testing.T) {
	helperEnv(t)
	r := ExecRunner{}
	exit, out, err := r.Run(context.Background(), t.TempDir(), helper("exit", "0"))
	if err != nil || exit != 0 || !strings.Contains(out, "out-text") || !strings.Contains(out, "err-text") {
		t.Fatalf("exit %d, output %q, err %v", exit, out, err)
	}
	for _, code := range []int{1, 2, 3, 7} {
		exit, _, err := r.Run(context.Background(), t.TempDir(), helper("exit", fmt.Sprint(code)))
		if err != nil || exit != code {
			t.Errorf("code %d: exit %d, err %v", code, exit, err)
		}
	}
}

func TestExecRunnerRunsInTheDirectory(t *testing.T) {
	helperEnv(t)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_, out, err := ExecRunner{}.Run(context.Background(), dir, helper("pwd"))
	if err != nil {
		t.Fatal(err)
	}
	got, _ := filepath.EvalSymlinks(strings.TrimSpace(out))
	if got != dir {
		t.Fatalf("the child ran in %q, want %q", got, dir)
	}
}

func TestExecRunnerPassesArgumentsWithoutAShell(t *testing.T) {
	helperEnv(t)
	hostile := []string{"a b", "x; echo pwned", "$(whoami)", "`id`", "*", "--flag=\"q\"", "a|b", ""}
	_, out, err := ExecRunner{}.Run(context.Background(), t.TempDir(), helper("args", hostile...))
	if err != nil {
		t.Fatal(err)
	}
	var want strings.Builder
	for _, a := range hostile {
		want.WriteString("[" + a + "]")
	}
	if out != want.String() {
		t.Fatalf("arguments reached the child as %q, want %q", out, want.String())
	}
}

func TestExecRunnerTimesOutAndKillsTheChild(t *testing.T) {
	helperEnv(t)
	started := time.Now()
	_, _, err := ExecRunner{Timeout: 300 * time.Millisecond}.Run(context.Background(), t.TempDir(), helper("sleep"))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want a deadline error", err)
	}
	if time.Since(started) > 10*time.Second {
		t.Fatalf("the runner waited %v for a child that should have been killed", time.Since(started))
	}
}

func TestExecRunnerHonoursACancelledContext(t *testing.T) {
	helperEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := (ExecRunner{}).Run(ctx, t.TempDir(), helper("exit", "0")); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func TestExecRunnerCapsTheOutput(t *testing.T) {
	helperEnv(t)
	exit, out, err := ExecRunner{MaxOutput: 4096}.Run(context.Background(), t.TempDir(), helper("flood"))
	if err != nil || exit != 0 {
		t.Fatalf("exit %d, err %v: a child that writes more than the cap must still finish", exit, err)
	}
	if len(out) > 4096+len(truncatedNote) || !strings.HasSuffix(out, truncatedNote) || !strings.HasPrefix(out, "xxxx") {
		t.Fatalf("output has %d bytes, ends %q", len(out), out[max(0, len(out)-40):])
	}
	// Under the cap nothing is added.
	_, small, err := ExecRunner{MaxOutput: 4096}.Run(context.Background(), t.TempDir(), helper("exit", "0"))
	if err != nil || strings.Contains(small, truncatedNote) {
		t.Fatalf("small output %q, err %v", small, err)
	}
}

func TestExecRunnerDefaults(t *testing.T) {
	helperEnv(t)
	// The zero value has a timeout and a cap, so a hung or chatty child cannot block a worker for ever.
	r := ExecRunner{}
	if r.timeout() <= 0 || r.maxOutput() <= 0 {
		t.Fatalf("defaults: timeout %v, max output %d", r.timeout(), r.maxOutput())
	}
	if (ExecRunner{Timeout: time.Second, MaxOutput: 7}).timeout() != time.Second || (ExecRunner{MaxOutput: 7}).maxOutput() != 7 {
		t.Fatal("explicit settings are not used")
	}
}

func TestExecRunnerErrorsAreNotExitCodes(t *testing.T) {
	r := ExecRunner{}
	dir := t.TempDir()
	if _, _, err := r.Run(context.Background(), dir, nil); err == nil {
		t.Error("an empty command ran")
	}
	if _, _, err := r.Run(context.Background(), dir, []string{filepath.Join(dir, "no-such-program")}); err == nil {
		t.Error("a missing program reported an exit code instead of an error")
	}
	if _, _, err := r.Run(context.Background(), filepath.Join(dir, "no-such-dir"), []string{os.Args[0]}); err == nil {
		t.Error("a missing directory was accepted")
	}
	if _, _, err := r.Run(context.Background(), "", []string{os.Args[0]}); err == nil {
		t.Error("an empty directory was accepted: the child would run in the worker's own directory")
	}
}
