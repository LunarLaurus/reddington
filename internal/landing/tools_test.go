package landing

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseCommandSplitsOnWhitespaceAndRefusesTheEmptyLine(t *testing.T) {
	got, err := ParseCommand("  python3 -I  tools/progress.py --status STATUS.md ")
	if err != nil || strings.Join(got, "|") != "python3|-I|tools/progress.py|--status|STATUS.md" {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range []string{"", "   ", "a\nb", "a\x00b"} {
		if _, err := ParseCommand(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestACommandIsNamedByItsScriptNotByItsPath(t *testing.T) {
	cases := map[string]string{
		"python3 -I tools/progress.py --status STATUS.md": "progress.py",
		"python3 -I tools/public_check.py --history":      "public_check.py",
		"make check":             "make",
		"/opt/x/bin/tool --flag": "tool",
		// A tool of reddington-tools is named with its subcommand, and never by a directory or a suffix.
		"reddington-tools progress --status STATUS.md":            "reddington-tools progress",
		"reddington-tools function-list --check":                  "reddington-tools function-list",
		"/opt/rd/bin/reddington-tools.exe public-check --history": "reddington-tools public-check",
		"reddington-tools --version":                              "reddington-tools",
	}
	for line, want := range cases {
		cmd, _ := ParseCommand(line)
		if got := cmd.Label(); got != want {
			t.Errorf("%q: label %q, want %q", line, got, want)
		}
	}
}

func TestReddingtonToolsIsFoundBesideTheRunningProgramBeforePATH(t *testing.T) {
	self := func() (string, error) { return filepath.Join("opt", "rd", "reddington-landing"), nil }
	failing := func() (string, error) { return "", errors.New("no executable") }
	none := func(string) bool { return false }
	only := func(want string) func(string) bool {
		return func(p string) bool { return p == filepath.Join("opt", "rd", want) }
	}

	if got := resolveProgram(ToolsProgram, self, only("reddington-tools")); got != filepath.Join("opt", "rd", "reddington-tools") {
		t.Errorf("beside: %q", got)
	}
	if got := resolveProgram(ToolsProgram, self, only("reddington-tools.exe")); got != filepath.Join("opt", "rd", "reddington-tools.exe") {
		t.Errorf("beside, with the suffix: %q", got)
	}
	for name, got := range map[string]string{
		"not there":       resolveProgram(ToolsProgram, self, none),
		"no executable":   resolveProgram(ToolsProgram, failing, only("reddington-tools")),
		"another program": resolveProgram("python3", self, only("python3")),
		"a path is left":  resolveProgram("/usr/bin/reddington-tools", self, only("reddington-tools")),
	} {
		want := map[string]string{"not there": ToolsProgram, "no executable": ToolsProgram, "another program": "python3",
			"a path is left": "/usr/bin/reddington-tools"}[name]
		if got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}

const (
	statusMain  = "Matched functions: 4, 20 bytes of at most 1,000 (2.00 percent)"
	statusTable = "| the program's own code | 10 | 1,000 | 4, 20 bytes (2.00 percent) | not recorded | figures |"
)

func TestTheMatchedLineIsRewrittenFromTheToolsOwnInstruction(t *testing.T) {
	text := "# Status\n\nMatched functions: 1098, 77,966 bytes of at most 441,168 (17.67 percent). Each one printed `SAME`.\n\nNext.\n"
	out := "PROBLEM STATUS.md says 1098 functions, 77,966 bytes of 441168; the headers say 1100 functions, 78,000 bytes of 441168. " +
		"Write in STATUS.md: Matched functions: 1100, 78,000 bytes of at most 441,168 (17.68 percent)\n"
	got, changed, err := ApplyStatusInstructions(text, out)
	if err != nil || !changed {
		t.Fatalf("%v %v", changed, err)
	}
	want := "# Status\n\nMatched functions: 1100, 78,000 bytes of at most 441,168 (17.68 percent). Each one printed `SAME`.\n\nNext.\n"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestATableRowIsReplacedWhereItsFirstCellMatches(t *testing.T) {
	text := "## Count\n\n| part | functions |\n|---|---|\n| the program's own code | 9 | 1,000 | 3, 16 bytes | not recorded | figures |\n| other | 1 |\n"
	out := "PROBLEM STATUS.md: the table under Count needs this line: " + statusTable + "\n"
	got, changed, err := ApplyStatusInstructions(text, out)
	if err != nil || !changed {
		t.Fatalf("%v %v", changed, err)
	}
	if !strings.Contains(got, statusTable+"\n") || strings.Contains(got, "| 9 |") || !strings.Contains(got, "| other | 1 |") {
		t.Fatalf("got:\n%s", got)
	}
}

func TestATableRowThatHasNoPlaceIsAnError(t *testing.T) {
	out := "PROBLEM STATUS.md: the table under Count needs this line: " + statusTable + "\n"
	if _, _, err := ApplyStatusInstructions("# Status\n\nno table\n", out); err == nil {
		t.Fatal("a row with no line to replace was dropped silently")
	}
}

func TestNoInstructionMeansNoChange(t *testing.T) {
	text := "Matched functions: 4, 20 bytes of at most 1,000 (2.00 percent)\n"
	got, changed, err := ApplyStatusInstructions(text, "PASS: headers and STATUS.md agree\n")
	if err != nil || changed || got != text {
		t.Fatalf("%v %v", changed, err)
	}
	// A line the tool printed for a problem that is not a number is not ours to fix.
	if _, changed, _ := ApplyStatusInstructions(text, "PROBLEM src/x.cpp: MATCH with no size\n"); changed {
		t.Fatal("an unrelated problem changed STATUS.md")
	}
}

func TestTheMatchedLineMustExistToBeReplaced(t *testing.T) {
	out := "PROBLEM x. Write in STATUS.md: " + statusMain + "\n"
	if _, _, err := ApplyStatusInstructions("# nothing here\n", out); err == nil {
		t.Fatal("an instruction with no line to replace was dropped silently")
	}
}

// scripted is a tool runner that answers by the command's script name, in order.
type scripted struct {
	answers map[string][]toolResult
	calls   []string
	onRun   func(dir string, cmd Command)
}

type toolResult struct {
	out  string
	code int
	err  error
}

func (s *scripted) Run(_ context.Context, dir string, cmd Command) (string, int, error) {
	s.calls = append(s.calls, cmd.Label())
	if s.onRun != nil {
		s.onRun(dir, cmd)
	}
	queue := s.answers[cmd.Label()]
	if len(queue) == 0 {
		return "", 0, nil
	}
	r := queue[0]
	if len(queue) > 1 {
		s.answers[cmd.Label()] = queue[1:]
	}
	return r.out, r.code, r.err
}

func cmdOf(t *testing.T, line string) Command {
	t.Helper()
	c, err := ParseCommand(line)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestReconcileStatusRunsTheToolAppliesItsInstructionAndRunsItAgain(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "STATUS.md"), "Matched functions: 1, 6 bytes of at most 100 (6.00 percent)\n")
	runner := &scripted{answers: map[string][]toolResult{"progress.py": {
		{out: "PROBLEM x. Write in STATUS.md: Matched functions: 2, 17 bytes of at most 100 (17.00 percent)\n", code: 1},
		{out: "PASS\n", code: 0},
	}}}
	status := cmdOf(t, "python3 -I tools/progress.py --status STATUS.md")
	if err := ReconcileStatus(context.Background(), runner, dir, "STATUS.md", status); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(filepath.Join(dir, "STATUS.md"))
	if string(got) != "Matched functions: 2, 17 bytes of at most 100 (17.00 percent)\n" {
		t.Fatalf("STATUS.md = %q", got)
	}
	if len(runner.calls) != 2 {
		t.Fatalf("calls = %v", runner.calls)
	}
}

func TestReconcileStatusStopsWhenTheToolStaysRedWithNothingToApply(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "STATUS.md"), "Matched functions: 1, 6 bytes of at most 100 (6.00 percent)\n")
	runner := &scripted{answers: map[string][]toolResult{"progress.py": {{out: "PROBLEM src/x.cpp: MATCH with no size\n", code: 1}}}}
	err := ReconcileStatus(context.Background(), runner, dir, "STATUS.md", cmdOf(t, "python3 -I tools/progress.py --status STATUS.md"))
	var red *RedError
	if !errors.As(err, &red) || red.Command != "progress.py" {
		t.Fatalf("error = %v", err)
	}
}

func TestReconcileStatusDoesNotLoopOnAToolThatKeepsAskingForTheSameChange(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "STATUS.md"), "Matched functions: 1, 6 bytes of at most 100 (6.00 percent)\n")
	ask := toolResult{out: "PROBLEM x. Write in STATUS.md: Matched functions: 2, 17 bytes of at most 100 (17.00 percent)\n", code: 1}
	runner := &scripted{answers: map[string][]toolResult{"progress.py": {ask}}}
	err := ReconcileStatus(context.Background(), runner, dir, "STATUS.md", cmdOf(t, "python3 -I tools/progress.py --status STATUS.md"))
	var red *RedError
	if !errors.As(err, &red) {
		t.Fatalf("error = %v", err)
	}
	if len(runner.calls) > 4 {
		t.Fatalf("the tool was run %d times", len(runner.calls))
	}
}

func TestAToolThatCannotRunIsNotRed(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "STATUS.md"), "x\n")
	boom := errors.New("python3 not found")
	runner := &scripted{answers: map[string][]toolResult{"progress.py": {{err: boom}}}}
	err := ReconcileStatus(context.Background(), runner, dir, "STATUS.md", cmdOf(t, "python3 tools/progress.py"))
	var red *RedError
	if errors.As(err, &red) || !errors.Is(err, boom) {
		t.Fatalf("error = %v", err)
	}
}

func TestCleanEnvKeepsOnlyWhatAToolNeedsAndNeverAToken(t *testing.T) {
	env := map[string]string{
		"PATH": "/bin", "HOME": "/h", "SYSTEMROOT": "C:/w", "LANG": "C", "LC_ALL": "C", "TEMP": "/t",
		"MY_FORGE_TOKEN": "secret", "REDDINGTON_PR_TOKEN": "secret", "GITHUB_TOKEN": "secret", "SSH_AUTH_SOCK": "/s", "FOO": "bar",
		"FOO_TOKEN": "secret", "SOME_SECRET": "secret", "API_KEY": "secret",
	}
	var names []string
	for _, kv := range CleanEnv(func(k string) (string, bool) { v, ok := env[k]; return v, ok }, []string{"PATH", "HOME", "SYSTEMROOT", "LANG", "LC_ALL", "TEMP", "FOO_TOKEN", "SOME_SECRET", "API_KEY", "MISSING"}) {
		names = append(names, strings.SplitN(kv, "=", 2)[0])
	}
	got := strings.Join(names, ",")
	if got != "PATH,HOME,SYSTEMROOT,LANG,LC_ALL,TEMP" {
		t.Fatalf("names = %s", got)
	}
}

func TestExecRunnerReportsAnExitStatusAsRedAndAMissingProgramAsAnError(t *testing.T) {
	runner := ExecRunner{Env: os.Environ()}
	out, code, err := runner.Run(context.Background(), t.TempDir(), Command{"go", "version"})
	if err != nil || code != 0 || !strings.Contains(out, "go version") {
		t.Fatalf("go version: %q %d %v", out, code, err)
	}
	if _, code, err := runner.Run(context.Background(), t.TempDir(), Command{"go", "help", "no-such-topic"}); err != nil || code == 0 {
		t.Fatalf("a failing command: code %d, err %v", code, err)
	}
	if _, _, err := runner.Run(context.Background(), t.TempDir(), Command{"no-such-program-here"}); err == nil {
		t.Fatal("a program that does not exist was reported as red")
	}
}
