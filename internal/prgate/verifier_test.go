package prgate

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/prbot"
	"reddington/internal/repoclone"
)

const token = "test-token-that-must-stay-here"

// repo is a project repository with one matched and one open function.
type repo struct {
	t    *testing.T
	dir  string
	base string
}

func (r *repo) git(args ...string) string {
	r.t.Helper()
	cmd := exec.Command("git", append([]string{"-C", r.dir, "-c", "user.name=t", "-c", "user.email=t@example.invalid",
		"-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		r.t.Fatalf("git %v: %v: %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func (r *repo) write(name, text string) {
	r.t.Helper()
	full := filepath.Join(r.dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(text), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

const (
	matched = "// 0x00401000 MATCH flags=/O2 size=16\nint a() { return 1; }\n"
	opened  = "// 0x00401100 OPEN flags=/O2 size=32\nint b() { return 2; }\n"
)

func newRepo(t *testing.T) *repo {
	t.Helper()
	r := &repo{t: t, dir: t.TempDir()}
	r.git("init", "--quiet", "--initial-branch=main")
	r.write("src/a.cpp", matched)
	r.write("include/a.h", "int a();\n")
	r.write(".reddington/functions.toml", "[[function]]\nname = \"a\"\nsource = \"src/a.cpp\"\naddress = \"0x00401000\"\nsize = 16\nflags = \"/O2\"\n")
	r.write(".reddington/open.toml", "[[function]]\nname = \"b\"\nsource = \"src/b.cpp\"\naddress = \"0x00401100\"\ngap = 64\n")
	r.git("add", "-A")
	r.git("commit", "--quiet", "-m", "base")
	r.base = r.git("rev-parse", "HEAD")
	return r
}

// head commits the change on a branch off the base and publishes it as pull request 1.
func (r *repo) head(change func()) string {
	r.t.Helper()
	r.git("checkout", "--quiet", "-B", "pr", r.base)
	change()
	r.git("add", "-A")
	r.git("commit", "--quiet", "--allow-empty", "-m", "change")
	sha := r.git("rev-parse", "HEAD")
	r.git("update-ref", "refs/pull/1/head", sha)
	r.git("checkout", "--quiet", "main")
	return sha
}

func (r *repo) clone() *repoclone.Clone {
	r.t.Helper()
	c, err := repoclone.Open(context.Background(), filepath.Join(r.t.TempDir(), "clone.git"), r.dir,
		repoclone.Options{AllowLocal: true})
	if err != nil {
		r.t.Fatal(err)
	}
	if err := c.Fetch(context.Background()); err != nil {
		r.t.Fatal(err)
	}
	if err := c.FetchPull(context.Background(), 1); err != nil {
		r.t.Fatal(err)
	}
	return c
}

var lists = Lists{Functions: ".reddington/functions.toml", Open: ".reddington/open.toml", Symbols: ".reddington/symbols.toml"}

func (r *repo) gather(head string) *Job {
	r.t.Helper()
	job, err := Gather(context.Background(), r.clone(), r.base, head, lists)
	if err != nil {
		r.t.Fatal(err)
	}
	return job
}

func TestGatherRefusals(t *testing.T) {
	cases := []struct {
		name, want string
		change     func(r *repo)
	}{
		{"tools", "outside src/ and include/", func(r *repo) { r.write("tools/progress.py", "x\n") }},
		{"workflow", "outside src/ and include/", func(r *repo) { r.write(".github/workflows/x.yml", "x\n") }},
		{"lists", "outside src/ and include/", func(r *repo) { r.write(".reddington/functions.toml", "\n") }},
		{"tables", "outside src/ and include/", func(r *repo) { r.write("tables/scores.csv", "x\n") }},
		{"assembly", "assembly source", func(r *repo) { r.write("src/c.asm", "ret\n") }},
		{"other file", "not a C or C++ source", func(r *repo) { r.write("src/run.sh", "x\n") }},
		{"link", "a link or a submodule", func(r *repo) {
			r.write("link", "/etc/passwd")
			blob := r.git("hash-object", "-w", "link")
			if err := os.Remove(filepath.Join(r.dir, "link")); err != nil {
				r.t.Fatal(err)
			}
			r.git("update-index", "--add", "--cacheinfo", "120000,"+blob+",src/l.cpp")
			r.write("src/l.cpp", "/etc/passwd")
			r.git("config", "core.symlinks", "false")
		}},
		{"no header", "has no function header", func(r *repo) { r.write("src/c.cpp", "int c;\n") }},
		{"unknown address", "no function of the project", func(r *repo) { r.write("src/c.cpp", "// 0x00409999 OPEN flags=/O2 size=4\n") }},
		{"shrunk match", "another size", func(r *repo) {
			r.write("src/a.cpp", strings.Replace(matched, "size=16", "size=4", 1))
		}},
		{"second source for a function", "another source declares", func(r *repo) { r.write("src/z.cpp", matched) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRepo(t)
			job := r.gather(r.head(func() { c.change(r) }))
			if !strings.Contains(strings.Join(job.Refusals, "\n"), c.want) {
				t.Errorf("refusals %q, want one with %q", job.Refusals, c.want)
			}
		})
	}
}

func TestGatherRefusesAFileMovedOnTheBaseBranch(t *testing.T) {
	r := newRepo(t)
	head := r.head(func() { r.write("src/a.cpp", matched+"// head\n") })
	r.write("src/a.cpp", matched+"// base\n")
	r.git("commit", "--quiet", "-am", "moved")
	job, err := Gather(context.Background(), r.clone(), r.git("rev-parse", "HEAD"), head, lists)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(job.Refusals, "\n"), "also changed on the base branch") {
		t.Errorf("refusals %q", job.Refusals)
	}
}

func TestGatherClaims(t *testing.T) {
	r := newRepo(t)
	job := r.gather(r.head(func() { r.write("src/b.cpp", opened) }))
	if len(job.Refusals) != 0 || len(job.BaseList) != 0 || len(job.HeadList) != 1 || job.HeadList[0].Name != "b" ||
		job.HeadList[0].Gap != 64 || len(job.Digests) != 1 {
		t.Fatalf("job %+v", job)
	}
	// A header file re-gates every matched function, and counts as one piece of work.
	r = newRepo(t)
	job = r.gather(r.head(func() { r.write("include/a.h", "int a();\nint z();\n") }))
	if len(job.BaseList) != 1 || len(job.HeadList) != 1 || job.HeadList[0].Name != "a" || len(job.Digests) != 1 {
		t.Fatalf("include change: %+v", job)
	}
}

// engine stands in for the container program: it answers from the tree that was written for the run.
type engine struct {
	mu    sync.Mutex
	calls [][]string
}

func (e *engine) run(_ context.Context, _ string, args []string, stdout io.Writer) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.calls = append(e.calls, args)
	var dir string
	for _, a := range args {
		if d, ok := strings.CutSuffix(a, ":/job/lists:ro"); ok {
			dir = d
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, "functions.toml"))
	if err != nil {
		return err
	}
	list, err := gate.ParseFunctions(raw)
	if err != nil {
		return err
	}
	var rows []string
	tree := filepath.Join(filepath.Dir(dir), "tree")
	header, err := os.ReadFile(filepath.Join(tree, "include", "a.h"))
	if err != nil {
		return err
	}
	for _, f := range list {
		source, err := os.ReadFile(filepath.Join(tree, filepath.FromSlash(f.Source)))
		if err != nil {
			return err
		}
		// A marker in the source or in the header stands for what the compiler would make of it.
		verdict, distance := verdictSame, ""
		if strings.Contains(string(source), "DIFF") || strings.Contains(string(header), "BREAK") {
			verdict, distance = verdictDifferent, near
		}
		if strings.Contains(string(source), "NOCC") {
			verdict, distance = "COMPILE-FAILED", ""
		}
		rows = append(rows, `{"name":"`+f.Name+`","verdict":"`+verdict+`","size":16,"detail":"POISON 8b ff /home/secret","distance":"`+distance+`"}`)
	}
	_, err = io.WriteString(stdout, `{"functions":[`+strings.Join(rows, ",")+`]}`)
	return err
}

func container(t *testing.T, e *engine) Container {
	t.Helper()
	return Container{Engine: "docker", Image: "image", Command: "reddington-x86gate", CompilerDir: "/c", Target: "/t",
		GateArgs: []string{"--strict-paths"}, Runner: "wine", WorkDir: t.TempDir(), Memory: "1g", CPUs: "1", User: "1:1",
		Timeout: time.Minute, Exec: e.run}
}

func TestContainerIsIsolated(t *testing.T) {
	args := strings.Join(Container{Memory: "1g", CPUs: "1", User: "1:1", CompilerDir: "/c", Target: "/t"}.Args("n", "/j", false), " ")
	for _, want := range []string{"--network none", "--read-only", "--cap-drop ALL", "no-new-privileges", "--pids-limit",
		"--init", "--memory 1g", "--cpus 1", "--user 1:1", ":/job/tree:ro", ":/job/lists:ro", "/c:/job/compiler:ro", "/t:/job/target:ro"} {
		if !strings.Contains(args, want) {
			t.Errorf("no %q in %s", want, args)
		}
	}
	// Every volume is read-only, and no variable of this process is handed on.
	for _, m := range regexp.MustCompile(`--volume (\S+)`).FindAllStringSubmatch(args, -1) {
		if !strings.HasSuffix(m[1], ":ro") {
			t.Errorf("writable volume %s", m[1])
		}
	}
	if strings.Contains(args, "--env-file") || strings.Contains(args, "--privileged") {
		t.Errorf("args %s", args)
	}
	env := environment(func(string) (string, bool) { return "v", true })
	if len(env) != len(engineEnvironment) {
		t.Errorf("environment %v", env)
	}
	for _, e := range env {
		if strings.Contains(e, "TOKEN") {
			t.Errorf("a token variable reaches the container program: %s", e)
		}
	}
}

func TestWriteJobStaysInItsFolder(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "job")
	for _, name := range []string{"../../escape", "../../../escape", "src/../../../escape"} {
		if err := writeJob(dir, Tree{name: []byte("x")}, nil, nil); err == nil {
			t.Errorf("%q was written", name)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "escape")); err == nil {
		t.Error("a file left the job folder")
	}
}

func TestGateArgs(t *testing.T) {
	got, err := GateArgs("reddington-x86gate --target {target} --function {function} --compiler msvc-5.0-sp3 " +
		"--functions={functions} --runner {runner} --strict-paths --include-dir include --max-masked 0")
	if err != nil {
		t.Fatal(err)
	}
	if want := "--compiler msvc-5.0-sp3 --strict-paths --include-dir include --max-masked 0"; strings.Join(got, " ") != want {
		t.Errorf("%q", got)
	}
	for _, bad := range []string{"x --compiler-program /bin/sh", "x --csv out", "x -jobs=4", "x --thing {other}", "x"} {
		if _, err := GateArgs(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

// pushes runs a real poll over successive heads of pull request 1.
func pushes(t *testing.T, r *repo, e *engine, state string, head string, now time.Time) (Report, string) {
	t.Helper()
	host, writes := forge(t, head)
	v := &Verifier{Forge: host, Clone: r.clone(), Gater: container(t, e), Target: fixtureTarget(t, 32), Repo: "o/r", Branch: "main", Lists: lists,
		StatePath: state, Real: true, Now: func() time.Time { return now }}
	reports, err := v.Poll(context.Background())
	if err != nil || len(reports) != 1 {
		t.Fatalf("%v %+v", err, reports)
	}
	return reports[0], strings.Join(*writes, "\n")
}

func TestPollRefusesAndGatesEveryPush(t *testing.T) {
	r := newRepo(t)
	e := &engine{}
	state := filepath.Join(t.TempDir(), "state.json")
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	wrong := r.head(func() { r.write("src/b.cpp", strings.Replace(opened, "OPEN", "MATCH", 1)+"// DIFF\n") })
	report, posted := pushes(t, r, e, state, wrong, now)
	if report.State != "failure" || !strings.Contains(posted, `"state":"failure"`) {
		t.Fatalf("a MATCH header that is not SAME: %+v", report)
	}

	// The next push of the same pull request is gated again.
	partial := r.head(func() { r.write("src/b.cpp", opened+"// DIFF\n") })
	if report, _ = pushes(t, r, e, state, partial, now); report.State != "success" {
		t.Fatalf("a first partial: %+v", report)
	}

	lost := r.head(func() { r.write("include/a.h", "// BREAK\n") })
	if report, _ = pushes(t, r, e, state, lost, now); report.State != "failure" || !strings.Contains(report.Comment, "a matched function is lost") {
		t.Fatalf("an include change that loses a match: %+v", report)
	}
}

// A matched function that does not compile on the base branch is a broken host or branch: nothing is answered.
func TestEvaluateStopsOnABaseThatDoesNotCompile(t *testing.T) {
	r := newRepo(t)
	r.write("src/a.cpp", matched+"// NOCC\n")
	r.git("commit", "--quiet", "-am", "broken")
	r.base = r.git("rev-parse", "HEAD")
	head := r.head(func() { r.write("include/a.h", "int a();\nint z();\n") })
	v := &Verifier{Clone: r.clone(), Gater: container(t, &engine{}), Lists: lists}
	if d, err := v.Evaluate(context.Background(), r.base, head); err == nil {
		t.Fatalf("answered: %+v", d)
	}
}

// commitBase adds a file to the base branch of the repository.
func (r *repo) commitBase(name, text string) {
	r.t.Helper()
	r.write(name, text)
	r.git("add", "-A")
	r.git("commit", "--quiet", "-m", name)
	r.base = r.git("rev-parse", "HEAD")
}

func TestGatherRefusesAnotherSizeForAnOpenFunction(t *testing.T) {
	for name, head := range map[string]string{
		"smaller":  strings.Replace(opened, "size=32", "size=4", 1),
		"larger":   strings.Replace(opened, "size=32", "size=48", 1),
		"left out": strings.Replace(opened, " size=32", "", 1),
	} {
		r := newRepo(t)
		r.commitBase("src/b.cpp", opened)
		job := r.gather(r.head(func() { r.write("src/b.cpp", head) }))
		if !strings.Contains(strings.Join(job.Refusals, "\n"), "another size than the base branch's source") {
			t.Errorf("%s: refusals %q", name, job.Refusals)
		}
	}
	// The same size is no refusal.
	r := newRepo(t)
	r.commitBase("src/b.cpp", opened)
	if job := r.gather(r.head(func() { r.write("src/b.cpp", opened+"// better\n") })); len(job.Refusals) != 0 {
		t.Errorf("refusals %q", job.Refusals)
	}
}

func TestGatherGatesEverythingForAnIncludedSource(t *testing.T) {
	r := newRepo(t)
	r.commitBase("src/b.cpp", opened)
	r.commitBase("src/a.cpp", matched+"#include \"B.CPP\"\n")
	job := r.gather(r.head(func() { r.write("src/b.cpp", opened+"// better\n") }))
	var names []string
	for _, f := range job.HeadList {
		names = append(names, f.Name)
	}
	if strings.Join(names, " ") != "a b" {
		t.Errorf("gated %v, want the including function too", names)
	}
}

func TestIncludedTakesTheWholeName(t *testing.T) {
	for text, want := range map[string]bool{
		"#include \"init.cpp\"": true, "#include \"../Init.CPP\"": true, "init.cpp": true,
		"#include \"gameinit.cpp\"": false, "#include \"init.cpp_old\"": false,
	} {
		if got := included(Tree{"src/x.cpp": []byte(text)}, "src/init.cpp", nil); got != want {
			t.Errorf("%q: %t", text, got)
		}
	}
}

func TestPollKeepsABlockMadeWhileItRuns(t *testing.T) {
	r := newRepo(t)
	path := filepath.Join(t.TempDir(), "state.json")
	head := r.head(func() { r.write("src/b.cpp", opened) })
	host, _ := forge(t, head)
	e := &engine{}
	gater := container(t, e)
	gater.Exec = func(ctx context.Context, name string, args []string, stdout io.Writer) error {
		if err := SetBlocked(path, "Someone", true); err != nil {
			return err
		}
		return e.run(ctx, name, args, stdout)
	}
	v := &Verifier{Forge: host, Clone: r.clone(), Gater: gater, Target: fixtureTarget(t, 32), Repo: "o/r", Branch: "main", Lists: lists, StatePath: path, Real: true}
	if _, err := v.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	state, err := LoadState(path)
	if err != nil {
		t.Fatal(err)
	}
	if !state.Author("someone").Blocked || state.Done["1"] != head {
		t.Errorf("blocked %t, done %q", state.Author("someone").Blocked, state.Done["1"])
	}
}

func TestPollAnswersARunPastItsLimitOnce(t *testing.T) {
	r := newRepo(t)
	path := filepath.Join(t.TempDir(), "state.json")
	head := r.head(func() { r.write("src/b.cpp", opened) })
	host, _ := forge(t, head)
	runs := 0
	gater := container(t, &engine{})
	gater.Timeout = 10 * time.Millisecond
	gater.Exec = func(ctx context.Context, _ string, args []string, _ io.Writer) error {
		if args[0] == "run" {
			runs++
			<-ctx.Done()
		}
		return ctx.Err()
	}
	v := &Verifier{Forge: host, Clone: r.clone(), Gater: gater, Target: fixtureTarget(t, 32), Repo: "o/r", Branch: "main", Lists: lists, StatePath: path, Real: true}
	reports, err := v.Poll(context.Background())
	if err != nil || len(reports) != 1 || reports[0].State != "failure" || !strings.Contains(reports[0].Comment, "time limit") {
		t.Fatalf("%v %+v", err, reports)
	}
	if reports, err = v.Poll(context.Background()); err != nil || len(reports) != 0 || runs != 1 {
		t.Fatalf("run again: %v %+v, %d runs", err, reports, runs)
	}
	// The run that was stopped counts against the author's day.
	state, err := LoadState(path)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(state.Author("someone").Used); n != 1 {
		t.Errorf("%d functions counted, want 1", n)
	}
}

func TestPollHoldsAnAuthorOverTheLimit(t *testing.T) {
	r := newRepo(t)
	e := &engine{}
	path := filepath.Join(t.TempDir(), "state.json")
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	state, err := LoadState(path)
	if err != nil {
		t.Fatal(err)
	}
	if !state.Author("Someone").Admit([]string{"1", "2", "3", "4", "5"}, now) {
		t.Fatal("not admitted")
	}
	if err := state.Save(path); err != nil {
		t.Fatal(err)
	}
	head := r.head(func() { r.write("src/b.cpp", opened) })
	report, _ := pushes(t, r, e, path, head, now)
	if report.State != "failure" || !strings.Contains(report.Comment, "daily limit") || len(e.calls) != 0 {
		t.Fatalf("over the limit: %+v, %d containers", report, len(e.calls))
	}
	if report, _ = pushes(t, r, e, path, head, now.Add(24*time.Hour)); report.State != "success" {
		t.Fatalf("the next day: %+v", report)
	}
}

// forge serves one pull request and records what is asked of it.
func forge(t *testing.T, head string) (*prbot.Host, *[]string) {
	t.Helper()
	var writes []string
	var mu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method != http.MethodGet:
			body, _ := io.ReadAll(r.Body)
			writes = append(writes, r.URL.Path+" "+string(body))
			_, _ = io.WriteString(w, "{}")
		case strings.HasSuffix(r.URL.Path, "/pulls"):
			_, _ = io.WriteString(w, `[{"number":1,"head":{"sha":"`+head+`"},"base":{"ref":"main"},"user":{"login":"Someone"}}]`)
		default:
			_, _ = io.WriteString(w, "[]")
		}
	}))
	t.Cleanup(server.Close)
	host, err := prbot.NewHost(prbot.ForgeGitHub, server.URL, token)
	if err != nil {
		t.Fatal(err)
	}
	return host, &writes
}

func TestPoll(t *testing.T) {
	r := newRepo(t)
	head := r.head(func() { r.write("src/b.cpp", strings.Replace(opened, "OPEN", "MATCH", 1)) })
	host, writes := forge(t, head)
	e := &engine{}
	v := &Verifier{Forge: host, Clone: r.clone(), Gater: container(t, e), Target: fixtureTarget(t, 32), Repo: "o/r", Branch: "main", Lists: lists,
		StatePath: filepath.Join(t.TempDir(), "state.json")}

	reports, err := v.Poll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(reports) != 1 || reports[0].State != "success" || reports[0].Posted {
		t.Fatalf("dry run: %+v", reports)
	}
	if len(*writes) != 0 {
		t.Fatalf("a dry run wrote to the forge: %v", *writes)
	}
	if _, err := os.Stat(v.StatePath); err == nil {
		t.Fatal("a dry run kept state")
	}

	v.Real = true
	if reports, err = v.Poll(context.Background()); err != nil || len(reports) != 1 || !reports[0].Posted {
		t.Fatalf("real run: %v %+v", err, reports)
	}
	posted := strings.Join(*writes, "\n")
	if !strings.Contains(posted, "/statuses/"+head) || !strings.Contains(posted, StatusContext) ||
		!strings.Contains(posted, "/issues/1/comments") {
		t.Fatalf("posted: %s", posted)
	}
	for _, secret := range []string{"POISON", "/home/secret", token} {
		if strings.Contains(posted, secret) {
			t.Errorf("%q was posted", secret)
		}
	}
	for _, args := range e.calls {
		if strings.Contains(strings.Join(args, " "), token) {
			t.Fatal("the token reached the container program")
		}
	}
	calls := len(e.calls)
	if reports, err = v.Poll(context.Background()); err != nil || len(reports) != 0 || len(e.calls) != calls {
		t.Fatalf("an answered head was gated again: %v %+v", err, reports)
	}

	state, err := LoadState(v.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	if got := state.Author("someone").Verified["0x00401100"]; got != 16 {
		t.Errorf("credit %d", got)
	}

	// A blocked author is answered without a compile.
	state.Author("Someone").Blocked = true
	state.Done = map[string]string{}
	if err := state.Save(v.StatePath); err != nil {
		t.Fatal(err)
	}
	if reports, err = v.Poll(context.Background()); err != nil || len(reports) != 1 || reports[0].State != "failure" || len(e.calls) != calls {
		t.Fatalf("blocked: %v %+v", err, reports)
	}
}
