package gate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"reddington/internal/adapters/x86/x86fixture"
)

// listStub compiles by source name: it writes the object registered for the source and tracks how many compiles overlap.
type listStub struct {
	mu      sync.Mutex
	objects map[string][]byte
	fail    map[string]bool
	running int
	peak    int
	// round, when set, holds every compile until a full round of its size is inside the runner at once.
	round *roundBarrier
	// starved is set when a round never filled: RunAll admitted fewer compiles at once than the bound allows.
	starved bool
}

// roundBarrier releases its waiters in rounds of n: the n-th arrival opens the gate for the round. It is how a test makes the
// runner hold exactly n compiles at the same moment without a sleep, so the result does not depend on the speed of the machine.
type roundBarrier struct {
	n       int
	mu      sync.Mutex
	waiting int
	open    chan struct{}
	settled bool
}

func newRoundBarrier(n int) *roundBarrier { return &roundBarrier{n: n, open: make(chan struct{})} }

// arrive blocks until n callers are waiting. It reports false when that does not happen within the safety timeout, which only
// a bug (too few compiles admitted at once) can cause.
func (b *roundBarrier) arrive() bool {
	b.mu.Lock()
	gate := b.open
	b.waiting++
	full := b.waiting == b.n
	settle := full && !b.settled
	b.settled = b.settled || full
	b.mu.Unlock()
	if settle {
		// The first full round stays held a moment, so a bound that admits one compile too many shows itself as an extra
		// arrival before anything leaves. A slow machine can only make this miss such a bug; it can never fail a correct bound.
		time.Sleep(150 * time.Millisecond)
	}
	if full {
		b.mu.Lock()
		b.waiting = 0
		b.open = make(chan struct{})
		close(gate)
		b.mu.Unlock()
	}
	select {
	case <-gate:
		return true
	case <-time.After(10 * time.Second):
		return false
	}
}

func (s *listStub) Run(_ context.Context, name string, args []string) ([]byte, error) {
	if out, done := x86fixture.Preprocess("", name, args); done {
		return out, nil
	}
	src := args[len(args)-1]
	s.mu.Lock()
	s.running++
	if s.running > s.peak {
		s.peak = s.running
	}
	s.mu.Unlock()
	if s.round != nil && !s.round.arrive() {
		s.mu.Lock()
		s.starved = true
		s.mu.Unlock()
	}
	s.mu.Lock()
	s.running--
	s.mu.Unlock()
	if s.fail[src] {
		return []byte("Error: syntax error"), errors.New("exit status 1")
	}
	for _, a := range args {
		if p, ok := strings.CutPrefix(a, "-o"); ok {
			return nil, os.WriteFile(p, s.objects[src], 0o600)
		}
	}
	return nil, errors.New("no -o argument")
}

// codeOf is function i's three bytes.
func codeOf(i int) []byte { return []byte{0xb0, byte(i), 0xc3} }

// listWorkspace writes a target with n three-byte functions back to back from 0x401000, and one source file per function.
func listWorkspace(t *testing.T, n int) (Config, []Function, *listStub) {
	t.Helper()
	t.Chdir(t.TempDir())
	var image []byte
	stub := &listStub{objects: map[string][]byte{}, fail: map[string]bool{}}
	var list []Function
	for i := 0; i < n; i++ {
		image = append(image, codeOf(i)...)
		src := fmt.Sprintf("f%d.cpp", i)
		if err := os.WriteFile(src, []byte(fmt.Sprintf("int f%d() { return 0; }", i)), 0o600); err != nil {
			t.Fatal(err)
		}
		stub.objects[src] = x86fixture.OMF([]x86fixture.Func{{Name: fmt.Sprintf("@f%d$qv", i), Code: codeOf(i)}})
		list = append(list, Function{
			Name: fmt.Sprintf("f%d", i), Source: src, Address: 0x401000 + uint32(3*i), Size: 3, Flags: "-3",
		})
	}
	if err := os.WriteFile("target.exe", x86fixture.PE(0x400000, image), 0o600); err != nil {
		t.Fatal(err)
	}
	return Config{Target: "target.exe", CompilerDir: "cc"}, list, stub
}

func TestRunAllKeepsListOrderAndClassifiesEachFunction(t *testing.T) {
	cfg, list, stub := listWorkspace(t, 5)
	stub.objects["f1.cpp"] = x86fixture.OMF([]x86fixture.Func{{Name: "@f1$qv", Code: []byte{0xb0, 0x63, 0xc3}}}) // differs
	stub.fail["f2.cpp"] = true                                                                                   // compile fails
	list[4].Address = 0x409000                                                                                   // outside the target: a setup error

	got := RunAll(context.Background(), cfg, list, 2, stub)
	if len(got) != 5 {
		t.Fatalf("%d results", len(got))
	}
	for i, r := range got {
		if r.Function.Name != fmt.Sprintf("f%d", i) {
			t.Fatalf("result %d is %q: the order changed", i, r.Function.Name)
		}
	}
	var ce *CompileError
	switch {
	case got[0].Err != nil || !got[0].Verdict.Same:
		t.Errorf("f0: %+v", got[0])
	case got[1].Err != nil || got[1].Verdict.Same || got[1].Verdict.FirstDiff == nil:
		t.Errorf("f1: %+v", got[1])
	case !errors.As(got[2].Err, &ce):
		t.Errorf("f2: %+v", got[2])
	case got[3].Err != nil || !got[3].Verdict.Same:
		t.Errorf("f3: %+v", got[3])
	case got[4].Err == nil || errors.As(got[4].Err, &ce):
		t.Errorf("f4: %+v", got[4])
	}
}

func TestRunAllBoundsParallelism(t *testing.T) {
	// Twelve functions divide into whole rounds for every bound below. The stub holds each compile until a full round of the
	// bound is inside it, so the peak is exactly the bound: fewer admitted at once and the round never fills (starved), more
	// admitted and the peak passes the bound. Nothing here depends on how fast the machine is.
	for _, c := range []struct{ jobs, wantPeak int }{{1, 1}, {2, 2}, {99, MaxJobs}, {0, 1}} {
		cfg, list, stub := listWorkspace(t, 12)
		stub.round = newRoundBarrier(c.wantPeak)
		for _, r := range RunAll(context.Background(), cfg, list, c.jobs, stub) {
			if r.Err != nil || !r.Verdict.Same {
				t.Fatalf("jobs %d: %+v", c.jobs, r)
			}
		}
		if stub.starved {
			t.Errorf("jobs %d: fewer than %d compiles ran at once", c.jobs, c.wantPeak)
		}
		if stub.peak != c.wantPeak {
			t.Errorf("jobs %d: %d compiles at once, want %d", c.jobs, stub.peak, c.wantPeak)
		}
	}
}

func TestRunAllRefusesEveryFunctionWhenTheTreeHoldsAForbiddenFile(t *testing.T) {
	cfg, list, stub := listWorkspace(t, 3)
	if err := os.WriteFile("extra.h", []byte("inline int g() { _emit(1); }"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, r := range RunAll(context.Background(), cfg, list, 2, stub) {
		var re *RefusedError
		if !errors.As(r.Err, &re) {
			t.Errorf("%s: %+v", r.Function.Name, r)
		}
	}
	if stub.peak != 0 {
		t.Error("the compiler ran")
	}
}
