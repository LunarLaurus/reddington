package permute

import (
	"math/rand"
	"strings"
	"testing"

	"reddington/internal/csrc"
)

func TestGatherLocals(t *testing.T) {
	const src = `extern int g_a;
int f(int p)
{
    int a = p;
    char *b;
    b = 0;
    int c;
    c = a + 1;
    for (int i = 0; i < c; i++)
        a += i;
    return a + c + (b != 0);
}
`
	seen := false
	for seed := range 40 {
		f, err := csrc.Parse(src)
		if err != nil {
			t.Fatal(err)
		}
		c := &change{f: f, r: rand.New(rand.NewSource(int64(seed)))}
		if !gatherLocals(c) {
			t.Fatal("nothing gathered")
		}
		out := f.String()
		if !strings.Contains(out, "struct Locals0") {
			t.Fatalf("no structure:\n%s", out)
		}
		if strings.Contains(out, ".i") {
			t.Fatalf("the loop's own variable was taken:\n%s", out)
		}
		if _, err := csrc.Parse(out); err != nil {
			t.Fatalf("does not read back: %v\n%s", err, out)
		}
		seen = seen || strings.Contains(out, ".a = p;")
	}
	if !seen {
		t.Fatal("no seed kept a first value as an assignment")
	}
}

func TestPairLocal(t *testing.T) {
	const src = `int f(int p)
{
    int a = p;
    return a + 1;
}
`
	seen := map[string]bool{}
	for seed := range 40 {
		f, err := csrc.Parse(src)
		if err != nil {
			t.Fatal(err)
		}
		c := &change{f: f, r: rand.New(rand.NewSource(int64(seed)))}
		if !pairLocal(c) {
			t.Fatal("nothing paired")
		}
		out := f.String()
		if _, err := csrc.Parse(out); err != nil {
			t.Fatalf("does not read back: %v\n%s", err, out)
		}
		if strings.Count(out, "int v0;") != 1 || !strings.Contains(out, ".a = p;") {
			t.Fatalf("not a pair:\n%s", out)
		}
		seen[out] = true
	}
	if len(seen) != 2 {
		t.Fatalf("%d shapes, want the unused word first and last", len(seen))
	}
}
