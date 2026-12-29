package permute

import (
	"math/rand"
	"strings"
	"testing"

	"reddington/internal/csrc"
)

func TestScopeBlock(t *testing.T) {
	const src = `void use(int *p);
void f(int n)
{
    int a;
    a = n;
    use(&a);
    int b;
    use(&b);
    use(0);
}
`
	seen := map[string]bool{}
	for seed := range 60 {
		f, err := csrc.Parse(src)
		if err != nil {
			t.Fatal(err)
		}
		c := &change{f: f, r: rand.New(rand.NewSource(int64(seed)))}
		if !scopeBlock(c) {
			continue
		}
		out := f.String()
		if _, err := csrc.Parse(out); err != nil {
			t.Fatalf("does not read back: %v\n%s", err, out)
		}
		// A block opens before a declaration and holds every use of it.
		for _, name := range []string{"a", "b"} {
			from := strings.Index(out, "int "+name+";")
			if strings.LastIndex(out, "use(&"+name+")") < from {
				t.Fatalf("a use left its block:\n%s", out)
			}
		}
		seen[out] = true
	}
	if len(seen) < 3 {
		t.Fatalf("only %d shapes", len(seen))
	}
}
