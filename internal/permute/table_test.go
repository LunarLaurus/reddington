package permute

import (
	"strings"
	"testing"

	"reddington/internal/csrc"
)

// one is a function that every rewrite with both forms applies to.
const one = `struct Item { int next; };

int whole(int *list, Item *item, int count, int limit)
{
    int i;
    int total = 0;
    int left = 31;
    short small = count;
    int whole = count * limit;

    total = total + count;
    left = left * 2;
    i++;
    total += 1;
    count = 4;
    left = limit;
    if (total == left) {
        list[i] = total;
        whole = list[i] + left;
    }
    return left + small;
}
`

// TestTheTreeFormDoesWhatTheTextFormDoes keeps the two forms of one row one rewrite: whatever the text form makes of a
// function, the tree form makes too.
func TestTheTreeFormDoesWhatTheTextFormDoes(t *testing.T) {
	f, err := csrc.Parse(one)
	if err != nil {
		t.Fatal(err)
	}
	both := 0
	for _, w := range table {
		if w.text == nil || w.tree == nil {
			continue
		}
		both++
		made := map[string]bool{}
		for _, s := range changes(f, w, map[string]bool{}) {
			made[s.text] = true
		}
		lines := strings.Split(one, "\n")
		read := 0
		for _, e := range w.text(lines) {
			text := strings.Join(applyEdit(lines, e), "\n")
			g, err := csrc.Parse(text)
			if err != nil {
				continue // the text form reads lines, not C: it also turns "int *p" round, which no compiler takes
			}
			read++
			if !made[g.String()] {
				t.Errorf("%s: the tree form never makes line %d\n%s", w.name, e.line+1, applyEdit(lines, e)[e.line])
			}
		}
		if read == 0 {
			t.Errorf("%s: the text form makes nothing of this function", w.name)
		}
	}
	if both < 9 {
		t.Errorf("only %d rewrites have both forms", both)
	}
}

func TestEveryNameHasOneRow(t *testing.T) {
	seen := map[string]bool{}
	for _, w := range table {
		if seen[w.name] {
			t.Errorf("%s has two rows", w.name)
		}
		seen[w.name] = true
		if w.text == nil && w.tree == nil || w.tree == nil && w.weight > 0 || w.tree != nil && w.weight == 0 {
			t.Errorf("%s: forms and weight do not go together", w.name)
		}
	}
}

func TestEveryChoiceIsMadeOnce(t *testing.T) {
	e, got := &every{}, map[string]int{}
	for {
		s := string(rune('a' + e.Intn(3)))
		if s == "b" {
			s += string(rune('0' + e.Intn(2)))
		}
		got[s]++
		if !e.next() {
			break
		}
	}
	if len(got) != 4 || got["a"] != 1 || got["b0"] != 1 || got["b1"] != 1 || got["c"] != 1 {
		t.Errorf("choices %v", got)
	}
}

func TestAListOfOneFunctionIsStableAndPartsCoverIt(t *testing.T) {
	base := map[string][]byte{"src/f.cpp": []byte("// 0x00401000 OPEN flags=/O2 size=9\n" + one), "src/g.cpp": []byte("int g;\n")}
	list := func(i, n int) []string {
		g, err := NewFunction(base, "src/f.cpp")
		if err != nil || g.Why() != "" {
			t.Fatal(err, g.Why())
		}
		cs, err := g.Generate("hash", i, n)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, c := range cs {
			if len(c.Files) != 1 || !strings.HasPrefix(string(c.Files["src/f.cpp"]), "// 0x00401000 OPEN flags=/O2 size=9\n") {
				t.Fatalf("candidate %s: %v", c.Name, c.Files)
			}
			out = append(out, c.Name+"\n"+string(c.Files["src/f.cpp"]))
		}
		return out
	}
	all, again := list(0, 1), list(0, 1)
	if len(all) < 50 || strings.Join(all, "") != strings.Join(again, "") {
		t.Fatalf("%d candidates, or another list the second time", len(all))
	}
	have := map[string]bool{}
	for i := 0; i < 5; i++ {
		for _, c := range list(i, 5) {
			if have[c] {
				t.Error("a candidate is in two shards")
			}
			have[c] = true
		}
	}
	if len(have) != len(all) {
		t.Errorf("the shards hold %d of %d", len(have), len(all))
	}
	for name, text := range map[string]string{"two functions": "int f(void) { return 1; }\nint g(void) { return 2; }\n", "forbidden": "int f(void) { __asm nop; return 1; }\n"} {
		g, err := NewFunction(map[string][]byte{"a.cpp": []byte(text)}, "a.cpp")
		if err != nil || g.Why() == "" {
			t.Errorf("%s: no reason given (%v)", name, err)
		}
	}
	if _, err := NewFunction(base, "src/none.cpp"); err == nil {
		t.Error("a missing source gave no error")
	}
}
