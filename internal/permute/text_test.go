package permute

import (
	"strings"
	"testing"

	"reddington/internal/engine"
)

const sampleC = `int clamp(s32 x, s32 lo, s32 hi) {
    int a = 1;
    int b = 2;
    s32 t = x + lo;
    if (t < hi) {
        i++;
        j += 1;
    }
    return b + a;
}
`

// helper: all candidates from a generator, ignoring shard filtering.
func allFor(t *testing.T, base map[string][]byte, hash string) []engine.Candidate {
	t.Helper()
	return NewPermute(base).all(hash)
}

func candidateForOp(t *testing.T, cs []engine.Candidate, op string) engine.Candidate {
	t.Helper()
	needle := "-" + op + "-"
	for _, c := range cs {
		if strings.Contains(c.Name, needle) {
			return c
		}
	}
	t.Fatalf("no %q candidate among %d candidates", op, len(cs))
	return engine.Candidate{}
}

func onlyFile(t *testing.T, c engine.Candidate) string {
	t.Helper()
	if len(c.Files) != 1 {
		t.Fatalf("candidate %q has %d files, want exactly 1", c.Name, len(c.Files))
	}
	for _, data := range c.Files {
		return string(data)
	}
	return ""
}

func TestKindIsPermute(t *testing.T) {
	if got := NewPermute(nil).Kind(); got != "permute" {
		t.Fatalf("Kind() = %q, want %q", got, "permute")
	}
}

func TestGenerateRejectsInvalidShards(t *testing.T) {
	g := NewPermute(map[string][]byte{"a.c": []byte(sampleC)})
	cases := []struct {
		name  string
		index int
		count int
	}{
		{"zero count", 0, 0},
		{"negative count", 0, -1},
		{"negative index", -1, 4},
		{"index equals count", 4, 4},
		{"index above count", 5, 4},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := g.Generate("h", tc.index, tc.count); err == nil {
				t.Fatalf("Generate(%d, %d) succeeded, want error", tc.index, tc.count)
			}
		})
	}
}

func TestGenerateIsDeterministic(t *testing.T) {
	base := map[string][]byte{"a.c": []byte(sampleC), "b.c": []byte(sampleC)}
	g := NewPermute(base)
	a, err := g.Generate("abc123", 3, 9)
	if err != nil {
		t.Fatal(err)
	}
	b, err := g.Generate("abc123", 3, 9)
	if err != nil {
		t.Fatal(err)
	}
	if len(a) == 0 {
		t.Fatal("no candidates produced; fixture too small")
	}
	for i := range a {
		if a[i].Name != b[i].Name || a[i].Kind != b[i].Kind || len(a[i].Files) != len(b[i].Files) {
			t.Fatalf("candidate %d differs between identical calls", i)
		}
		for path, data := range a[i].Files {
			if string(data) != string(b[i].Files[path]) {
				t.Fatalf("candidate %d file %s differs between identical calls", i, path)
			}
		}
	}
	for _, c := range a {
		if c.Kind != "permute" {
			t.Fatalf("candidate %q Kind = %q", c.Name, c.Kind)
		}
	}
}

func TestShardPartitionIsCompleteAndDisjoint(t *testing.T) {
	base := map[string][]byte{"src/a.c": []byte(sampleC), "src/z.c": []byte(sampleC)}
	g := NewPermute(base)
	hash := "deadbeef"
	all := g.all(hash)
	if len(all) == 0 {
		t.Fatal("empty candidate list")
	}

	positions := make(map[string]int, len(all))
	for i, c := range all {
		if _, dup := positions[c.Name]; dup {
			t.Fatalf("duplicate candidate name %q", c.Name)
		}
		positions[c.Name] = i
	}

	const n = 7
	seen := make(map[string]bool, len(all))
	for shard := 0; shard < n; shard++ {
		got, err := g.Generate(hash, shard, n)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range got {
			if seen[c.Name] {
				t.Fatalf("candidate %q appeared in more than one shard", c.Name)
			}
			seen[c.Name] = true
			pos, ok := positions[c.Name]
			if !ok {
				t.Fatalf("shard %d produced unknown candidate %q", shard, c.Name)
			}
			if pos%n != shard {
				t.Fatalf("candidate %q at position %d landed in shard %d, want %d", c.Name, pos, shard, pos%n)
			}
		}
	}
	if len(seen) != len(all) {
		t.Fatalf("shards covered %d of %d candidates", len(seen), len(all))
	}
}

func TestCandidateNamesIgnoreSharding(t *testing.T) {
	g := NewPermute(map[string][]byte{"a.c": []byte(sampleC)})
	one, err := g.Generate("h", 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	all := g.all("h")
	if len(one) != len(all) {
		t.Fatalf("shardCount=1 produced %d, all produced %d", len(one), len(all))
	}
	for i := range one {
		if one[i].Name != all[i].Name {
			t.Fatalf("name changed with sharding: %q vs %q", one[i].Name, all[i].Name)
		}
	}
}

func TestRewritesAreMeaningPreserving(t *testing.T) {
	cases := []struct {
		op   string
		src  string
		want string
	}{
		{"reorder-decls",
			"int f(void) {\n    int a = 1;\n    int b = 2;\n    return a + b;\n}\n",
			"int f(void) {\n    int b = 2;\n    int a = 1;\n    return a + b;\n}\n"},
		{"swap-commutative",
			"int f(void) {\n    return a + b;\n}\n",
			"int f(void) {\n    return b + a;\n}\n"},
		{"swap-commutative",
			"int f(void) {\n    x = a * b;\n}\n",
			"int f(void) {\n    x = b * a;\n}\n"},
		{"inc-form",
			"int f(void) {\n    i++;\n}\n",
			"int f(void) {\n    i += 1;\n}\n"},
		{"inc-form",
			"int f(void) {\n    j += 1;\n}\n",
			"int f(void) {\n    j++;\n}\n"},
		{"mirror-cmp",
			"int f(void) {\n    if (a < b) {\n        return 0;\n    }\n}\n",
			"int f(void) {\n    if (b > a) {\n        return 0;\n    }\n}\n"},
		{"mirror-cmp",
			"int f(void) {\n    if (a == b) {\n        return 0;\n    }\n}\n",
			"int f(void) {\n    if (b == a) {\n        return 0;\n    }\n}\n"},
		{"swap-stmts",
			"int f(void) {\n    a = 1;\n    b = 2;\n}\n",
			"int f(void) {\n    b = 2;\n    a = 1;\n}\n"},
		{"compound",
			"int f(void) {\n    x = x + 3;\n}\n",
			"int f(void) {\n    x += 3;\n}\n"},
		{"hoist-temp",
			"int f(void) {\n    int t = a + b;\n    return t;\n}\n",
			"int f(void) {\n    int t;\n    t = a + b;\n    return t;\n}\n"},
	}
	for _, tc := range cases {
		t.Run(tc.op+"/"+strings.ReplaceAll(tc.want, "\n", "|"), func(t *testing.T) {
			cs := allFor(t, map[string][]byte{"f.c": []byte(tc.src)}, "h")
			got := onlyFile(t, candidateForOp(t, cs, tc.op))
			if got != tc.want {
				t.Fatalf("rewrite %s produced:\n%s\nwant:\n%s", tc.op, got, tc.want)
			}
		})
	}
}

func TestRewritesRefuseUnsoundSwaps(t *testing.T) {
	cases := []struct {
		name string
		src  string
		op   string
		bad  string
	}{
		{
			name: "decl initialiser reads previous decl",
			src:  "int f(void) {\n    int a = 1;\n    int b = a;\n    return b;\n}\n",
			op:   "reorder-decls",
			bad:  "int b = a;\n    int a = 1;",
		},
		{
			name: "second statement reads first statement's write",
			src:  "int f(void) {\n    x = 1;\n    y = x;\n    return y;\n}\n",
			op:   "swap-stmts",
			bad:  "y = x;\n    x = 1;",
		},
		{
			name: "two calls cannot be reordered",
			src:  "int f(void) {\n    a = g();\n    b = h();\n    return a + b;\n}\n",
			op:   "swap-stmts",
			bad:  "b = h();\n    a = g();",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cs := allFor(t, map[string][]byte{"f.c": []byte(tc.src)}, "h")
			for _, c := range cs {
				for _, data := range c.Files {
					if strings.Contains(string(data), tc.bad) {
						t.Fatalf("%s produced an unsound swap:\n%s", tc.op, string(data))
					}
				}
			}
		})
	}
}

func TestGeneratedCandidatesNeverContainForbiddenTokens(t *testing.T) {
	base := map[string][]byte{
		"src/clean.c": []byte(sampleC),
		"src/unsafe.c": []byte("void asm_stub(void) {\n" +
			"    __asm(\"nop\");\n" +
			"    _emit(0);\n" +
			"    .byte 0x00;\n" +
			"    naked __based(p);\n" +
			"}\n"),
	}
	g := NewPermute(base)
	count := 0
	for shard := 0; shard < 5; shard++ {
		cs, err := g.Generate("h", shard, 5)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range cs {
			count++
			for path, data := range c.Files {
				if path == "src/unsafe.c" {
					t.Fatalf("candidate %q rewrote forbidden file %s", c.Name, path)
				}
				if tok := ContainsForbidden(data); tok != "" {
					t.Fatalf("candidate %q file %s contains forbidden token %q", c.Name, path, tok)
				}
			}
		}
	}
	if count == 0 {
		t.Fatal("no candidates produced from the clean file")
	}
}

func TestContainsForbiddenDetectsAllTokens(t *testing.T) {
	for _, tok := range ForbiddenTokens {
		if got := ContainsForbidden([]byte("x " + tok + " y")); got != tok {
			t.Fatalf("ContainsForbidden(%q) = %q, want %q", tok, got, tok)
		}
	}
	if got := ContainsForbidden([]byte("int a = b + c;")); got != "" {
		t.Fatalf("clean source flagged with %q", got)
	}
}

func TestCandidatesOnlyTouchSuppliedFiles(t *testing.T) {
	base := map[string][]byte{"a.c": []byte(sampleC), "b.c": []byte(sampleC)}
	for _, c := range allFor(t, base, "h") {
		if len(c.Files) != 1 {
			t.Fatalf("candidate %q has %d files", c.Name, len(c.Files))
		}
		for path := range c.Files {
			if _, ok := base[path]; !ok {
				t.Fatalf("candidate %q invented file %q", c.Name, path)
			}
		}
	}
}

func TestGenerateDoesNotMutateBase(t *testing.T) {
	base := map[string][]byte{"a.c": []byte(sampleC), "b.c": []byte(sampleC)}
	original := make(map[string]string, len(base))
	for k, v := range base {
		original[k] = string(v)
	}
	g := NewPermute(base)
	g.all("h")
	if _, err := g.Generate("h", 0, 2); err != nil {
		t.Fatal(err)
	}
	for k, v := range base {
		if string(v) != original[k] {
			t.Fatalf("base file %q was mutated", k)
		}
	}
}

func TestEmptyBaseProducesNoCandidates(t *testing.T) {
	g := NewPermute(nil)
	if got := g.all("h"); len(got) != 0 {
		t.Fatalf("empty base produced %d candidates", len(got))
	}
	cs, err := g.Generate("h", 0, 4)
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 0 {
		t.Fatalf("empty base produced %d sharded candidates", len(cs))
	}
	if _, err := g.Generate("h", 0, 0); err == nil {
		t.Fatal("empty base with bad shard count did not error")
	}
}

func TestDifferentBaseHashChangesNames(t *testing.T) {
	base := map[string][]byte{"a.c": []byte(sampleC)}
	a := allFor(t, base, "hash-one")
	b := allFor(t, base, "hash-two")
	if len(a) == 0 || len(a) != len(b) {
		t.Fatalf("candidate counts %d and %d", len(a), len(b))
	}
	for i := range a {
		if a[i].Name == b[i].Name {
			t.Fatalf("base hash did not affect candidate name: %q", a[i].Name)
		}
	}
}
