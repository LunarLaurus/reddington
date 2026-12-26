package permute

import (
	"strings"
	"testing"

	"reddington/internal/engine"
)

type solveCase struct {
	kind     string
	source   string
	want     string // must appear in at least one candidate
	notWant  string // must appear in none
	wantNone bool   // the correct outcome is zero candidates
}

// Each case names the exact line the profile is supposed to change, so a
// profile that silently aliases another kind (or produces nothing) fails.
var solveCases = []solveCase{
	{
		kind:   "solve:regs",
		source: "int a = 1;\nint b = 2;\n",
		want:   "int b = 2;\nint a = 1;",
	},
	{
		kind:   "solve:regs",
		source: "int f(int x) {\n  x++;\n  return x;\n}\n",
		want:   "x += 1;",
	},
	{
		kind:   "solve:types",
		source: "int f(int a, int b) {\n  int y = a * b;\n  return y;\n}\n",
		want:   "int y = (int)(a * b);",
	},
	{
		kind:   "solve:addr",
		source: "int f(int *a, int i) {\n  int v = a[i];\n  return v;\n}\n",
		want:   "*(a + i)",
	},
	{
		kind:   "solve:rodata",
		source: "static const int A = 1;\nstatic const int B = 2;\n",
		want:   "static const int B = 2;\nstatic const int A = 1;",
	},
	{
		kind:   "solve:literals",
		source: "int m = 0x1f;\n",
		want:   "int m = 31;",
	},
	{
		kind:   "solve:literals",
		source: "int n = 42;\n",
		want:   "int n = 0x2a;",
	},
	{
		kind:   "solve:loops",
		source: "void f(int a, int b) {\n  while (a < b) {\n    a++;\n  }\n}\n",
		want:   "for (; a < b; ) {",
	},
	{
		kind:   "solve:loops",
		source: "void f(int n) {\n  for (int i = 0; i < n; i++) {\n    n = n;\n  }\n}\n",
		want:   "for (int i = 0; i < n; ++i) {",
	},
	{
		kind:   "solve:model",
		source: "int f(struct S *p) {\n  int v = p->field;\n  return v;\n}\n",
		want:   "(*p).field",
	},
	{
		// Array declarations are not index expressions and must never be
		// rewritten into invalid C.
		kind:     "solve:addr",
		source:   "int a[10];\n",
		wantNone: true,
	},
	{
		// String contents and preprocessor lines are out of scope.
		kind:     "solve:literals",
		source:   "#define N 0x10\nchar *s = \"0x10\";\n",
		wantNone: true,
	},
}

func TestSolveProfilesChangeTheirOwnConstruct(t *testing.T) {
	for _, tc := range solveCases {
		t.Run(tc.kind+"/"+tc.want, func(t *testing.T) {
			g, err := NewGenerator(tc.kind, map[string][]byte{"a.c": []byte(tc.source)})
			if err != nil {
				t.Fatalf("NewGenerator(%s): %v", tc.kind, err)
			}
			cs, err := g.Generate("hash-1", 0, 1)
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			if len(cs) == 0 {
				if tc.wantNone {
					return
				}
				t.Fatalf("%s produced no candidates for %q", tc.kind, tc.source)
			}
			if tc.wantNone {
				t.Fatalf("%s produced %d candidates for a case that must be refused", tc.kind, len(cs))
			}
			var sources []string
			for _, c := range cs {
				if c.Kind != tc.kind {
					t.Fatalf("candidate Kind = %q, want %q", c.Kind, tc.kind)
				}
				if !strings.HasPrefix(c.Name, tc.kind+"-") {
					t.Fatalf("candidate Name = %q, want %s- prefix", c.Name, tc.kind)
				}
				if len(c.Files) != 1 || c.Files["a.c"] == nil {
					t.Fatalf("candidate %q has unexpected files", c.Name)
				}
				sources = append(sources, string(c.Files["a.c"]))
			}
			if tc.want != "" && !anyContains(sources, tc.want) {
				t.Fatalf("%s candidates do not contain %q:\n%s", tc.kind, tc.want, strings.Join(sources, "\n---\n"))
			}
			if tc.notWant != "" && anyContains(sources, tc.notWant) {
				t.Fatalf("%s produced forbidden rewrite %q", tc.kind, tc.notWant)
			}
		})
	}
}

func anyContains(haystack []string, needle string) bool {
	for _, h := range haystack {
		if strings.Contains(h, needle) {
			return true
		}
	}
	return false
}

func TestSolveKindsAreExactlyTheImplementedProfiles(t *testing.T) {
	if len(SolveKinds) != len(solveProfiles) {
		t.Fatalf("SolveKinds has %d entries, profiles have %d", len(SolveKinds), len(solveProfiles))
	}
	for _, kind := range SolveKinds {
		if _, ok := solveProfiles[kind]; !ok {
			t.Fatalf("SolveKinds lists %q without a profile", kind)
		}
	}
}

func TestNewGeneratorRejectsUnsoundOrRedundantKinds(t *testing.T) {
	for _, kind := range []string{"solve:pool", "solve:auto", "mine-diffs", "nm-sweep", "solve:quantum"} {
		t.Run(kind, func(t *testing.T) {
			if _, err := NewGenerator(kind, map[string][]byte{"a.c": []byte("int a;\n")}); err == nil {
				t.Fatalf("NewGenerator accepted %q", kind)
			}
		})
	}
}

// solveRichC contains one construct per implemented solve axis so shard and
// determinism tests exercise a non-empty candidate list for every profile.
const solveRichC = `static const int A = 1;
static const int B = 2;
static int pick(int a, int b) {
  return a;
}
int f(int *a, int i, int n, struct S *p) {
  int y = a[i];
  int m = 0x1f;
  m = pick(m, n);
  y = y + m;
  while (y < n) {
    y++;
  }
  for (i = 0; i < n; i++) {
    y = y;
  }
  return p->field + y;
}
`

func TestSolveGeneratorsAreDeterministic(t *testing.T) {
	base := map[string][]byte{"a.c": []byte(solveRichC), "b.c": []byte(solveRichC)}
	for _, kind := range SolveKinds {
		t.Run(kind, func(t *testing.T) {
			g, err := NewGenerator(kind, base)
			if err != nil {
				t.Fatal(err)
			}
			a, err := g.Generate("hash-1", 2, 5)
			if err != nil {
				t.Fatal(err)
			}
			b, err := g.Generate("hash-1", 2, 5)
			if err != nil {
				t.Fatal(err)
			}
			if len(a) != len(b) {
				t.Fatalf("candidate count differs: %d vs %d", len(a), len(b))
			}
			for i := range a {
				if a[i].Name != b[i].Name {
					t.Fatalf("candidate %d name differs", i)
				}
			}
		})
	}
}

// TestSolveShardPartitionIsExact proves the shard contract for every profile:
// every candidate appears in exactly one shard and the union is the full list.
func TestSolveShardPartitionIsExact(t *testing.T) {
	base := map[string][]byte{"a.c": []byte(solveRichC), "b.c": []byte(solveRichC)}
	for _, kind := range SolveKinds {
		t.Run(kind, func(t *testing.T) {
			g, err := NewGenerator(kind, base)
			if err != nil {
				t.Fatal(err)
			}
			all := g.all("hash-1")
			if len(all) == 0 {
				t.Fatal("empty candidate list")
			}
			const shards = 4
			seen := make(map[string]int, len(all))
			for shard := 0; shard < shards; shard++ {
				cs, err := g.Generate("hash-1", shard, shards)
				if err != nil {
					t.Fatalf("shard %d: %v", shard, err)
				}
				for _, c := range cs {
					seen[c.Name]++
				}
			}
			if len(seen) != len(all) {
				t.Fatalf("shards cover %d candidates, want %d", len(seen), len(all))
			}
			for _, c := range all {
				if seen[c.Name] != 1 {
					t.Fatalf("candidate %q appeared %d times", c.Name, seen[c.Name])
				}
			}
		})
	}
}

func TestSolveGeneratorsNeverRewriteForbiddenFiles(t *testing.T) {
	base := map[string][]byte{"a.c": []byte("int _emit(int a) { return a; }\n")}
	for _, kind := range SolveKinds {
		g, err := NewGenerator(kind, base)
		if err != nil {
			t.Fatal(err)
		}
		cs, err := g.Generate("hash-1", 0, 1)
		if err != nil {
			t.Fatal(err)
		}
		if len(cs) != 0 {
			t.Fatalf("%s rewrote a file with forbidden tokens", kind)
		}
	}
}

var _ = engine.Candidate{}
