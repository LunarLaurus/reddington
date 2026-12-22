package shard

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestShardIndexes(t *testing.T) {
	cases := []struct {
		name    string
		n       int
		index   int
		total   int
		want    []int
		wantErr bool
	}{
		{"three ways zero", 10, 0, 3, []int{0, 3, 6, 9}, false},
		{"three ways one", 10, 1, 3, []int{1, 4, 7}, false},
		{"three ways two", 10, 2, 3, []int{2, 5, 8}, false},
		{"single shard", 4, 0, 1, []int{0, 1, 2, 3}, false},
		{"empty input", 0, 0, 4, []int{}, false},
		{"negative n", -1, 0, 2, nil, true},
		{"zero total", 10, 0, 0, nil, true},
		{"negative total", 10, 0, -2, nil, true},
		{"negative index", 10, -1, 3, nil, true},
		{"index equals total", 10, 3, 3, nil, true},
		{"index above total", 10, 4, 3, nil, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ShardIndexes(tc.n, tc.index, tc.total)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ShardIndexes(%d,%d,%d) succeeded, want error", tc.n, tc.index, tc.total)
				}
				return
			}
			if err != nil {
				t.Fatalf("ShardIndexes(%d,%d,%d): %v", tc.n, tc.index, tc.total, err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestShardIndexesPartitionIsCompleteAndDisjoint(t *testing.T) {
	const n = 100
	for total := 1; total <= 16; total++ {
		seen := make(map[int]int, n)
		for index := 0; index < total; index++ {
			positions, err := ShardIndexes(n, index, total)
			if err != nil {
				t.Fatalf("total=%d index=%d: %v", total, index, err)
			}
			for _, pos := range positions {
				if pos < 0 || pos >= n {
					t.Fatalf("total=%d index=%d: position %d out of range", total, index, pos)
				}
				if pos%total != index {
					t.Fatalf("total=%d index=%d: position %d has remainder %d", total, index, pos, pos%total)
				}
				if other, dup := seen[pos]; dup {
					t.Fatalf("total=%d: position %d in shards %d and %d", total, pos, other, index)
				}
				seen[pos] = index
			}
		}
		if len(seen) != n {
			t.Fatalf("total=%d: partition covers %d of %d positions", total, len(seen), n)
		}
	}
}

func TestJobKeyStableAndSensitive(t *testing.T) {
	base := JobKey("body-harvest", "abc123", "permute", "salty", 7)
	if len(base) != 64 {
		t.Fatalf("JobKey length = %d, want 64 hex characters", len(base))
	}
	if _, err := hex.DecodeString(base); err != nil {
		t.Fatalf("JobKey is not hex: %q", base)
	}
	for i := 0; i < 100; i++ {
		if got := JobKey("body-harvest", "abc123", "permute", "salty", 7); got != base {
			t.Fatalf("JobKey drifted: %q vs %q", got, base)
		}
	}
	variants := map[string]string{
		"project":   JobKey("other-project", "abc123", "permute", "salty", 7),
		"config":    JobKey("body-harvest", "def456", "permute", "salty", 7),
		"generator": JobKey("body-harvest", "abc123", "solve:regs", "salty", 7),
		"salt":      JobKey("body-harvest", "abc123", "permute", "pepper", 7),
		"shard":     JobKey("body-harvest", "abc123", "permute", "salty", 8),
	}
	for name, got := range variants {
		if got == base {
			t.Fatalf("JobKey did not change with %s", name)
		}
	}
	// Length-prefixed fields must not allow an ambiguous repartition.
	if JobKey("ab", "c", "permute", "salty", 7) == JobKey("a", "bc", "permute", "salty", 7) {
		t.Fatal("JobKey fields are not domain-separated")
	}
}

func candidateFixtures() (string, string, map[string][]byte, map[string][]byte) {
	return "salty", "solve:regs",
		map[string][]byte{"src/a.c": []byte("int a;\n"), "src/b.c": []byte("int b;\n")},
		map[string][]byte{"src/a.c": []byte("int a = 1;\n"), "src/new.c": []byte("int n;\n")}
}

func TestCandidateKeyGolden(t *testing.T) {
	salt, fn, base, candidate := candidateFixtures()
	got := CandidateKey(salt, fn, base, candidate)
	want, err := os.ReadFile(filepath.Join("testdata", "candidate_key.golden"))
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	if got != strings.TrimSpace(string(want)) {
		t.Fatalf("candidate key drift\n got: %s\nwant: %s", got, strings.TrimSpace(string(want)))
	}
}

func TestCandidateKeySensitivityAndOrderInvariance(t *testing.T) {
	salt, fn, base, candidate := candidateFixtures()
	want := CandidateKey(salt, fn, base, candidate)

	reordered := make(map[string][]byte)
	for _, p := range []string{"src/b.c", "src/a.c"} {
		reordered[p] = base[p]
	}
	if got := CandidateKey(salt, fn, reordered, candidate); got != want {
		t.Fatal("CandidateKey depends on map insertion order")
	}

	changedBase := map[string][]byte{"src/a.c": []byte("int a;\n"), "src/b.c": []byte("int c;\n")}
	changedCandidate := map[string][]byte{"src/a.c": []byte("int a = 2;\n"), "src/new.c": candidate["src/new.c"]}
	renamedCandidate := map[string][]byte{"src/aa.c": candidate["src/a.c"], "src/new.c": candidate["src/new.c"]}
	cases := map[string]string{
		"salt":           CandidateKey("pepper", fn, base, candidate),
		"function":       CandidateKey(salt, "permute", base, candidate),
		"base content":   CandidateKey(salt, fn, changedBase, candidate),
		"base path":      CandidateKey(salt, fn, map[string][]byte{"src/z.c": base["src/a.c"]}, candidate),
		"candidate":      CandidateKey(salt, fn, base, changedCandidate),
		"candidate path": CandidateKey(salt, fn, base, renamedCandidate),
		"extra file":     CandidateKey(salt, fn, base, map[string][]byte{"src/a.c": candidate["src/a.c"], "src/new.c": candidate["src/new.c"], "src/x.c": []byte("x")}),
		"swapped sets":   CandidateKey(salt, fn, candidate, base),
	}
	for name, got := range cases {
		if got == want {
			t.Fatalf("CandidateKey did not change with %s", name)
		}
	}
	if !bytes.Equal([]byte(want), []byte(CandidateKey(salt, fn, base, candidate))) {
		t.Fatal("CandidateKey is not reproducible")
	}
}
