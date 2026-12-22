package protocol

import (
	"bytes"
	"math"
	"os"
	"path/filepath"
	"testing"
)

func TestCanonicalJSONGolden(t *testing.T) {
	m := Manifest{
		ProjectID:         "body-harvest",
		ConfigHash:        "abc123",
		Repo:              "jaytheham/body-harvest-decompilation",
		BaseCommit:        "deadbeef",
		GeneratorVersions: map[string]string{"solve:regs": "v2", "permute": "v1"},
		ShardCount:        512,
		AssetManifestURL:  ".reddington/assets.json",
		ServerPublicKey:   "c2VydmVy",
	}
	got, err := CanonicalJSON(m)
	if err != nil {
		t.Fatalf("CanonicalJSON: %v", err)
	}
	want, err := os.ReadFile(filepath.Join("testdata", "canonical.golden"))
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	// Git may check the fixture out with CRLF on Windows; canonical JSON is LF.
	want = bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n"))
	if !bytes.Equal(got, want) {
		t.Fatalf("canonical manifest drift\n got: %s\nwant: %s", got, want)
	}
}

func TestCanonicalJSONSortsKeysAndIsCompact(t *testing.T) {
	got, err := CanonicalJSON(map[string]any{
		"z":    1,
		"a":    map[string]any{"b": 2, "a": 3},
		"html": "<&>",
	})
	if err != nil {
		t.Fatalf("CanonicalJSON: %v", err)
	}
	want := `{"a":{"a":3,"b":2},"html":"<&>","z":1}`
	if string(got) != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestCanonicalJSONDeterministicAcrossMapOrders(t *testing.T) {
	first, err := CanonicalJSON(map[string]any{
		"a": 1, "b": 2, "c": map[string]int{"x": 3, "y": 4},
	})
	if err != nil {
		t.Fatalf("CanonicalJSON: %v", err)
	}
	for i := 0; i < 100; i++ {
		got, err := CanonicalJSON(map[string]any{
			"c": map[string]int{"y": 4, "x": 3}, "b": 2, "a": 1,
		})
		if err != nil {
			t.Fatalf("CanonicalJSON iteration %d: %v", i, err)
		}
		if !bytes.Equal(got, first) {
			t.Fatalf("iteration %d produced %q, want %q", i, got, first)
		}
	}
}

func TestCanonicalJSONRejectsUnsupportedValues(t *testing.T) {
	cyclic := map[string]any{}
	cyclic["self"] = cyclic
	cases := []struct {
		name string
		v    any
	}{
		{"func", func() {}},
		{"channel", make(chan int)},
		{"complex", complex(1, 2)},
		{"NaN", math.NaN()},
		{"Inf", math.Inf(1)},
		{"cycle", cyclic},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := CanonicalJSON(tc.v); err == nil {
				t.Fatalf("CanonicalJSON accepted unsupported %s", tc.name)
			}
		})
	}
}
