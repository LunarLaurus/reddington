package x86gate

import (
	"bytes"
	"os"
	"strconv"
	"strings"
	"testing"
)

// --depth tries every change in place of the random search that --shake belongs to, so the two together are refused,
// with a message that names both; each alone is taken, and a --shake of 0 leaves the random search out as --depth does.
func TestSearchRefusesDepthTogetherWithShake(t *testing.T) {
	args := searchFixture(t)
	for i, tc := range []struct {
		extra []string
		env   string
		code  int
	}{
		{[]string{"--depth", "2", "--shake", "5"}, "", 3},
		{[]string{"--shake", "5", "--depth", "1"}, "", 3},
		{[]string{"--depth", "2", "--shake", "3000"}, "", 3},
		{[]string{"--depth", "2", "--shake", "0"}, "", 0},
		{[]string{"--depth", "2"}, "", 0},
		{[]string{"--shake", "5"}, "", 0},
		// the environment is a source of the shake like the flag
		{[]string{"--depth", "2"}, "5", 3},
		{[]string{"--depth", "2"}, "3000", 3},
		{[]string{"--depth", "2"}, "0", 0},
		{[]string{"--depth", "2", "--shake", "0"}, "5", 0},
		{[]string{}, "5", 0},
	} {
		t.Setenv("REDDINGTON_X86GATE_SHAKE", tc.env)
		var stdout, stderr bytes.Buffer
		out := []string{args[len(args)-1] + strconv.Itoa(i)}
		got := run(append(append(args[:len(args)-1:len(args)-1], out...), tc.extra...), &stdout, &stderr, copyStub{})
		if got != tc.code {
			t.Errorf("%v: exit %d, want %d: %s", tc.extra, got, tc.code, stderr.String())
		}
		if tc.code == 3 && !strings.Contains(stderr.String(), "--depth and --shake exclude each other") {
			t.Errorf("%v: %q", tc.extra, stderr.String())
		}
	}
}

// A search that leaves nothing open still writes faults.csv, with its header and no row, so that a reader of the folder
// finds the file whether or not there was anything to group.
func TestASearchWithNothingOpenWritesAnEmptyFaultTable(t *testing.T) {
	args := searchFixture(t)
	var stdout, stderr bytes.Buffer
	// the first function of two, which the stand-in compiler makes equal
	if c := run(append(args, "--shard", "0/2"), &stdout, &stderr, copyStub{}); c != 0 {
		t.Fatalf("exit %d: %s%s", c, stdout.String(), stderr.String())
	}
	got, err := os.ReadFile("out/faults.csv")
	if err != nil || string(got) != "count,fault,addresses\n" {
		t.Errorf("faults.csv (%v): %q", err, got)
	}
}
