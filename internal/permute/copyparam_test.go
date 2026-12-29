package permute

import (
	"math/rand"
	"testing"
)

func TestAParameterIsWalkedThroughACopy(t *testing.T) {
	from := parsed(t, "int fn_00401000(char *p) { while (*p) { p++; } return *p; }")
	want := parsed(t, "int fn_00401000(char *p) { char *v0 = p; while (*v0) { v0++; } return *v0; }").String()
	c := &change{f: from.Clone(), r: rand.New(rand.NewSource(1))}
	if !copyParameter(c) {
		t.Fatal("nothing to copy")
	}
	if got := c.f.String(); got != want {
		t.Errorf("made\n%s", got)
	}
}
