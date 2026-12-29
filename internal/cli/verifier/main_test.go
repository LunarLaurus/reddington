package verifier

import (
	"context"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/prgate"
)

func TestArguments(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state.json")
	cases := []struct {
		args []string
		code int
		want string
	}{
		{[]string{"--help"}, 0, ""},
		{nil, 2, "usage"},
		{[]string{"merge"}, 2, "usage"},
		{[]string{"poll"}, 2, "--token-file"},
		{[]string{"check"}, 2, "--head"},
		{[]string{"block", "--state", state}, 2, "one login"},
		{[]string{"block", "--state", state, "Someone"}, 0, ""},
	}
	for _, c := range cases {
		var errOut strings.Builder
		code := run(context.Background(), c.args, func(string) string { return "" }, io.Discard, &errOut)
		if code != c.code || !strings.Contains(errOut.String(), c.want) {
			t.Errorf("%v: exit %d, stderr %q", c.args, code, errOut.String())
		}
	}
	saved, err := prgate.LoadState(state)
	if err != nil {
		t.Fatal(err)
	}
	if !saved.Author("someone").Blocked {
		t.Error("the block was not saved")
	}
}

// TestEnvironmentNeverMakesARunReal: posting is opted into on the command line only.
func TestEnvironmentNeverMakesARunReal(t *testing.T) {
	var errOut strings.Builder
	code := run(context.Background(), []string{"poll"}, func(string) string { return "true" }, io.Discard, &errOut)
	if code == 0 {
		t.Errorf("exit 0: %s", errOut.String())
	}
}
