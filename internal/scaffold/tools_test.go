package scaffold

import (
	"bytes"
	"testing"

	"reddington/internal/cli/tools"
)

// toolIn runs a "reddington tools" command in dir, as a scaffolded workflow or hook does, and returns what it prints on
// standard output, what it prints on standard error and its exit status.
func toolIn(t *testing.T, dir string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	t.Chdir(dir)
	var out, errs bytes.Buffer
	code = tools.Main(args, &out, &errs)
	return out.String(), errs.String(), code
}
