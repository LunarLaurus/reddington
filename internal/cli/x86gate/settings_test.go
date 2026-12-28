package x86gate

import (
	"bytes"
	"flag"
	"io"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/settings"
)

// gateVariables are every variable a gate input could once have been read from; none may reach the gate.
var gateVariables = map[string]string{
	"REDDINGTON_TOOLCHAIN_DIR":              "/t/cc",
	"REDDINGTON_TARGET":                     "/t/prog.exe",
	"REDDINGTON_SYMBOLS_FILE":               "/t/syms.toml",
	"REDDINGTON_FUNCTIONS_FILE":             "/t/functions.toml",
	"REDDINGTON_X86GATE_COMPILER_PROGRAM":   "/opt/cc",
	"REDDINGTON_X86GATE_RUNNER":             "wine",
	"REDDINGTON_X86GATE_COMPILER":           "msvc-7.1",
	"REDDINGTON_X86GATE_OBJ_FORMAT":         "coff",
	"REDDINGTON_X86GATE_FLAGS_FROM_HEADER":  "true",
	"REDDINGTON_X86GATE_SYMBOLS_FROM_NAMES": "true",
	"REDDINGTON_X86GATE_MAX_MASKED":         "99",
	"REDDINGTON_X86GATE_STRICT_PATHS":       "false",
	"REDDINGTON_X86GATE_FUNCTIONS_SHA256":   "abc",
}

func TestNoGateInputComesFromTheEnvironment(t *testing.T) {
	for name, value := range gateVariables {
		t.Setenv(name, value)
	}
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	c := addCommon(fs)
	if err := c.set.Parse(nil); err != nil {
		t.Fatal(err)
	}
	if *c.target != "" || *c.compilerDir != "" || *c.symbolsFile != "" || *c.functions != ".reddington/functions.toml" ||
		*c.compilerProgram != "" || *c.runnerMode != "native" || *c.compiler != "" || *c.objFormat != "" ||
		*c.fromHeader || *c.fromNames || *c.maxMasked != 0 || *c.functionsSHA != "" {
		t.Fatal("a setting that selects what the gate compares or compiles came from the environment")
	}
}

func TestACompilerDirectoryFromTheEnvironmentDoesNotSatisfyTheGate(t *testing.T) {
	t.Setenv("REDDINGTON_TOOLCHAIN_DIR", "/t/cc")
	for _, mode := range [][]string{{}, {"regress"}, {"stitch"}, {"rounds"}} {
		var out, errOut bytes.Buffer
		args := append(append([]string{}, mode...), "--target", "prog.exe")
		code := run(args, &out, &errOut, gate.ExecRunner{})
		if code != 3 || !strings.Contains(errOut.String(), "--compiler-dir is required") {
			t.Errorf("%v: exit %d, stderr %q: the compiler directory must come from the command line", mode, code, errOut.String())
		}
	}
}

func TestJobsComeFromTheEnvironment(t *testing.T) {
	t.Setenv("REDDINGTON_X86GATE_JOBS", "3")
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	c := addCommon(fs)
	jobs := c.set.Int(settings.X86Jobs)
	if err := c.set.Parse(nil); err != nil || *jobs != 3 {
		t.Fatalf("jobs %d, %v", *jobs, err)
	}
}
