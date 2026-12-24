package verify

import "testing"

// A 16-bit Windows project keeps its import library (LIBW.LIB) in the compiler folder, whose SHA-256 the config pins, so the
// pinned command names it through {compiler_dir}.
func TestExpandCommandFillsAPlaceholderInsideAPathOfASixteenBitCommand(t *testing.T) {
	got, err := ExpandCommand(
		"reddington-x86gate --target {target} --function {function} --functions {functions} --compiler msc-7.0 "+
			"--compiler-dir {compiler_dir} --symbols {symbols} --import-lib {compiler_dir}/lib/LIBW.LIB --flags-from-header",
		map[string]string{
			"target": "/data/target/G.EXE", "function": "InitApplicationStuff", "functions": "/data/open.toml",
			"compiler_dir": "/data/compiler", "symbols": "/data/G.SYM",
		})
	if err != nil {
		t.Fatal(err)
	}
	want := "reddington-x86gate --target /data/target/G.EXE --function InitApplicationStuff --functions /data/open.toml " +
		"--compiler msc-7.0 --compiler-dir /data/compiler --symbols /data/G.SYM --import-lib /data/compiler/lib/LIBW.LIB " +
		"--flags-from-header"
	if got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}
