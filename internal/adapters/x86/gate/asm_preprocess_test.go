package gate

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// echoingAssembler answers a preprocessing run the way an assembler does, with the name of the file it was given, and
// records that it was asked.
type echoingAssembler struct {
	stubRunner
	preprocessed bool
}

// RunEnv is how a recompiled program is run.
func (r *echoingAssembler) RunEnv(ctx context.Context, name string, args, _ []string) ([]byte, error) {
	return r.Run(ctx, name, args)
}

func (r *echoingAssembler) Run(ctx context.Context, name string, args []string) ([]byte, error) {
	if slices.Contains(args, "/E") {
		r.preprocessed = true
		return []byte(" Assembling: f.asm\r\n"), nil
	}
	// The assembler is given "source,object;", with backslashes in the paths.
	for _, a := range args {
		if _, obj, ok := strings.Cut(strings.TrimSuffix(a, ";"), ","); ok {
			return nil, os.WriteFile(filepath.FromSlash(strings.ReplaceAll(obj, `\`, "/")), r.object, 0o600)
		}
	}
	return r.stubRunner.Run(ctx, name, args)
}

// An assembler has no preprocessor: what it says about its source file is no source text, and holds the file's extension.
func TestAHandWrittenAssemblySourceIsNotPreprocessed(t *testing.T) {
	p := asSource(t, handWrittenBody, true, false)
	p.cfg.Compiler = "masm-5.nt"
	p.cfg.Function.Flags = "/Ml"
	if err := os.MkdirAll(filepath.Join(p.cfg.CompilerDir, "toolset"), 0o750); err != nil {
		t.Fatal(err)
	}
	run := &echoingAssembler{stubRunner: stubRunner{object: omfWith(body)}}
	if _, err := Compile(t.Context(), p.cfg, run); err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if run.preprocessed {
		t.Error("the assembler was run to preprocess its source")
	}
}

// Only the assembler families are left out: every C and C++ family keeps the check on its preprocessed text.
func TestEveryCompilerFamilyIsPreprocessedAndNoAssemblerIs(t *testing.T) {
	assemblers := []string{"masm16", "masm386", "ml16"}
	for name, fam := range families {
		_, preprocessed := preprocessorOf(fam)
		if preprocessed == slices.Contains(assemblers, name) {
			t.Errorf("%s: preprocessed = %v", name, preprocessed)
		}
	}
}
