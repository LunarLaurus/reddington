package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"reddington/internal/adapters/x86/gate"
)

func runStitch(args []string, stdout, stderr io.Writer, runner gate.Runner) int {
	fs := flag.NewFlagSet("reddington-x86gate stitch", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	c := addCommon(fs)
	out := fs.String("out", "", "path of the stitched image to write")
	reportFile := fs.String("report", "", "also write the report to this file")
	fromZero := fs.Bool("from-zero", false, "start from an image whose function ranges are zero-filled")
	if err := parse(fs, args, c, namedFlag{"--out", out}); err != nil {
		return usageError(stderr, err.Error())
	}
	if sameFile(*out, *c.target) {
		return usageError(stderr, fmt.Sprintf("--out %s and --target %s are the same file; the original is never overwritten", *out, *c.target))
	}
	cfg, list, err := c.load(stderr)
	if err != nil {
		return usageError(stderr, err.Error())
	}
	original, err := os.ReadFile(*c.target)
	if err != nil {
		return usageError(stderr, "read target: "+err.Error())
	}
	rep, err := gate.Stitch(context.Background(), cfg, list, original, gate.StitchOptions{FromZero: *fromZero}, runner)
	if err != nil {
		return usageError(stderr, err.Error())
	}
	if err := os.WriteFile(*out, rep.Image, 0o600); err != nil { //nolint:gosec // G703: --out is the verifier's own argument; it is checked not to be the target
		return usageError(stderr, "write the stitched image: "+err.Error())
	}
	text := stitchText(rep)
	if *reportFile != "" {
		if err := os.WriteFile(*reportFile, []byte(text), 0o600); err != nil {
			return usageError(stderr, "write the report: "+err.Error())
		}
	}
	_, _ = fmt.Fprint(stdout, text)
	return stitchExit(rep)
}

// stitchText is the report: one line per function, the counts, and the proof line. It holds names, addresses, sizes,
// reasons and counts, never target bytes.
func stitchText(rep *gate.StitchReport) string {
	var b strings.Builder
	for _, e := range rep.Entries {
		word := strings.ToUpper(string(e.Status))
		line := fmt.Sprintf("%s 0x%08x %d %s", e.Function.Name, e.Function.Address, e.Function.Size, word)
		if e.Reason != "" {
			line += " " + oneLine(e.Reason)
		}
		b.WriteString(line + "\n")
	}
	fmt.Fprintf(&b, "functions stitched: %d\n", rep.Stitched)
	fmt.Fprintf(&b, "bytes stitched: %d\n", rep.BytesStitched)
	fmt.Fprintf(&b, "functions skipped: %d\n", rep.Skipped)
	fmt.Fprintf(&b, "functions refused: %d\n", rep.Refused)
	answer := "no"
	if rep.Equal {
		answer = "yes"
	}
	fmt.Fprintf(&b, "stitched image equals the original: %s, %d differing bytes\n", answer, rep.Differing)
	return b.String()
}

// stitchExit is 3 when a function could not be placed, else 2 when a compile failed or a source was refused, else 1 when
// a function differs or the image does not equal the original, else 0. A skipped function is not an error.
func stitchExit(rep *gate.StitchReport) int {
	code := 0
	for _, e := range rep.Entries {
		if e.Status != gate.StatusRefused {
			continue
		}
		var compileErr *gate.CompileError
		var refused *gate.RefusedError
		switch {
		case e.Err == nil && e.Different:
			code = max(code, 1)
		case errors.As(e.Err, &compileErr), errors.As(e.Err, &refused):
			code = max(code, 2)
		default:
			code = max(code, 3)
		}
	}
	if !rep.Equal {
		code = max(code, 1)
	}
	return code
}

// sameFile reports whether two paths name the same file, whether or not either exists yet.
func sameFile(a, b string) bool {
	if ia, err := os.Stat(a); err == nil {
		if ib, err := os.Stat(b); err == nil && os.SameFile(ia, ib) {
			return true
		}
	}
	absA, errA := filepath.Abs(a)
	absB, errB := filepath.Abs(b)
	if errA != nil || errB != nil {
		return false
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(absA, absB)
	}
	return absA == absB
}
