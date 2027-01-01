package gate

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"

	"reddington/internal/adapters/x86/object"
)

// DefaultBatch is how many compiles of a wine run share one start of wine and its command interpreter, the larger part
// of the time of a small compile.
const DefaultBatch = 16

// batchSessions counts the batches run since the program started, and batchObjects the objects they gave.
var batchSessions, batchObjects atomic.Int64

// Batches is the number of batches run and the number of functions whose object came from one. A command reports them,
// so that a run says how it was compiled.
func Batches() (sessions, objects int64) { return batchSessions.Load(), batchObjects.Load() }

// batchSize is how many functions of a list share one batch: more than one only where a compile starts wine.
func batchSize(base Config) int {
	if base.Batch < 2 || base.Runner != "wine" || isNE(base.Target) {
		return 1
	}
	return base.Batch
}

// prebuild compiles the functions of part in one batch file, each with its own command line, TMP and object, as alone.
// It only ever gives an object a single compile would give: a function that fails a check, whose compiler does not exit
// with 0, or whose object is not usable has nil, and Check then compiles it alone and reports what it finds.
func prebuild(ctx context.Context, base Config, part []Function, run Runner) []*object.Object {
	objs := make([]*object.Object, len(part))
	dir, remove, err := makeScratch("")
	if err != nil {
		return objs
	}
	defer remove()

	jobs := make([]*job, len(part))
	var first *job
	var b strings.Builder
	b.WriteString("@echo off\r\n")
	for i, fn := range part {
		cfg := base
		if cfg.Function, err = resolveOpenSize(fn); err != nil {
			continue
		}
		j, err := prepare(cfg, run)
		if err != nil {
			continue
		}
		defer j.remove()
		// A recompiled compiler works in a directory of its own, which cannot share a batch. The originals' run
		// directories all hold the same tree, so the batch runs in the first one's.
		if j.prog.Recompiled {
			continue
		}
		sets, line, err := batchCompile(j.tmp, j.args)
		if err != nil {
			continue
		}
		status, err := batchWord(WinePath(filepath.Join(j.dir, batchStatus)), false)
		if err != nil {
			continue
		}
		// The redirection is written first: "echo 0>file" would redirect the stream 0 and write nothing of the status.
		more, err := batchThen([]*expansion{j.expansion})
		if err != nil {
			continue
		}
		fmt.Fprintf(&b, "%s%s\r\n>%s echo %%ERRORLEVEL%%\r\n", sets, line, status)
		if more != "" {
			expanded, err := batchWord(WinePath(filepath.Join(j.dir, batchExpandStatus)), false)
			if err != nil {
				continue
			}
			fmt.Fprintf(&b, "%s>%s echo %%ERRORLEVEL%%\r\n", more, expanded)
		}
		jobs[i] = j
		if first == nil {
			first = j
		}
	}
	if first == nil {
		return objs
	}
	b.WriteString("exit /b 0\r\n")
	file := filepath.Join(dir, scratchBatch)
	if file, err = filepath.Abs(file); err != nil {
		return objs
	}
	if err := os.WriteFile(file, []byte(b.String()), 0o600); err != nil {
		return objs
	}
	batchSessions.Add(1)
	// The error is not looked at: each compile wrote its own status, and one without a status of 0 is compiled again.
	_, _ = runCommand(ctx, run, first.iso, "wine", []string{WinePath(file)}, first.env)
	for i, j := range jobs {
		if j == nil {
			continue
		}
		status, err := readRegular(filepath.Join(j.dir, batchStatus))
		if err != nil || strings.TrimSpace(string(status)) != "0" {
			continue
		}
		if j.expansion != nil {
			status, err = readRegular(filepath.Join(j.dir, batchExpandStatus))
			if err != nil || strings.TrimSpace(string(status)) != "0" {
				continue
			}
		}
		if obj, err := j.object(nil); err == nil {
			objs[i] = obj
			batchObjects.Add(1)
		}
	}
	return objs
}

// batchStatus is the file, in a compile's scratch directory, that a batch writes the compiler's exit code into.
const batchStatus = scratchPrefix + "status"

// batchExpandStatus is the same for the preprocessor's exit code.
const batchExpandStatus = scratchPrefix + "ppstatus"
