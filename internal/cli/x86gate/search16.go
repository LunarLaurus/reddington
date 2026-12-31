package x86gate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/object"
	"reddington/internal/csrc"
	"reddington/internal/permute"
)

// near16 is one spelling's code against the target's, as the gate's verdict measures it.
type near16 struct{ v gate.Verdict }

func (n near16) Same() bool { return n.v.Same }

// Distance weighs the fields of the gate's distance in their order.
func (n near16) Distance() float64 {
	d := n.v.Distance
	if d == nil {
		return 0
	}
	// What the verdict refuses beside them weighs less than one byte.
	return float64(100*d.Order+20*d.Size+8*d.Slots+4*d.RegsLocal+2*d.RegsEval) + float64(d.Bytes)/10 +
		float64(min(d.Refused(), 99))/1000
}

// Wrong says where the differences are.
func (n near16) Wrong() map[int]float64 { return n.v.Wrong }

// lineAt answers which line of the source the code at an offset comes from, the header above the source left out.
func lineAt(lines []object.Line) func(int) int {
	if len(lines) == 0 {
		return nil
	}
	return func(off int) int {
		// The compiler need not list the lines in the order of the code.
		line, from := 0, -1
		for _, l := range lines {
			if at := int(l.Offset); at <= off && at >= from {
				line, from = l.Line-1, at
			}
		}
		return line
	}
}

// search16 is search for a 16-bit program. Each spelling is one run of the compiler and of the whole gate.
func search16(cfg gate.Config, work []*drafts, extra map[string][]byte, runner gate.Runner, out string, o permute.Options, depth int,
	also []string, part, parts int, stdout, stderr io.Writer) int {
	fail := func(err error) int { return usageError(stderr, "search: "+err.Error()) }
	// A spelling is compiled in the scratch folder, so the headers beside the drafts go there too.
	headers := maps.Clone(extra)
	for _, w := range work {
		found, err := filepath.Glob(filepath.Join(filepath.Dir(w.fn.Source), "*.h"))
		if err != nil {
			return fail(err)
		}
		for _, h := range found {
			raw, err := os.ReadFile(h) //nolint:gosec // G304: a header beside a source the caller lists
			if err != nil {
				return fail(err)
			}
			headers[filepath.Base(h)] = raw
		}
	}
	back, err := enterWork(&cfg, out, "accepted", "nearest")
	if err != nil {
		return fail(err)
	}
	defer back()
	for name, body := range headers {
		if err := os.WriteFile(name, body, 0o600); err != nil {
			return fail(err)
		}
	}
	same, open := 0, 0
	var report strings.Builder
	report.WriteString("address,size,verdict,first,best,tried,flags,file,left\n")
	ranked, err := rank16(cfg, work, runner, also)
	if err != nil {
		return fail(err)
	}
	for i, r := range ranked {
		if i%parts != part {
			continue
		}
		w, files := r.w, r.files
		word, res := "REFUSED", permute.Result{}
		if len(files) > 0 {
			// A 16-bit distance weighs the gate's fields, so the limits of the flags are scaled to it.
			own := o
			own.Batch, own.Furthest, own.Close = 4*runtime.NumCPU(), 100*o.Furthest, 100*o.Close
			if depth > 0 {
				res, err = permute.ByDepth(own, files, compile16(cfg, w.fn, runner), depthBeam, depth)
			} else {
				res, err = permute.Search(own, files, compile16(cfg, w.fn, runner))
			}
			if err != nil {
				return fail(err)
			}
			word = "DIFFERENT"
			if res.Found {
				word = "SAME"
			}
		}
		_, _ = fmt.Fprintf(stdout, "%s %s %d %s; distance %.1f to %.1f, %d spellings %s\n", w.fn.Name, w.fn.AddressText, w.fn.Size,
			word, res.First, res.Best, res.Tried, strings.Join(w.faults, "; "))
		folder, state := "nearest", "OPEN"
		if res.Found {
			same, folder, state = same+1, "accepted", "MATCH"
		} else {
			open++
		}
		file := ""
		if res.Source != "" {
			file = folder + "/" + w.fn.Name + ".c"
		}
		fmt.Fprintf(&report, "0x%08x,%d,%s,%.1f,%.1f,%d,%s,%s,\n", w.fn.Address, w.fn.Size, word, res.First, res.Best, res.Tried,
			csvField(w.fn.Flags), file)
		if err := os.WriteFile(filepath.Join("..", "search.csv"), []byte(report.String()), 0o644); err != nil { //nolint:gosec // G306: a report
			return fail(err)
		}
		if res.Source != "" {
			path := filepath.Join("..", folder, w.fn.Name+".c")
			if err := os.WriteFile(path, []byte(header16(w.fn, state)+res.Source), 0o644); err != nil { //nolint:gosec // G306: a source
				return fail(err)
			}
		}
	}
	_, _ = fmt.Fprintf(stdout, "%d functions searched: %d SAME, %d still open\n", same+open, same, open)
	return 0
}

// ranked16 is one function's drafts, under the switches they come nearest with.
type ranked16 struct {
	w     *drafts
	files []*csrc.File
	far   float64
}

// rank16 compiles each function's drafts as they are, under its own switches and each further set, keeps the nearest set
// and puts the functions in the order of their distance: the ones a search can finish come first. One whose drafts do not
// compile or are not understood comes last.
func rank16(cfg gate.Config, work []*drafts, runner gate.Runner, also []string) ([]ranked16, error) {
	out := make([]ranked16, 0, len(work))
	for _, w := range work {
		r := ranked16{w: w, files: w.files(), far: math.Inf(1)}
		texts := make([]string, len(r.files))
		for i, f := range r.files {
			texts[i] = f.String()
		}
		// Every draft is measured under its own switches, and only the nearest under the further sets: a set that suits
		// the function suits that draft, and each measure is a compile.
		own, nearest := w.fn.Flags, texts
		for i, set := range append([]string{own}, also...) {
			under := w.fn
			under.Flags = set
			done, err := compile16(cfg, under, runner)(nearest)
			if err != nil {
				return nil, err
			}
			best := -1
			for _, d := range done {
				// A SAME verdict carries no distance, which reads as 0.
				if far := d.Code.Distance(); far < r.far {
					r.far, w.fn.Flags, best = far, set, d.Index
				}
			}
			if i == 0 && best >= 0 {
				nearest = texts[best : best+1]
			}
		}
		out = append(out, r)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].far < out[j].far })
	return out, nil
}

func header16(fn gate.Function, state string) string {
	return fmt.Sprintf("// %s %s flags=%s size=%d\n", fn.AddressText, state, fn.Flags, fn.Size)
}

// compile16 gates each spelling, as many at a time as there are processors. A spelling the compiler or the gate refuses is
// left out.
func compile16(cfg gate.Config, fn gate.Function, runner gate.Runner) permute.Compile {
	return func(texts []string) ([]permute.Compiled, error) {
		verdicts := make([]*gate.Verdict, len(texts))
		faults := make([]error, len(texts))
		var wg sync.WaitGroup
		next := make(chan int)
		for n := 0; n < runtime.NumCPU(); n++ {
			wg.Add(1)
			go func(file string) {
				defer wg.Done()
				for i := range next {
					if err := os.WriteFile(file, []byte(header16(fn, "OPEN")+texts[i]), 0o600); err != nil {
						faults[i] = err
						continue
					}
					one := cfg.WithLines()
					one.Function = fn
					one.Function.Source = file
					v, err := gate.Check(context.Background(), one, runner)
					var compile *gate.CompileError
					var refused *gate.RefusedError
					switch {
					case err == nil:
						verdicts[i] = &v
					case !errors.As(err, &compile) && !errors.As(err, &refused):
						faults[i] = err
					}
				}
			}(fmt.Sprintf("spelling%d.c", n))
		}
		for i := range texts {
			next <- i
		}
		close(next)
		wg.Wait()
		var done []permute.Compiled
		for i, v := range verdicts {
			if faults[i] != nil {
				return nil, faults[i]
			}
			if v == nil || (!v.Same && v.Distance == nil) {
				continue
			}
			done = append(done, permute.Compiled{Index: i, Code: near16{*v}, Line: lineAt(v.Lines), Equal: func() bool { return v.Same }})
		}
		return done, nil
	}
}
