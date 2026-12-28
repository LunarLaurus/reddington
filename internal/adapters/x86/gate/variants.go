package gate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"reddington/internal/adapters/x86/lift"
	"reddington/internal/adapters/x86/object"
	"reddington/internal/adapters/x86/pe"
)

// Variant is one of several spellings of a function that were compiled together.
type Variant struct {
	// Index is its place in the list given to CompileVariants.
	Index int
	// Function is the code the compiler made of it.
	Function object.Function

	obj *object.Object
}

// Variants compiles and judges spellings of functions. It is for a search, which needs thousands of compiles: with a
// compiler that knows namespaces, a whole batch is one run of it, each spelling in a namespace of its own.
type Variants struct {
	cfg  Config
	run  Runner
	img  *pe.Image
	syms symbolResolver
	// Batch is how many spellings one run of the compiler can take.
	Batch int
	// Contexts are the sets of headers to try a source below (family.Profile).
	Contexts [][]string
	// Limit is the longest one run may take. An odd spelling can send an old compiler into an endless loop. Once runs have
	// succeeded, a run gets twelve times as long as they take on average, and at least a second and a half.
	Limit time.Duration
	// Endless counts the runs that were stopped at the limit.
	Endless int

	typical time.Duration
}

// SourceExt is the extension a candidate of the source is written with: a compiler takes a .c file as C and any other
// as C++.
func SourceExt(source string) string {
	if strings.EqualFold(filepath.Ext(source), ".c") {
		return ".c"
	}
	return ".cpp"
}

// batchOf is how many spellings of fn one run takes. C has no namespaces to keep them apart.
func (v *Variants) batchOf(fn Function) int {
	if SourceExt(fn.Source) == ".c" {
		return 1
	}
	return v.Batch
}

// maxBatch is how many spellings one run compiles at most.
const maxBatch = 40

// NewVariants reads the target. The working directory must be a scratch folder: each batch is written there.
func NewVariants(cfg Config, run Runner) (*Variants, error) {
	raw, err := os.ReadFile(cfg.Target)
	if err != nil {
		return nil, fmt.Errorf("read target: %w", err)
	}
	img, err := pe.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("target: %w", err)
	}
	v := &Variants{cfg: cfg, run: run, img: img, syms: cfg.resolverFor(img), Batch: 1, Limit: 20 * time.Second}
	if prof, _, err := profileFor(cfg.Compiler, cfg.ObjFormat); err != nil {
		return nil, err
	} else {
		v.Contexts = prof.Contexts
		if lift.DialectFor(prof.ID).Batches {
			v.Batch = maxBatch
		}
	}
	return v, nil
}

// Image is the target.
func (v *Variants) Image() *pe.Image { return v.img }

var errorLine = regexp.MustCompile(`(?m)\((\d+)\) : (?:fatal )?error`)

// Compile compiles spellings of fn and returns the ones that compiled. A spelling the compiler refuses is left out; an
// error means that the compiler could not be run or that the arguments were unusable.
func (v *Variants) Compile(ctx context.Context, fn Function, texts []string) ([]Variant, error) {
	var out []Variant
	// The spellings are written to a file that no function names as its source, so inline assembly is refused in them; a
	// based extern is allowed where Compile allows it.
	policy := Policy{}
	if _, fam, err := profileFor(v.cfg.Compiler, v.cfg.ObjFormat); err == nil {
		based, _ := fam.(basedFamily)
		policy.BasedExterns = based != nil && based.AllowsBasedExterns()
	}
	size := v.batchOf(fn)
	for from := 0; from < len(texts); from += size {
		live := make([]int, 0, size)
		for i := from; i < len(texts) && i < from+size; i++ {
			if ScanForbiddenWith([]byte(texts[i]), policy) == "" {
				live = append(live, i)
			}
		}
		done, err := v.batch(ctx, fn, texts, live)
		if err != nil {
			return nil, err
		}
		out = append(out, done...)
	}
	return out, nil
}

// batch compiles the spellings live. The compiler names the lines it does not take, so the spellings on them are left out
// and the rest compiled again.
func (v *Variants) batch(ctx context.Context, fn Function, texts []string, live []int) ([]Variant, error) {
	cfg := v.cfg
	cfg.Function = fn
	file := "variants" + SourceExt(fn.Source)
	cfg.Function.Source = file
	cfg.lines = true
	for try := 0; try < 8 && len(live) > 0; try++ {
		src, starts := together(texts, live, v.batchOf(fn) > 1)
		if err := os.WriteFile(file, []byte(src), 0o600); err != nil {
			return nil, err
		}
		limited, cancel := context.WithTimeout(ctx, v.limit())
		began := time.Now()
		obj, err := Compile(limited, cfg, v.run)
		endless := limited.Err() != nil && ctx.Err() == nil // not one the caller stopped
		cancel()
		if endless {
			v.Endless++
		}
		if err == nil {
			if took := time.Since(began); v.typical == 0 {
				v.typical = took
			} else {
				v.typical += (took - v.typical) / 8
			}
			return v.collect(obj, fn, texts, live, starts)
		}
		var refused *CompileError
		if !errors.As(err, &refused) {
			return nil, err
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		bad := map[int]bool{}
		for _, m := range errorLine.FindAllStringSubmatch(refused.Output, -1) {
			line, _ := strconv.Atoi(m[1])
			for i := len(starts) - 1; i >= 0; i-- {
				if starts[i] <= line {
					bad[live[i]] = true
					break
				}
			}
		}
		if len(bad) == 0 {
			// It named no line, or never came back: try them in groups of an eighth. A small group that does not come back
			// either is left out whole, because finding the one spelling in it takes longer than writing others.
			if len(live) == 1 || endless && len(live) <= maxBatch/8 {
				return nil, nil
			}
			var out []Variant
			for size := (len(live) + 7) / 8; len(live) > 0; live = live[min(size, len(live)):] {
				part, err := v.batch(ctx, fn, texts, live[:min(size, len(live))])
				if err != nil {
					return nil, err
				}
				out = append(out, part...)
			}
			return out, nil
		}
		left := live[:0:0]
		for _, i := range live {
			if !bad[i] {
				left = append(left, i)
			}
		}
		live = left
	}
	return nil, nil
}

func (v *Variants) limit() time.Duration {
	if v.typical == 0 {
		return v.Limit
	}
	return min(v.Limit, max(1500*time.Millisecond, 12*v.typical))
}

// together writes several sources as one, each in a namespace named after its index, with the includes in front. starts
// holds the line each begins on.
func together(texts []string, live []int, spaces bool) (string, []int) {
	if !spaces {
		return texts[live[0]], []int{1}
	}
	var head, b strings.Builder
	have := map[string]bool{}
	bodies := make([]string, len(live))
	for k, i := range live {
		var body strings.Builder
		for _, l := range strings.Split(texts[i], "\n") {
			if strings.HasPrefix(l, "#include") {
				if !have[l] {
					have[l] = true
					head.WriteString(l + "\n")
				}
				continue
			}
			body.WriteString(l + "\n")
		}
		bodies[k] = body.String()
	}
	b.WriteString(head.String())
	starts := make([]int, len(live))
	line := 1 + len(have)
	for k, i := range live {
		starts[k] = line
		text := fmt.Sprintf("namespace v%d {\n%s}\n", i, wrapGlobals(bodies[k], i))
		line += strings.Count(text, "\n")
		b.WriteString(text)
	}
	return b.String(), starts
}

var (
	externName = regexp.MustCompile(`(?m)^extern "C"[^\n;{]*\b(\w+)\s*\(`)
	globalName = regexp.MustCompile(`(^|[^\w>:])::(\w+)`)
)

// wrapGlobals points `::name` at the namespace a spelling is wrapped in, for a name the spelling itself declares
// `extern "C"`. Without it a call written `::CreatePalette(x)` does not compile once it is inside `namespace vN`.
func wrapGlobals(body string, i int) string {
	declared := map[string]bool{}
	for _, m := range externName.FindAllStringSubmatch(body, -1) {
		declared[m[1]] = true
	}
	return globalName.ReplaceAllStringFunc(body, func(s string) string {
		m := globalName.FindStringSubmatch(s)
		if !declared[m[2]] {
			return s
		}
		return fmt.Sprintf("%sv%d::%s", m[1], i, m[2])
	})
}

// namesSymbol says whether the decorated name prefix, up to its namespace, names symbol as a whole: "?sym@" at its start or
// after a '?' or the '$' of a template name, and not the tail of a longer name such as "?asym@".
func namesSymbol(prefix, symbol string) bool {
	for rest, at := prefix, 0; ; {
		i := strings.Index(rest, symbol+"@")
		if i < 0 {
			return false
		}
		if i += at; i == 0 || prefix[i-1] == '?' || prefix[i-1] == '$' {
			return true
		}
		at, rest = i+1, prefix[i+1:]
	}
}

var variantName = regexp.MustCompile(`@v(\d+)@@`)

// collect picks each spelling's function out of the object.
func (v *Variants) collect(obj *object.Object, fn Function, texts []string, live, starts []int) ([]Variant, error) {
	if v.batchOf(fn) == 1 {
		f, err := Select(obj, fn)
		if err != nil {
			return nil, nil
		}
		return []Variant{{Index: live[0], Function: f, obj: obj}}, nil
	}
	all, err := obj.Functions()
	if err != nil {
		return nil, nil
	}
	symbol := fn.Symbol
	if symbol == "" {
		symbol = fmt.Sprintf("fn_%08x", fn.Address)
	}
	// A decorated symbol carries its signature, and inside `namespace vN` the signature changes with the namespace. The
	// name and its scopes, up to the "@@", are what stays.
	if strings.HasPrefix(symbol, "?") {
		symbol, _, _ = strings.Cut(symbol[1:], "@@")
	}
	of := map[int][]object.Function{}
	for _, f := range all {
		if m := variantName.FindStringSubmatch(f.Name); m != nil && namesSymbol(f.Name[:strings.Index(f.Name, m[0])+1], symbol) {
			i, _ := strconv.Atoi(m[1])
			of[i] = append(of[i], f)
		}
	}
	var out []Variant
	for k, i := range live {
		if fs := of[i]; len(fs) == 1 {
			// Lines of the spelling, not of the batch: its includes went to the front.
			moved := starts[k] - strings.Count("\n"+texts[i], "\n#include")
			for j := range fs[0].Lines {
				fs[0].Lines[j].Line -= moved
			}
			out = append(out, Variant{Index: i, Function: fs[0], obj: obj})
		}
	}
	return out, nil
}

// Judge compares a variant with the target as Check does: the same comparison, and the same rules for blocks that a tool
// moved when the configuration asks for them.
func (v *Variants) Judge(fn Function, x Variant) Verdict {
	target, err := v.img.ReadAt(fn.Address, fn.Size)
	if err != nil {
		return Verdict{Reason: err.Error()}
	}
	res, err := compareFunction(x.obj, x.Function, fn, v.img, target, v.cfg.MaxMasked, v.syms)
	if err != nil {
		return Verdict{Reason: err.Error()}
	}
	if !res.Same && v.cfg.MovedBlocks {
		if reason, resolved, equal := compareMoved(x.obj, x.Function, fn.Address, fn.Size, v.img, v.syms); equal {
			return Verdict{Moved: true, Resolved: resolved, Reason: reason}
		}
	}
	return res
}
