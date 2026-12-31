package x86gate

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"reddington/internal/adapters/x86/census"
	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/pe"
	"reddington/internal/adapters/x86/twins"
	"reddington/internal/settings"
)

// hexInName finds the 8-digit address in a source file's name, as in "tl_0041c7b0.cpp".
var hexInName = regexp.MustCompile(`[0-9a-f]{8}`)

// runTwins proposes candidates for the program functions of the table whose code equals a matched function's except for
// the addresses it refers to: the matched source with the header, its own name and the fn_ and g_ names of those
// addresses rewritten. The candidates go to --out with twins.csv, a line per proposal. They are proposals only; the gate
// decides. With --with-matched the matched functions are targets too, which measures what the generator would find.
func runTwins(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("reddington-x86gate twins", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	set := settings.New(flags, settings.ProcessEnv)
	target := set.String(settings.Target)
	table := set.String(settings.X86Table)
	list := set.String(settings.X86FunctionList)
	root := set.String(settings.X86Root)
	out := set.String(settings.X86Out)
	withMatched := set.Bool(settings.X86WithMatched)
	donors := set.List(settings.X86Donors)
	moved := set.Bool(settings.X86Retarget)
	symbols := set.String(settings.X86SymbolsFile)
	if err := set.Parse(args); err != nil {
		return usageError(stderr, "twins: "+err.Error())
	}
	if err := inProgram(set); err != nil {
		return usageError(stderr, "twins: "+err.Error())
	}
	if *target != "" && gate.Segmented(*target) {
		if len(*donors) > 0 || *moved || *withMatched {
			return usageError(stderr, "twins: --donor, --retarget and --with-matched are not supported for a 16-bit program")
		}
		if *symbols == "" || *list == "" || *out == "" {
			return usageError(stderr, "twins of a 16-bit program needs --target, --symbols, --functions and --out")
		}
		data, err := os.ReadFile(*target)
		if err != nil {
			return usageError(stderr, "twins: "+err.Error())
		}
		return twins16(data, *symbols, *list, *root, *out, stdout, stderr)
	}
	if *target == "" || *table == "" || *list == "" || *out == "" {
		return usageError(stderr, "twins needs --target, --table, --functions and --out")
	}
	data, err := os.ReadFile(*target)
	if err != nil {
		return usageError(stderr, "twins: "+err.Error())
	}
	img, err := pe.Parse(data)
	if err != nil {
		return usageError(stderr, "twins: "+err.Error())
	}
	raw, err := os.ReadFile(*table)
	if err != nil {
		return usageError(stderr, "twins: "+err.Error())
	}
	rows, err := census.ReadTable(bytes.NewReader(raw))
	if err != nil {
		return usageError(stderr, "twins: "+*table+": "+err.Error())
	}
	fns, err := gate.LoadFunctions(*list, "")
	if err != nil {
		return usageError(stderr, "twins: "+err.Error())
	}
	known := make([]twins.Known, 0, len(fns))
	matched := map[uint32]bool{}
	for _, f := range fns {
		known = append(known, twins.Known{Address: f.Address, Size: f.Size, Source: f.Source})
		matched[f.Address] = true
	}
	// another program's matched functions serve as well; their source paths are absolute
	var others twinSources
	if err := others.addDonors(*donors); err != nil {
		return usageError(stderr, "twins: "+err.Error())
	}
	known = append(known, others.known...)
	var targets []twins.Target
	for _, r := range rows {
		if matched[r.Address] && !*withMatched {
			continue
		}
		targets = append(targets, twins.Target{Address: r.Address, Size: r.Size})
	}
	props, err := twins.Find(known, targets, img.ReadAt, img.Contains)
	if err != nil {
		return usageError(stderr, "twins: "+err.Error())
	}
	if err := os.MkdirAll(*out, 0o750); err != nil {
		return usageError(stderr, "twins: "+err.Error())
	}
	var report strings.Builder
	report.WriteString("address,size,from,others,file,status\n")
	written, refused := 0, 0
	for _, p := range props {
		name, from, status := writeTwin(*root, *out, p)
		if status == "written" {
			written++
		} else {
			refused++
		}
		others := make([]string, 0, len(p.Matches))
		for _, m := range p.Matches {
			if m.Known.Address != from {
				others = append(others, fmt.Sprintf("0x%08x", m.Known.Address))
			}
		}
		fmt.Fprintf(&report, "0x%08x,%d,0x%08x,%s,%s,%s\n", p.To, p.Size, from, strings.Join(others, " "), name,
			csvField(status))
	}
	if err := os.WriteFile(filepath.Join(*out, "twins.csv"), []byte(report.String()), 0o644); err != nil { //nolint:gosec // G306: a report
		return usageError(stderr, "twins: "+err.Error())
	}
	_, _ = fmt.Fprintf(stdout, "%d twins: %d written, %d refused\n", len(props), written, refused)
	if *moved {
		n, functions := retarget(*root, *out, img.ReadAt, img.Contains, known, targets, props)
		_, _ = fmt.Fprintf(stdout, "retarget: %d candidates for %d functions\n", n, functions)
	}
	return 0
}

// writeTwin writes one candidate, made from the first matched twin whose source can be rewritten, and returns its file
// name, the twin it was made from and "written", or the first twin's reason when none could be. It never replaces a file.
func writeTwin(root, out string, p twins.Proposal) (name string, from uint32, status string) {
	firstReason := ""
	for _, m := range p.Matches {
		n := candidateName(m.Known.Source, p.To)
		path := filepath.FromSlash(m.Known.Source)
		if !filepath.IsAbs(path) {
			path = filepath.Join(root, path)
		}
		src, err := os.ReadFile(path) //nolint:gosec // G304: a path from the project's or a donor's list
		if err == nil {
			var text string
			if text, err = twins.Rewrite(string(src), m.Known.Address, p.To, p.Size, m.Pairs); err == nil {
				return n, m.Known.Address, place(filepath.Join(out, n), text)
			}
		}
		if firstReason == "" {
			name, from, firstReason = n, m.Known.Address, "refused: "+err.Error()
		}
	}
	return name, from, firstReason
}

// candidateName is the matched source's file name with its address replaced by the target's, or twin_<address>.
func candidateName(source string, to uint32) string {
	base := filepath.Base(source)
	if loc := hexInName.FindStringIndex(base); loc != nil {
		return base[:loc[0]] + fmt.Sprintf("%08x", to) + base[loc[1]:]
	}
	return fmt.Sprintf("twin_%08x%s", to, filepath.Ext(base))
}

// place writes text to dest unless a file is there, and returns "written" or the reason.
func place(dest, text string) string {
	if _, err := os.Stat(dest); err == nil {
		return "refused: the file exists"
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "refused: " + err.Error()
	}
	if err := os.WriteFile(dest, []byte(text), 0o644); err != nil { //nolint:gosec // G306: a candidate source
		return "refused: " + err.Error()
	}
	return "written"
}

// csvField quotes a field that holds a comma or a quote.
func csvField(s string) string {
	if !strings.ContainsAny(s, ",\"\n") {
		return s
	}
	return `"` + strings.ReplaceAll(strings.ReplaceAll(s, `"`, `""`), "\n", " ") + `"`
}
