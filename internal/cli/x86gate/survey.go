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
	"sort"
	"strings"

	"reddington/internal/adapters/x86/survey"
	"reddington/internal/settings"
)

// runSurvey lists the programs of a game's folder and writes the module file, .reddington/modules.toml: the facts each
// file states about itself and a proposed kind, keeping what a person confirmed in the file already. With --check it
// writes nothing and fails when the file is not what a survey would write.
func runSurvey(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("reddington-x86gate survey", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	set := settings.New(flags, settings.ProcessEnv)
	dir := set.String(settings.X86Dir)
	target := set.String(settings.Target)
	out := set.String(settings.X86Out.WithDefault(".reddington/modules.toml"))
	check := set.Bool(settings.X86Check)
	stores := set.String(settings.X86Stores)
	if err := set.Parse(args); err != nil {
		return usageError(stderr, "survey: "+err.Error())
	}
	if err := inProgram(set); err != nil {
		return usageError(stderr, "survey: "+err.Error())
	}
	if *dir == "" || *target == "" {
		return usageError(stderr, "survey needs --dir and --target")
	}
	mods, err := survey.Read(*dir, *target)
	if err != nil {
		return usageError(stderr, "survey: "+err.Error())
	}
	var old *survey.File
	current, err := os.ReadFile(*out)
	switch {
	case err == nil:
		if old, err = survey.Unmarshal(current); err != nil {
			return usageError(stderr, "survey: "+err.Error())
		}
	case !errors.Is(err, fs.ErrNotExist):
		return usageError(stderr, "survey: "+err.Error())
	}
	f := survey.Merge(old, filepath.ToSlash(*target), mods)
	body, err := f.Marshal()
	if err != nil {
		return usageError(stderr, "survey: "+err.Error())
	}
	_, _ = fmt.Fprintln(stdout, surveySummary(f))
	for _, d := range f.Dropped {
		_, _ = fmt.Fprintf(stdout, "dropped: %s is no longer in the folder\n", d)
	}
	if !*check {
		if err := surveyIdentification(stdout, filepath.Join(*dir, filepath.FromSlash(*target)), *stores,
			set.Source(settings.X86Stores.Key) != "default"); err != nil {
			return usageError(stderr, "survey: "+err.Error())
		}
	}
	if *check {
		if !bytes.Equal(body, current) {
			_, _ = fmt.Fprintf(stdout, "FAIL: %s is not current; run the survey without --check\n", *out)
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "PASS: %s is current\n", *out)
		return 0
	}
	if err := os.MkdirAll(filepath.Dir(*out), 0o750); err != nil {
		return usageError(stderr, "survey: "+err.Error())
	}
	if err := os.WriteFile(*out, body, 0o644); err != nil { //nolint:gosec // G306: a file of the repository
		return usageError(stderr, "survey: "+err.Error())
	}
	return 0
}

// surveySummary counts the modules by kind, in a fixed order: "25 modules: 6 binary, 15 third-party, ...".
func surveySummary(f survey.File) string {
	counts := map[string]int{}
	for _, m := range f.Modules {
		counts[m.Kind]++
	}
	order := []string{survey.KindBinary, survey.KindThirdParty, survey.KindLauncher, survey.KindSystem, survey.KindUnknown}
	var parts []string
	for _, k := range order {
		if counts[k] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[k], k))
			delete(counts, k)
		}
	}
	rest := make([]string, 0, len(counts))
	for k := range counts {
		rest = append(rest, k)
	}
	sort.Strings(rest)
	for _, k := range rest {
		parts = append(parts, fmt.Sprintf("%d %s", counts[k], k))
	}
	confirmed := 0
	for _, m := range f.Modules {
		if m.Confirmed {
			confirmed++
		}
	}
	return fmt.Sprintf("%d modules: %s; %d confirmed by a person", len(f.Modules), strings.Join(parts, ", "), confirmed)
}
