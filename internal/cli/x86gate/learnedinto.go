package x86gate

// sweep --learned-header: the one write of learned declarations into a project. Each is added on its own and stays only
// when every matched function that uses it is still SAME under the gate.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/foreign"
	"reddington/internal/learn"
	"reddington/internal/settings"
)

// matchedSource is a matched function and the text of its source.
type matchedSource struct {
	fn   gate.Function
	text []byte
}

// learnInto adds to header what the matched sources under dirs declare.
func (s *sweeper) learnInto(ctx context.Context, header string, dirs []string) error {
	set, err := learn.Load(dirs)
	if err != nil {
		return err
	}
	matched, list, err := s.matchedSources()
	if err != nil {
		return err
	}
	cfg := s.in.cfg
	cfg.Functions = list
	includes := regexp.MustCompile(`(?m)^[ \t]*#[ \t]*include[ \t]*["<](?:[^">]*[/\\])?` +
		regexp.QuoteMeta(path.Base(header)) + `[">]`)
	added, refused, unused, unseen := 0, 0, 0, 0
	for _, e := range set.Entries() {
		prior, err := os.ReadFile(header) //nolint:gosec // G304: the header the person names, inside the project
		existed := err == nil
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if declares(prior, e) {
			continue
		}
		word := regexp.MustCompile(`\b` + regexp.QuoteMeta(e.Name) + `\b`)
		var check []gate.Function
		used, compiled := false, false
		for _, m := range matched {
			names, includesIt := word.Match(m.text), includes.Match(m.text)
			used = used || names
			compiled = compiled || names && includesIt
			if names || includesIt {
				check = append(check, m.fn)
			}
		}
		switch {
		case !used:
			unused++
			continue
		case !compiled:
			// The gate would compile no user with the entry, so its SAME would say nothing of it.
			unseen++
			continue
		}
		if err := os.MkdirAll(filepath.Dir(header), 0o750); err != nil {
			return err
		}
		if err := os.WriteFile(header, withEntry(prior, e.Text), 0o644); err != nil { //nolint:gosec // G306: a source
			return err
		}
		why := ""
		for i, r := range gate.RunAll(ctx, cfg, check, s.in.jobs, s.in.runner) {
			if r.Err != nil || !r.Verdict.Same || r.Verdict.Masked != 0 {
				why = check[i].Name + " is not SAME with it"
				break
			}
		}
		// An entry the run was stopped over was not fully checked, so it is taken out like a refused one.
		if ctx.Err() != nil {
			why = "the run was interrupted"
		}
		if why == "" {
			added++
			continue
		}
		refused++
		_, _ = fmt.Fprintf(s.stdout, "%s: not added to %s: %s\n", e.Name, header, why)
		if !existed {
			err = os.Remove(header)
		} else {
			err = os.WriteFile(header, prior, 0o644) //nolint:gosec // G306: a source
		}
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return fmt.Errorf("interrupted: %s holds the %d declarations checked before", header, added)
		}
	}
	_, _ = fmt.Fprintf(s.stdout, "%s: %d declarations added, %d refused by the gate, %d that no matched function uses, "+
		"%d whose users do not include the header\n", header, added, refused, unused, unseen)
	return nil
}

// matchedSources is the functions that match and have their source: those of the project's matched list, and those of
// the swept list whose source is headed MATCH. list is both lists, for the names the gate resolves.
func (s *sweeper) matchedSources() (out []matchedSource, list []gate.Function, err error) {
	kept, err := gate.LoadFunctions(settings.X86Functions.Default, "")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	seen := map[uint32]bool{}
	add := func(fn gate.Function, headedOnly bool) {
		if seen[fn.Address] {
			return
		}
		text, err := os.ReadFile(fn.Source)
		if err != nil {
			return
		}
		if _, state, ok := gate.FirstHeader(text); headedOnly && (!ok || state != "MATCH") {
			return
		}
		seen[fn.Address] = true
		out = append(out, matchedSource{fn: fn, text: text})
	}
	for _, fn := range kept {
		add(fn, false)
	}
	list = append(list, kept...)
	for _, fn := range s.in.list {
		add(fn, true)
		list = append(list, fn)
	}
	return out, list, nil
}

// declares reports whether the header already declares what e does: a structure by its definition, else the name.
func declares(header []byte, e foreign.Entry) bool {
	pattern := `\b` + regexp.QuoteMeta(e.Name) + `\b`
	if e.Aggregate {
		pattern = `\b(?:struct|class|union)\s+` + regexp.QuoteMeta(e.Name) + `\b[^;{()]*\{`
	}
	return regexp.MustCompile(pattern).Match(header)
}

// withEntry is header with the declaration at its end, inside its include guard when its last line closes one.
func withEntry(header []byte, decl string) []byte {
	body := bytes.TrimRight(header, " \t\r\n")
	if len(body) == 0 {
		return []byte(decl)
	}
	last := bytes.LastIndexByte(body, '\n')
	if strings.HasPrefix(strings.TrimSpace(string(body[last+1:])), "#endif") && last >= 0 {
		return []byte(string(body[:last+1]) + decl + string(body[last+1:]) + "\n")
	}
	return []byte(string(body) + "\n" + decl)
}
