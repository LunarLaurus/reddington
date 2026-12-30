package scaffold

// retire.go removes the scripts that an earlier template wrote into a project and that Reddington's own commands have
// replaced ("reddington tools ..."). Only a copy that is as Reddington wrote it is removed, and only when no file that
// stays in the project names it.

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
)

// retiredCallers are the scripts the template no longer writes, each with the owned files that ran it in an earlier
// template.
var retiredCallers = map[string][]string{
	"tools/function_list.py": {".github/workflows/check.yml"},
	"tools/progress.py":      {".github/workflows/check.yml", ".github/workflows/pages.yml"},
	"tools/public_check.py":  {".github/workflows/check.yml", ".githooks/pre-commit"},
	"tools/publish_pages.py": {".github/workflows/pages.yml"},
}

// oldProgram is what a record from before versions says of a [[program]], as far as its copy of the progress script needs
// it. That script was written to programs/<prefix>/tools/progress.py.
type oldProgram struct {
	Prefix  string `toml:"prefix"`
	Exe     string `toml:"exe"`
	CodeEnd string `toml:"code_end"`
}

func (p oldProgram) progressFile() string { return "programs/" + p.Prefix + "/tools/progress.py" }

// values are the values that script was filled with.
func (p oldProgram) values() *strings.Replacer {
	end := p.CodeEnd
	if v, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(end), "0x"), 16, 32); err == nil {
		end = fmt.Sprintf("0x%X", v)
	}
	return strings.NewReplacer("@@PREFIX@@", p.Prefix, "@@EXE@@", p.Exe, "@@CODE_END@@", end)
}

// retiredNames are the retired scripts of a project: the template's, and each old program's copy of the progress script.
func retiredNames(o Options) []string {
	names := make([]string, 0, len(retiredCallers)+len(o.oldPrograms))
	for name := range retiredCallers {
		names = append(names, name)
	}
	for _, p := range o.oldPrograms {
		names = append(names, p.progressFile())
	}
	slices.Sort(names)
	return names
}

// findRetired sorts the retired scripts that the project still has into those that are as Reddington wrote them and
// those a person changed. A script that is gone leaves recorded.
func findRetired(root *os.Root, o Options, recorded map[string]string) (unchanged, edited []string, err error) {
	for _, name := range retiredNames(o) {
		info, err := root.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			delete(recorded, name)
			continue
		}
		if err != nil {
			return nil, nil, fmt.Errorf("scaffold: %s: %w", name, err)
		}
		if !info.Mode().IsRegular() {
			edited = append(edited, name)
			continue
		}
		current, err := root.ReadFile(name)
		if err != nil {
			return nil, nil, fmt.Errorf("scaffold: %s: %w", name, err)
		}
		as := contentHash(current)
		known, wasWritten := recorded[name]
		if wasWritten && as == known || !wasWritten && earlierContent(o, name)[as] {
			unchanged = append(unchanged, name)
		} else {
			edited = append(edited, name)
		}
	}
	return unchanged, edited, nil
}

// stillNamed splits the unchanged retired scripts into those that can be removed and those that a file of the project
// still names, each with that file. after holds the content of the files the refresh writes; every other file is read
// from the project. The files looked at are the owned workflows and hooks, and everything in tools/.
func stillNamed(root *os.Root, unchanged []string, after map[string][]byte) (remove []string, held map[string]string,
	err error) {
	users := []string{}
	for _, callers := range retiredCallers {
		users = append(users, callers...)
	}
	entries, err := fs.ReadDir(root.FS(), "tools")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, nil, fmt.Errorf("scaffold: tools: %w", err)
	}
	for _, e := range entries {
		if e.Type().IsRegular() {
			users = append(users, "tools/"+e.Name())
		}
	}
	slices.Sort(users)
	users = slices.Compact(users)
	held = map[string]string{}
	remove = slices.Clone(unchanged)
	// A script that is held stays in the project and may name another, so look until nothing more is held.
	for more := true; more; {
		more = false
		for _, user := range users {
			if slices.Contains(remove, user) {
				continue
			}
			body, ok := after[user]
			if !ok {
				body, err = root.ReadFile(user)
				if errors.Is(err, fs.ErrNotExist) {
					continue
				}
				if err != nil {
					return nil, nil, fmt.Errorf("scaffold: %s: %w", user, err)
				}
			}
			for _, name := range slices.Clone(remove) {
				if bytes.Contains(body, []byte(path.Base(name))) {
					remove = slices.DeleteFunc(remove, func(n string) bool { return n == name })
					held[name] = user
					more = true
				}
			}
		}
	}
	return remove, held, nil
}

// removeRetired deletes the scripts and each folder that is then empty.
func removeRetired(root *os.Root, names []string, recorded map[string]string) error {
	for _, name := range names {
		if err := root.Remove(name); err != nil {
			return fmt.Errorf("scaffold: %s: %w", name, err)
		}
		delete(recorded, name)
		_ = root.Remove(path.Dir(name)) // fails, as it must, while the folder holds anything else
	}
	return nil
}

// holdCallers moves from Changed to Held each file that ran a retired script a person changed: written again, it
// would no longer run that script.
func (u *Untouched) holdCallers() {
	for _, script := range u.Kept {
		for _, caller := range retiredCallers[script] {
			i := slices.Index(u.Changed, caller)
			if i < 0 {
				continue
			}
			u.Changed = slices.Delete(u.Changed, i, i+1)
			u.Held = append(u.Held, caller)
			if u.HeldFor == "" {
				u.HeldFor = script
			}
		}
	}
}
