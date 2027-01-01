package gate

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"reddington/internal/adapters/x86/family"
	"reddington/internal/adapters/x86/object"
	"reddington/internal/adapters/x86/pe"
)

// profileFor chooses the compiler profile of a run. A named profile (--compiler) must exist, must be runnable and must write
// the object format the run asks for, if it asks for one. With no name, the default profile of the object format is used
// (empty means "omf"), which is what --obj-format alone has always chosen.
func profileFor(compiler, objFormat string) (family.Profile, compilerFamily, error) {
	var prof family.Profile
	if compiler == "" {
		p, err := family.DefaultFor(orDefault(objFormat, "omf"))
		if err != nil {
			return family.Profile{}, nil, err
		}
		prof = p
	} else {
		p, ok := family.Lookup(compiler)
		if !ok {
			return family.Profile{}, nil, fmt.Errorf("compiler profile %q is not known; known profiles: %s", compiler,
				strings.Join(family.IDs(), ", "))
		}
		if !p.Runnable {
			return family.Profile{}, nil, fmt.Errorf("compiler profile %q (%s) cannot be used: %s", p.ID, p.Product, p.Note)
		}
		if objFormat != "" && objFormat != p.ObjFormat {
			return family.Profile{}, nil, fmt.Errorf("compiler profile %q writes %s objects, not %s", p.ID, p.ObjFormat, objFormat)
		}
		prof = p
	}
	fam, ok := families[prof.Family]
	if !ok {
		return family.Profile{}, nil, fmt.Errorf("compiler profile %q names family %q, which has no package", prof.ID, prof.Family)
	}
	return prof, fam, nil
}

// checkRequired reports the first file of the profile's list that is missing beside the original compiler's program, or
// in the compiler directory for a recompiled one (whose toolset it names). Names are compared without regard to case,
// because the same compiler is staged as "C2.DLL" in one tree and "c2.dll" in another.
func checkRequired(prof family.Profile, prog program, compilerDir string) error {
	if len(prof.Required) == 0 {
		return nil
	}
	binDir := filepath.Dir(prog.Path)
	if prog.Recompiled {
		// The passes a recompiled build loads stay where the original compiler keeps them, which is BIN for Visual C++.
		// A profile with no original program (C 7.0) names what it needs in the compiler directory itself.
		binDir = compilerDir
		if fam, ok := families[prof.Family]; ok {
			for _, p := range fam.Programs() {
				if p.Recompiled {
					continue
				}
				dir, err := foldedDir(compilerDir, path.Dir(p.Path))
				if err != nil {
					return fmt.Errorf("compiler profile %q: %w", prof.ID, err)
				}
				binDir = dir
				break
			}
		}
	}
	entries, err := os.ReadDir(binDir)
	if err != nil {
		return fmt.Errorf("compiler profile %q: read the compiler directory: %w", prof.ID, err)
	}
	present := make(map[string]bool, len(entries))
	for _, e := range entries {
		present[strings.ToLower(e.Name())] = true
	}
	for _, name := range prof.Required {
		if !present[strings.ToLower(name)] {
			return fmt.Errorf("compiler profile %q needs %s beside the compiler, and %s has none", prof.ID, name, binDir)
		}
	}
	return nil
}

// foldedDir finds rel (slash-separated) under root, matching each part without regard to case, as Windows would: a
// staged tree may hold "Bin" where the family names "bin", and on Linux the two are different directories.
func foldedDir(root, rel string) (string, error) {
	dir := root
	for _, part := range strings.Split(strings.Trim(rel, "/"), "/") {
		if part == "" {
			continue
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return "", fmt.Errorf("read the compiler directory: %w", err)
		}
		found := ""
		for _, e := range entries {
			if strings.EqualFold(e.Name(), part) && isFolder(dir, e) {
				found = e.Name()
				break
			}
		}
		if found == "" {
			return "", fmt.Errorf("%s has no %s directory", dir, part)
		}
		dir = filepath.Join(dir, found)
	}
	return dir, nil
}

// isFolder reports whether the entry e of dir is a folder or a link to one: a compile's directory links the tree's.
func isFolder(dir string, e os.DirEntry) bool {
	if e.Type()&os.ModeSymlink == 0 {
		return e.IsDir()
	}
	st, err := os.Stat(filepath.Join(dir, e.Name()))
	return err == nil && st.IsDir()
}

// checkStamp refuses an object whose @comp.id is not one the profile was measured to write: the compiler directory holds
// a different build than the profile names. Profiles without measured values (Borland, the generic ones) check nothing.
func checkStamp(prof family.Profile, obj *object.Object) error {
	if prof.NoStamp && obj.CompID != 0 {
		return fmt.Errorf("compiler profile %q: its compiler writes no @comp.id, but the compiled object carries %#08x, so "+
			"the compiler in the directory is a later one", prof.ID, obj.CompID)
	}
	if len(prof.CompIDs) == 0 {
		return nil
	}
	for _, id := range prof.CompIDs {
		if obj.CompID == id {
			return nil
		}
	}
	if obj.CompID == 0 {
		return fmt.Errorf("compiler profile %q: the compiled object carries no @comp.id, so the compiler in the directory is "+
			"not the one the profile names", prof.ID)
	}
	return fmt.Errorf("compiler profile %q: the compiler in the directory stamped @comp.id %#08x, not one of %s", prof.ID,
		obj.CompID, compIDList(prof.CompIDs))
}

// Evidence is what the target says about a compiler profile.
type Evidence struct {
	// Checked is true when the target carries evidence the profile can be tested against.
	Checked bool
	// Line is one line for the operator: what was found, or why nothing could be checked.
	Line string
}

// CheckEvidence tests the profile a run uses against the target. A profile with measured @comp.id values is refused when
// the target's Rich header lists none of them: the target was not built by that compiler. A target with no Rich header, and
// a profile with no comp.id values (every Borland profile), give a line saying nothing could be checked, not a refusal.
func CheckEvidence(target, compiler, objFormat string) (Evidence, error) {
	prof, _, err := profileFor(compiler, objFormat)
	if err != nil {
		return Evidence{}, err
	}
	if sixteen := isNE(target); sixteen || !prof.PE() {
		switch {
		case sixteen && prof.PE():
			return Evidence{}, fmt.Errorf("compiler profile %q builds 32-bit PE programs; the target is a 16-bit Windows program",
				prof.ID)
		case !sixteen:
			return Evidence{}, fmt.Errorf("compiler profile %q builds 16-bit Windows programs; the target is not one", prof.ID)
		}
		return Evidence{Line: fmt.Sprintf("compiler %s: not checkable, a 16-bit program has no Rich header", prof.ID)}, nil
	}
	raw, err := os.ReadFile(target) //nolint:gosec // G304: the target path is the verifier's own argument; the gate reads it by design
	if err != nil {
		return Evidence{}, fmt.Errorf("read target: %w", err)
	}
	entries, ok, err := pe.RichHeader(raw)
	if err != nil {
		return Evidence{}, fmt.Errorf("target %s: %w", filepath.Base(target), err)
	}
	return evidenceFor(prof, entries, ok)
}

func evidenceFor(prof family.Profile, entries []pe.RichEntry, hasRich bool) (Evidence, error) {
	if prof.NoStamp {
		return Evidence{Line: fmt.Sprintf("compiler %s: not checkable, its compiler writes no comp.id", prof.ID)}, nil
	}
	if len(prof.CompIDs) == 0 {
		return Evidence{Line: fmt.Sprintf("compiler %s: not checkable, the profile has no measured comp.id", prof.ID)}, nil
	}
	if !hasRich {
		return Evidence{Line: fmt.Sprintf("compiler %s: not checkable, the target has no Rich header", prof.ID)}, nil
	}
	var found []string
	for _, e := range entries {
		for _, id := range prof.CompIDs {
			if e.CompID == id {
				found = append(found, fmt.Sprintf("product %#x build %d (%d objects)", e.Product(), e.Build(), e.Count))
			}
		}
	}
	if len(found) == 0 {
		return Evidence{}, fmt.Errorf("compiler profile %q was not used to build the target: its Rich header lists none of the "+
			"profile's comp.id values %s", prof.ID, compIDList(prof.CompIDs))
	}
	return Evidence{Checked: true, Line: fmt.Sprintf("compiler %s: the target's Rich header lists %s", prof.ID,
		strings.Join(found, ", "))}, nil
}

func compIDList(ids []uint32) string {
	s := make([]string, len(ids))
	for i, id := range ids {
		s[i] = fmt.Sprintf("%#08x", id)
	}
	return strings.Join(s, ", ")
}
