package family

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// readRepoFile reads a file at the repository root, four directories above this package.
func readRepoFile(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join("..", "..", "..", "..", name)
	data, err := os.ReadFile(path) //nolint:gosec // G304: a fixed file of the repository
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return string(data)
}

// Every runnable compiler profile is in the README's table of what Reddington supports, so a profile the gate can run
// cannot land without the README saying so. A frame (a compiler known by name only) is not supported and is not in the
// table, and a family's default profile (named after the family, no version) is not a version.
func TestEveryRunnableCompilerProfileIsInTheREADME(t *testing.T) {
	readme := readRepoFile(t, "README.md")
	for _, p := range Profiles {
		if !p.Runnable || p.ID == p.Family {
			continue
		}
		if !strings.Contains(readme, "`"+p.ID+"`") {
			t.Errorf("README.md does not name the compiler profile `%s`: add it to \"What it supports\"", p.ID)
		}
	}
}

// Every compiler family the gate can run is in the family table of docs/X86.md. A family named only by frames has no
// package and is not listed.
func TestEveryRunnableCompilerFamilyIsInTheX86Doc(t *testing.T) {
	doc := readRepoFile(t, filepath.Join("docs", "X86.md"))
	seen := map[string]bool{}
	for _, p := range Profiles {
		if !p.Runnable || seen[p.Family] {
			continue
		}
		seen[p.Family] = true
		if !strings.Contains(doc, "`family/"+p.Family+"`") {
			t.Errorf("docs/X86.md does not list the compiler family `family/%s` in \"Compiler families\"", p.Family)
		}
	}
}
