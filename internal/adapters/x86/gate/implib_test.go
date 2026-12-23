package gate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/omf"
	fx "reddington/internal/adapters/x86/x86fixture"
)

func writeLib(t *testing.T, name string, entries ...fx.ImportEntry) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, fx.ImportLib(entries...), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestImportLibrariesAreMergedAndAConflictIsRefused(t *testing.T) {
	a := writeLib(t, "LIBW.LIB", fx.ImportEntry{Symbol: "MESSAGEBEEP", Module: "USER", Ordinal: 104})
	b := writeLib(t, "COMMDLG.LIB", fx.ImportEntry{Symbol: "GETOPENFILENAME", Module: "COMMDLG", Ordinal: 1})
	imps, err := LoadImportLibs([]string{a, b})
	if err != nil {
		t.Fatal(err)
	}
	if imps["MESSAGEBEEP"] != (omf.Import{Module: "USER", Ordinal: 104}) || imps["GETOPENFILENAME"].Module != "COMMDLG" {
		t.Fatalf("imports = %+v", imps)
	}
	clash := writeLib(t, "OTHER.LIB", fx.ImportEntry{Symbol: "MESSAGEBEEP", Module: "USER", Ordinal: 105})
	if _, err := LoadImportLibs([]string{a, clash}); err == nil || !strings.Contains(err.Error(), "MESSAGEBEEP") {
		t.Errorf("a name two libraries define differently: %v", err)
	}
	notLib := filepath.Join(t.TempDir(), "X.LIB")
	if err := os.WriteFile(notLib, []byte("not a library"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadImportLibs([]string{notLib}); err == nil {
		t.Error("a file that is not a library was read")
	}
}
