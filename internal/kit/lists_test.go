package kit

import (
	"strings"
	"testing"

	"reddington/internal/projectcheck"
)

func TestAddListsServesTheListsItIsGivenAndSetListsReplacesThem(t *testing.T) {
	cfgPath, hash := writeProject(t, twoFunctions)
	src := NewSource(nil)
	// The list the folder holds is not read: the text the caller gives is the project's list.
	one := "[[function]]\nname = \"fn_a\"\nsource = \"src/a.cpp\"\naddress = \"0x00401000\"\nsize = 6\nflags = \"-3\"\n"
	if err := src.AddLists("kit-project", cfgPath, hash, projectcheck.Lists{Functions: []byte(one)}); err != nil {
		t.Fatal(err)
	}
	if page, _, ok := src.Page("kit-project"); !ok || !strings.Contains(page, progress(0, 0, 0, 1)) {
		t.Fatalf("page = %q, ok %v", page, ok)
	}
	if err := src.SetLists("kit-project", projectcheck.Lists{Functions: []byte(twoFunctions)}); err != nil {
		t.Fatal(err)
	}
	if page, _, _ := src.Page("kit-project"); !strings.Contains(page, progress(0, 0, 0, 2)) {
		t.Fatalf("after SetLists: page = %q", page)
	}
}

func TestSetListsKeepsTheOldListsWhenTheNewOnesDoNotParseOrTheProjectIsUnknown(t *testing.T) {
	cfgPath, hash := writeProject(t, twoFunctions)
	src := NewSource(nil)
	if err := src.Add("kit-project", cfgPath, hash); err != nil {
		t.Fatal(err)
	}
	if err := src.SetLists("kit-project", projectcheck.Lists{Functions: []byte("not toml [")}); err == nil {
		t.Fatal("a list that does not parse was installed")
	}
	if page, _, _ := src.Page("kit-project"); !strings.Contains(page, progress(0, 0, 0, 2)) {
		t.Fatalf("the old lists were lost: %q", page)
	}
	if err := src.SetLists("nobody", projectcheck.Lists{}); err == nil {
		t.Fatal("lists were installed for a project that is not served")
	}
}

func TestAddListsRefusesAConfigThatIsNotTheRegisteredOne(t *testing.T) {
	cfgPath, _ := writeProject(t, twoFunctions)
	src := NewSource(nil)
	if err := src.AddLists("kit-project", cfgPath, strings.Repeat("e", 64), projectcheck.Lists{}); err == nil ||
		!strings.Contains(err.Error(), "hash") {
		t.Fatalf("a config with another hash: %v", err)
	}
	if err := src.AddLists("other", cfgPath, strings.Repeat("e", 64), projectcheck.Lists{}); err == nil {
		t.Fatal("a config of another project was served")
	}
}
