package projectcheck

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/config"
)

const (
	functionsText = "[[function]]\nname = \"fn_a\"\nsource = \"src/a.cpp\"\naddress = \"0x00401000\"\nsize = 6\nflags = \"-3\"\n"
	openText      = "[[function]]\nname = \"fn_b\"\nsource = \"src/b.cpp\"\naddress = \"0x00402000\"\ngap = 16\n"
	symbolsText   = "[[symbol]]\nname = \"g\"\naddress = \"0x00403000\"\n"
)

// The [work] lines that name each list. The config pins no digest of a list.
const (
	nameFunctions = "functions = \"functions.toml\"\n"
	nameOpen      = "open = \"open.toml\"\n"
	nameSymbols   = "symbols = \"symbols.toml\"\n"
)

// project is a checkout under construction: the config's [work] table and the files written next to it.
type project struct {
	work  string
	files map[string]string
	// url is the committed server.url; empty is a public one. rom makes it a ROM-gate project.
	url string
	rom bool
}

// complete is a project that passes: a function list and an open list, and a public server URL.
func complete() project {
	return project{
		work:  nameFunctions + nameOpen,
		files: map[string]string{"functions.toml": functionsText, "open.toml": openText},
	}
}

// write lays the project out as a checkout and returns its root.
func (p project) write(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, FolderName)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	target := fmt.Sprintf("[target]\nkind = \"pe-exe\"\nname = \"WIDGET.EXE\"\nsha256 = [%q]\n", strings.Repeat("1", 64))
	gateName, generators := "func-bytes", "flags"
	if p.rom {
		target = fmt.Sprintf("[rom]\nname = \"game.rom\"\nsha256 = [%q]\n", strings.Repeat("1", 64))
		gateName, generators = "rom-sha1", "permute"
	}
	url := p.url
	if url == "" {
		url = "https://coordinator.example.org"
	}
	doc := fmt.Sprintf(`[project]
id = "check-project"
repo = "https://github.com/example/check-decomp"
base_commit = "0123456789abcdef0123456789abcdef01234567"

%s
[server]
url = %q

[toolchain]
mode = "local"
compiler_id = "borland-cpp-4.5"
compiler_dir = ".reddington/tools/bcc45"
compiler_dir_sha256 = %q

[assets]
manifest = "assets.json"

[build]
command = "gate"
verify_command = "gate --function {function}"
match_gate = %q

[work]
generators = [%q]
shard_count = 1
salt = "0123456789abcdef"
%s`, target, url, strings.Repeat("2", 64), gateName, generators, p.work)
	files := map[string]string{ConfigFileName: doc}
	for name, text := range p.files {
		files[name] = text
	}
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestACompleteProjectPasses(t *testing.T) {
	if _, err := Checkout(complete().write(t), config.Options{}); err != nil {
		t.Fatal(err)
	}
}

func TestARomGateProjectWithNoListsPassesButAListItNamesIsChecked(t *testing.T) {
	rom := project{rom: true, files: map[string]string{}}
	if _, err := Checkout(rom.write(t), config.Options{}); err != nil {
		t.Fatalf("a ROM project with no lists: %v", err)
	}
	named := project{rom: true, work: nameOpen, files: map[string]string{}}
	if _, err := Checkout(named.write(t), config.Options{}); err == nil || !strings.Contains(err.Error(), "work.open") {
		t.Fatalf("a named list that is missing: %v", err)
	}
}

func TestACommittedServerURLOnAPrivateHostIsRefused(t *testing.T) {
	// The addresses are joined at run time, so that no address literal is written in a file that is published.
	addr := func(parts ...string) string { return "https://" + strings.Join(parts, ".") }
	for _, url := range []string{"https://localhost:7071", "https://coordinator", addr("127", "0", "0", "1") + ":7071",
		addr("10", "1", "2", "3"), addr("192", "168", "1", "5"), "https://[::1]:7071"} {
		p := complete()
		p.url = url
		if _, err := Checkout(p.write(t), config.Options{}); err == nil || !strings.Contains(err.Error(), "server.url") {
			t.Errorf("%s: error = %v", url, err)
		}
	}
	p := complete()
	p.url = "https://reddington.example.org:7071"
	if _, err := Checkout(p.write(t), config.Options{}); err != nil {
		t.Fatalf("a public host: %v", err)
	}
}

func TestTheCoordinatorsOwnConfigMayNameItsLANAddress(t *testing.T) {
	// The coordinator checks its host copy of the config with Config, and that copy names the coordinator on the LAN.
	p := complete()
	p.url = "https://" + strings.Join([]string{"192", "168", "1", "5"}, ".") + ":7071"
	root := p.write(t)
	if _, err := Config(ConfigPath(root), config.Options{}); err != nil {
		t.Fatalf("a host config with a LAN server.url: %v", err)
	}
	if _, err := Checkout(root, config.Options{}); err == nil || !strings.Contains(err.Error(), "server.url") {
		t.Fatalf("the same file committed: %v", err)
	}
}

func TestAProjectWithASymbolMapPasses(t *testing.T) {
	p := complete()
	p.work += nameSymbols
	p.files["symbols.toml"] = symbolsText
	if _, err := Checkout(p.write(t), config.Options{}); err != nil {
		t.Fatal(err)
	}
}

func TestEachFaultIsRefusedAndNamed(t *testing.T) {
	cases := []struct {
		name string
		edit func(p *project)
		want string
	}{
		{"function list not named", func(p *project) { p.work = nameOpen }, "needs a function list"},
		{"open list not named", func(p *project) { p.work = nameFunctions }, "work.open: the config must name it"},
		{"function list missing", func(p *project) { delete(p.files, "functions.toml") }, "work.functions"},
		{"open list missing", func(p *project) { delete(p.files, "open.toml") }, "work.open"},
		{"function list that does not parse", func(p *project) { p.files["functions.toml"] = "not toml [" }, "parse function list"},
		{"open list that does not parse", func(p *project) { p.files["open.toml"] = "not toml [" }, "work.open"},
		{"named symbol map missing", func(p *project) { p.work += nameSymbols }, "work.symbols"},
		{"a retired list pin", func(p *project) {
			p.work += fmt.Sprintf("functions_sha256 = %q\n", strings.Repeat("3", 64))
		}, "work.functions_sha256: the config no longer pins the lists"},
	}
	for _, tc := range cases {
		p := complete()
		tc.edit(&p)
		_, err := Checkout(p.write(t), config.Options{})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want one naming %q", tc.name, err, tc.want)
		}
	}
}

func TestAllProblemsAreReportedTogether(t *testing.T) {
	p := complete()
	delete(p.files, "functions.toml")
	delete(p.files, "open.toml")
	_, err := Checkout(p.write(t), config.Options{})
	if err == nil || !strings.Contains(err.Error(), "work.functions") || !strings.Contains(err.Error(), "work.open") {
		t.Fatalf("error = %v", err)
	}
}

// mapReader reads the files of a map, the way a git commit is read.
func mapReader(files map[string]string) ReadFunc {
	return func(name string) ([]byte, error) {
		text, ok := files[name]
		if !ok {
			return nil, fmt.Errorf("no %s", name)
		}
		return []byte(text), nil
	}
}

func TestCheckListsReturnsTheCheckedTextOfEveryNamedList(t *testing.T) {
	p := complete()
	p.work += nameSymbols
	p.files["symbols.toml"] = symbolsText
	cfg, err := config.Load(ConfigPath(p.write(t)))
	if err != nil {
		t.Fatal(err)
	}
	lists, err := CheckLists(cfg, mapReader(p.files))
	if err != nil {
		t.Fatal(err)
	}
	if string(lists.Functions) != functionsText || string(lists.Open) != openText || string(lists.Symbols) != symbolsText {
		t.Fatalf("lists = %+v", lists)
	}
}

func TestCheckListsNamesEveryProblemAndKeepsNoListOfAFailedCheck(t *testing.T) {
	p := complete()
	cfg, err := config.Load(ConfigPath(p.write(t)))
	if err != nil {
		t.Fatal(err)
	}
	lists, err := CheckLists(cfg, mapReader(map[string]string{"functions.toml": "not toml ["}))
	if err == nil || !strings.Contains(err.Error(), "work.functions") || !strings.Contains(err.Error(), "parse function list") ||
		!strings.Contains(err.Error(), "work.open") {
		t.Fatalf("error = %v", err)
	}
	if lists.Functions != nil || lists.Open != nil {
		t.Fatalf("a failed check returned lists: %+v", lists)
	}
}

// A landing changes the lists without touching the config: any list that is present and parses is taken as it is, because
// the config holds nothing to compare it with. Its digest is the coordinator's to serve.
func TestCheckListsTakesAChangedListThatParses(t *testing.T) {
	p := complete()
	cfg, err := config.Load(ConfigPath(p.write(t)))
	if err != nil {
		t.Fatal(err)
	}
	edited := functionsText + "\n[[function]]\nname = \"fn_c\"\nsource = \"src/c.cpp\"\naddress = \"0x00403000\"\nsize = 4\nflags = \"-3\"\n"
	lists, err := CheckLists(cfg, mapReader(map[string]string{"functions.toml": edited, "open.toml": openText}))
	if err != nil || string(lists.Functions) != edited {
		t.Fatalf("CheckLists = %+v, %v", lists, err)
	}
}

func TestConfigListsReturnsTheListsOfTheFolder(t *testing.T) {
	p := complete()
	_, lists, err := ConfigLists(ConfigPath(p.write(t)), config.Options{})
	if err != nil || string(lists.Functions) != functionsText || string(lists.Open) != openText || lists.Symbols != nil {
		t.Fatalf("ConfigLists = %+v, %v", lists, err)
	}
}

func TestConfigOnlyReadsNoList(t *testing.T) {
	p := complete()
	delete(p.files, "functions.toml")
	delete(p.files, "open.toml")
	root := p.write(t)
	if _, err := ConfigOnly(ConfigPath(root), config.Options{}); err != nil {
		t.Fatalf("a config whose lists are elsewhere: %v", err)
	}
	if _, err := Config(ConfigPath(root), config.Options{}); err == nil {
		t.Fatal("Config did not read the lists")
	}
}

func TestAMissingOrInvalidConfigIsRefused(t *testing.T) {
	if _, err := Checkout(t.TempDir(), config.Options{}); err == nil || !strings.Contains(err.Error(), ConfigFileName) {
		t.Fatalf("a checkout with no config: %v", err)
	}
	root := complete().write(t)
	if err := os.WriteFile(ConfigPath(root), []byte("[project]\nid = \"x\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Checkout(root, config.Options{}); err == nil {
		t.Fatal("an invalid config passed")
	}
}
