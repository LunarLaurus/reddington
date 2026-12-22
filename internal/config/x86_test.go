package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadX86Fixture(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "widget-workshop.toml"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	return string(data)
}

func TestX86FixtureValidates(t *testing.T) {
	c, err := Parse([]byte(loadX86Fixture(t)))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if err := Validate(c); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if c.Target == nil || c.Target.Kind != TargetKindPEExe {
		t.Fatalf("target not parsed: %+v", c.Target)
	}
	if c.Toolchain.Runner != RunnerWine {
		t.Fatalf("runner = %q, want %q", c.Toolchain.Runner, RunnerWine)
	}
	id, err := ProjectID(c)
	if err != nil || !strings.HasPrefix(id, "github-com-lunarlaurus-widget-workshop-decomp-") {
		t.Fatalf("ProjectID = %q, %v", id, err)
	}
}

func TestX86ConfigHashIsStable(t *testing.T) {
	a, err := Parse([]byte(loadX86Fixture(t)))
	if err != nil {
		t.Fatal(err)
	}
	b, err := Parse([]byte(loadX86Fixture(t)))
	if err != nil {
		t.Fatal(err)
	}
	ha, _ := ConfigHash(a)
	hb, _ := ConfigHash(b)
	if ha == "" || ha != hb {
		t.Fatalf("hash not stable: %q vs %q", ha, hb)
	}
}

// TestX86OmittedFieldsLeaveRomConfigsUnchanged proves that a ROM config does not
// serialise any of the new optional fields, so existing hashes cannot move.
func TestX86OmittedFieldsLeaveRomConfigsUnchanged(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "body-harvest.toml"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	canon, err := Canonical(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"[target]", "[agent]", "runner", "functions", "functions_sha256"} {
		if strings.Contains(string(canon), field) {
			t.Errorf("ROM config canonical bytes contain %q", field)
		}
	}
}

func TestX86Rejects(t *testing.T) {
	base := loadX86Fixture(t)
	cases := []struct {
		name    string
		mutate  func(string) string
		wantErr string
	}{
		{"both rom and target", func(s string) string {
			return s + "\n[rom]\nname = \"a.rom\"\nsha256 = [\"" + strings.Repeat("a", 64) + "\"]\n"
		}, "mutually exclusive"},
		{"unknown target kind", func(s string) string { return strings.Replace(s, `kind = "pe-exe"`, `kind = "elf"`, 1) }, "target.kind"},
		{"target path name", func(s string) string { return strings.Replace(s, `name = "WIDGET.EXE"`, `name = "a/WIDGET.EXE"`, 1) }, "target.name"},
		{"short target hash", func(s string) string {
			return strings.Replace(s, "36eaaf6e37bbfe4a2a9400360953cbc24939e555b65ed1ecd4bae07d3c0f2f9c", "36eaaf", 1)
		}, "target.sha256"},
		{"func gate without target", func(s string) string {
			i := strings.Index(s, "[target]")
			j := strings.Index(s, "[server]")
			return s[:i] + s[j:]
		}, "needs a [target]"},
		{"target with rom gate", func(s string) string { return strings.Replace(s, `"func-bytes"`, `"rom-sha1"`, 1) }, "needs match_gate"},
		{"func gate without function list", func(s string) string {
			s = strings.Replace(s, `functions = "functions.toml"`+"\n", "", 1)
			return strings.Replace(s, `functions_sha256 = "2222222222222222222222222222222222222222222222222222222222222222"`+"\n", "", 1)
		}, "pinned function list"},
		{"functions without hash", func(s string) string {
			return strings.Replace(s, `functions_sha256 = "2222222222222222222222222222222222222222222222222222222222222222"`+"\n", "", 1)
		}, "both or neither"},
		{"functions path", func(s string) string {
			return strings.Replace(s, `functions = "functions.toml"`, `functions = "../functions.toml"`, 1)
		}, "work.functions"},
		{"bad runner", func(s string) string { return strings.Replace(s, `runner = "wine"`, `runner = "docker"`, 1) }, "toolchain.runner"},
		{"bad agent mcp", func(s string) string { return strings.Replace(s, `mcp = "suggested"`, `mcp = "required"`, 1) }, "agent.mcp"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Parse([]byte(tc.mutate(base)))
			if err == nil {
				err = Validate(c)
			}
			if err == nil {
				t.Fatalf("expected an error containing %q, got none", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestX86AgentDefaultsWhenOmitted(t *testing.T) {
	s := loadX86Fixture(t)
	i := strings.Index(s, "[agent]")
	c, err := Parse([]byte(s[:i]))
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(c); err != nil {
		t.Fatalf("an omitted [agent] table must validate: %v", err)
	}
	if c.Agent != nil {
		t.Fatalf("Agent = %+v, want nil", c.Agent)
	}
}

// TestX86FlagsGeneratorIsAllowed proves the x86 switch-set generator may be declared by a project.
func TestX86FlagsGeneratorIsAllowed(t *testing.T) {
	c, err := Parse([]byte(loadX86Fixture(t)))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Work.Generators) != 1 || c.Work.Generators[0] != "flags" {
		t.Fatalf("the fixture declares %v, want [flags]", c.Work.Generators)
	}
	if err := Validate(c); err != nil {
		t.Fatalf("flags was rejected: %v", err)
	}
}

func TestTheAuthorGeneratorIsAllowed(t *testing.T) {
	doc := strings.Replace(loadX86Fixture(t), `generators = ["flags"]`, `generators = ["author", "flags"]`, 1)
	c, err := Parse([]byte(doc))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if err := Validate(c); err != nil {
		t.Fatalf("a project that lists the author generator: %v", err)
	}
	if !containsString(AllowedGenerators, "author") {
		t.Fatalf("author is not in %v", AllowedGenerators)
	}
}

func TestAProjectMayPinAnOpenFunctionList(t *testing.T) {
	good := strings.Replace(loadX86Fixture(t), `salt = "0b5e11"`, "salt = \"0b5e11\"\nopen = \"open.toml\"\nopen_sha256 = \""+strings.Repeat("4", 64)+"\"", 1)
	c, err := Parse([]byte(good))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if err := Validate(c); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if c.Work.Open != "open.toml" || c.Work.OpenSHA256 != strings.Repeat("4", 64) {
		t.Fatalf("work = %+v", c.Work)
	}
	for name, doc := range map[string]string{
		"open without a pin": strings.Replace(loadX86Fixture(t), `salt = "0b5e11"`, "salt = \"0b5e11\"\nopen = \"open.toml\"", 1),
		"a pin without open": strings.Replace(loadX86Fixture(t), `salt = "0b5e11"`, "salt = \"0b5e11\"\nopen_sha256 = \""+strings.Repeat("4", 64)+"\"", 1),
		"a path":             strings.Replace(good, `open = "open.toml"`, `open = "../open.toml"`, 1),
		"a short pin":        strings.Replace(good, strings.Repeat("4", 64), "abcd", 1),
	} {
		c, err := Parse([]byte(doc))
		if err == nil {
			err = Validate(c)
		}
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestOpenListFieldsDoNotChangeTheHashOfAConfigWithoutThem(t *testing.T) {
	a, err := Parse([]byte(loadX86Fixture(t)))
	if err != nil {
		t.Fatal(err)
	}
	h1, _ := ConfigHash(a)
	b, _ := Parse([]byte(loadX86Fixture(t)))
	b.Work.Open, b.Work.OpenSHA256 = "", ""
	h2, _ := ConfigHash(b)
	if h1 != h2 {
		t.Fatalf("an unset open list changed the config hash: %s vs %s", h1, h2)
	}
}

// A func-bytes project is matched one function at a time. The permute and solve generators rewrite arbitrary files of the
// tree, and the gate only compiles the function's own source, so every such candidate would score "match" without having
// changed that source. Only the function-scoped generators may be declared.
func TestFuncBytesProjectRefusesTreeWideGenerators(t *testing.T) {
	for _, kind := range []string{"permute", "solve:regs", "solve:types", "solve:model"} {
		t.Run(kind, func(t *testing.T) {
			doc := strings.Replace(loadX86Fixture(t), `generators = ["flags"]`, `generators = ["flags", "`+kind+`"]`, 1)
			c, err := Parse([]byte(doc))
			if err == nil {
				err = Validate(c)
			}
			if err == nil {
				t.Fatalf("a func-bytes project declaring %q was accepted", kind)
			}
			for _, want := range []string{"work.generators", kind, "func-bytes", "flags", "author"} {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("error %q does not mention %q", err, want)
				}
			}
		})
	}
}

func TestFuncBytesProjectMayDeclareFlagsAndAuthor(t *testing.T) {
	doc := strings.Replace(loadX86Fixture(t), `generators = ["flags"]`, `generators = ["author", "flags"]`, 1)
	c, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(c); err != nil {
		t.Fatalf("flags and author were refused: %v", err)
	}
}

func TestRomProjectsKeepTheTreeWideGenerators(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "body-harvest.toml"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(c); err != nil {
		t.Fatalf("the ROM fixture, which declares permute, was refused: %v", err)
	}
}

func TestAProjectMayPinASymbolMap(t *testing.T) {
	good := strings.Replace(loadX86Fixture(t), `salt = "0b5e11"`, "salt = \"0b5e11\"\nsymbols = \"symbols.toml\"\nsymbols_sha256 = \""+strings.Repeat("5", 64)+"\"", 1)
	c, err := Parse([]byte(good))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if err := Validate(c); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if c.Work.Symbols != "symbols.toml" || c.Work.SymbolsSHA256 != strings.Repeat("5", 64) {
		t.Fatalf("work = %+v", c.Work)
	}
	for name, doc := range map[string]string{
		"symbols without a pin": strings.Replace(loadX86Fixture(t), `salt = "0b5e11"`, "salt = \"0b5e11\"\nsymbols = \"symbols.toml\"", 1),
		"a pin without symbols": strings.Replace(loadX86Fixture(t), `salt = "0b5e11"`, "salt = \"0b5e11\"\nsymbols_sha256 = \""+strings.Repeat("5", 64)+"\"", 1),
		"a path":                strings.Replace(good, `symbols = "symbols.toml"`, `symbols = "../symbols.toml"`, 1),
		"a short pin":           strings.Replace(good, strings.Repeat("5", 64), "abcd", 1),
	} {
		c, err := Parse([]byte(doc))
		if err == nil {
			err = Validate(c)
		}
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSymbolMapFieldsDoNotChangeTheHashOfAConfigWithoutThem(t *testing.T) {
	a, err := Parse([]byte(loadX86Fixture(t)))
	if err != nil {
		t.Fatal(err)
	}
	h1, _ := ConfigHash(a)
	b, _ := Parse([]byte(loadX86Fixture(t)))
	b.Work.Symbols, b.Work.SymbolsSHA256 = "", ""
	h2, _ := ConfigHash(b)
	if h1 != h2 {
		t.Fatalf("an unset symbol map changed the config hash: %s vs %s", h1, h2)
	}
	b.Work.Symbols, b.Work.SymbolsSHA256 = "symbols.toml", strings.Repeat("5", 64)
	if h3, _ := ConfigHash(b); h3 == h1 {
		t.Fatal("a pinned symbol map does not change the config hash")
	}
}
