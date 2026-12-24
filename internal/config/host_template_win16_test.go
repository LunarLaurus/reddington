package config

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const win16Template = "simantw"

// SimAnt's 16-bit program has a host config template of its own: an NE target, the native compiler runner, the 16-bit gate's
// arguments and only the generators that read a 16-bit program.
func TestTheSixteenBitHostConfigTemplateValidatesOnceFilledIn(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "templates", win16Template, "config.toml.template"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	want := map[string]bool{"<SERVER_URL>": true, "<BASE_COMMIT>": true, "<FUNCTIONS_SHA256>": true, "<OPEN_SHA256>": true,
		"<SYMBOLS_SHA256>": true, "<COMPILER_DIR_SHA256>": true}
	seen := map[string]bool{}
	for _, p := range regexp.MustCompile(`<[A-Z0-9_]+>`).FindAllString(text, -1) {
		if !want[p] {
			t.Errorf("unexpected placeholder %s", p)
		}
		seen[p] = true
	}
	for p := range want {
		if !seen[p] {
			t.Errorf("placeholder %s is missing from the template", p)
		}
	}
	if c, err := Parse([]byte(text)); err == nil {
		if err := Validate(c); err == nil {
			t.Fatal("the template validated with its placeholders still in it")
		}
	}
	filled := strings.NewReplacer("<SERVER_URL>", "https://reddington.example.org", "<BASE_COMMIT>", strings.Repeat("a", 40),
		"<FUNCTIONS_SHA256>", strings.Repeat("b", 64), "<OPEN_SHA256>", strings.Repeat("c", 64),
		"<SYMBOLS_SHA256>", strings.Repeat("d", 64), "<COMPILER_DIR_SHA256>", strings.Repeat("e", 64)).Replace(text)
	c, err := Parse([]byte(filled))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if err := Validate(c); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if c.Project.ID != "simant-decomp" || c.Target == nil || c.Target.Kind != TargetKindNEExe || c.Target.Name != "SIMANTW.EXE" ||
		len(c.Target.Hashes) != 1 || c.Target.Hashes[0] != "49264b2651754ed3884149e1764e41d9b91294d14ed0b88e0bf4737a63671cc4" {
		t.Fatalf("project %q, target = %+v", c.Project.ID, c.Target)
	}
	if c.Toolchain.Runner != RunnerNative || c.Toolchain.CompilerID != "msc-7.0" ||
		c.Toolchain.CompilerDirSHA256 != strings.Repeat("e", 64) {
		t.Fatalf("toolchain = %+v", c.Toolchain)
	}
	for name, cmd := range map[string]string{"command": c.Build.Command, "verify_command": c.Build.VerifyCommand} {
		for _, flag := range []string{"--compiler msc-7.0 ", "--symbols {symbols}", "--import-lib {compiler_dir}/"} {
			if !strings.Contains(cmd, flag) {
				t.Errorf("build.%s lacks %q: %s", name, flag, cmd)
			}
		}
	}
	for _, flag := range []string{"--flags-from-header", "--max-masked 0", "--strict-paths", "--functions-sha256 {functions_sha256}",
		"--symbols-sha256 {symbols_sha256}", "--runner {runner}"} {
		if !strings.Contains(c.Build.VerifyCommand, flag) {
			t.Errorf("build.verify_command lacks %s: %s", flag, c.Build.VerifyCommand)
		}
	}
	if strings.Join(c.Work.Generators, ",") != "flags,author" || c.Work.ShardCount != 1 || c.Work.Open != "open_simantw.toml" ||
		c.Work.OpenSHA256 != strings.Repeat("c", 64) || c.Work.Symbols != "symbols_simantw.toml" ||
		c.Work.Functions != "functions_simantw.toml" ||
		c.Work.SymbolsSHA256 != strings.Repeat("d", 64) {
		t.Fatalf("work = %+v", c.Work)
	}
}

func TestTheSixteenBitHostTemplateNamesNoInternalHost(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "templates", win16Template, "config.toml.template"))
	if err != nil {
		t.Fatal(err)
	}
	checkPublishable(t, win16Template, string(raw))
}

func TestAnNEProgramIsATargetKindAndAnUnknownKindIsStillRefused(t *testing.T) {
	if !containsString(AllowedTargetKinds, TargetKindNEExe) || !containsString(AllowedTargetKinds, TargetKindPEExe) {
		t.Fatalf("AllowedTargetKinds = %v", AllowedTargetKinds)
	}
	if err := validateTarget(Target{Kind: "elf", Name: "G.EXE", Hashes: []string{strings.Repeat("a", 64)}}); err == nil {
		t.Error("an unknown target kind was accepted")
	}
	if err := validateTarget(Target{Kind: TargetKindNEExe, Name: "G.EXE", Hashes: []string{strings.Repeat("a", 64)}}); err != nil {
		t.Errorf("an ne-exe target was refused: %v", err)
	}
}
