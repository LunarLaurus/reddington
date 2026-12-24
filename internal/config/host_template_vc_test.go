package config

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// vcTemplate is what one Visual C++ project's host config template must pin.
type vcTemplate struct {
	dir, id, exe, targetSHA, compilerSHA, profile, extraArgs, compilerID string
}

var vcTemplates = []vcTemplate{
	{"swat2", "swat2-decomp", "SWAT.EXE", "5f537db0e7a1a3c3a3e95597f9c64a949e9905ae68daaca687aa4305201fe47c",
		"11afc520c3fbe46a3d18be9084e445142af7410d2e54b7079ca2962dca4ce4d5", "msvc-5.0-sp3",
		"--symbols-from-names --include-dir include", "msvc-5.0-sp3"},
	{"simant", "simant-decomp", "SIMANT.EXE", "4036518e1a80070dcc7f629c9beec94011b18eeb812c48cd6aa1b7bcefe35729",
		"11afc520c3fbe46a3d18be9084e445142af7410d2e54b7079ca2962dca4ce4d5", "msvc-5.0-sp3", "--symbols-from-names",
		"msvc-5.0-sp3"},
	{"true-love", "true-love-decomp", "T_LOVE95.EXE", "d76603ac149d9d11f89eb1f30b696575353be44e247306971da771b3c77852ad",
		"ac402d33ff4ba0867afa25f3ba00a57cb4a667e6648c0db559589e32b514b26a", "msvc-6.0-8168", "--symbols-from-names",
		"msvc-6.0-8168"},
}

// Each Visual C++ host config template is a real config once its four placeholders are replaced: it must parse and validate,
// pin the target and the compiler tree, name the compiler profile and declare only the function-scoped generators.
func TestTheVisualCppHostConfigTemplatesValidateOnceFilledIn(t *testing.T) {
	for _, vc := range vcTemplates {
		t.Run(vc.dir, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "templates", vc.dir, "config.toml.template"))
			if err != nil {
				t.Fatal(err)
			}
			text := string(raw)
			want := map[string]bool{"<SERVER_URL>": true, "<BASE_COMMIT>": true, "<FUNCTIONS_SHA256>": true, "<OPEN_SHA256>": true}
			if vc.dir == "swat2" {
				// SWAT 2 pins a symbol map that holds the run-time library's frame handler, which no function name spells.
				want["<SYMBOLS_SHA256>"] = true
			}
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
				"<FUNCTIONS_SHA256>", strings.Repeat("b", 64), "<OPEN_SHA256>", strings.Repeat("c", 64), "<SYMBOLS_SHA256>", strings.Repeat("d", 64)).Replace(text)
			c, err := Parse([]byte(filled))
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if err := Validate(c); err != nil {
				t.Fatalf("Validate: %v", err)
			}
			if c.Project.ID != vc.id || c.Target == nil || c.Target.Name != vc.exe || len(c.Target.Hashes) != 1 ||
				c.Target.Hashes[0] != vc.targetSHA {
				t.Fatalf("project %q, target = %+v", c.Project.ID, c.Target)
			}
			if c.Toolchain.CompilerDirSHA256 != vc.compilerSHA || c.Toolchain.Runner != RunnerWine || c.Toolchain.CompilerID != vc.compilerID {
				t.Fatalf("toolchain = %+v", c.Toolchain)
			}
			for name, cmd := range map[string]string{"command": c.Build.Command, "verify_command": c.Build.VerifyCommand} {
				if !strings.Contains(cmd, "--compiler "+vc.profile+" ") || !strings.Contains(cmd, vc.extraArgs) {
					t.Errorf("build.%s lacks the profile or %q: %s", name, vc.extraArgs, cmd)
				}
			}
			for _, flag := range []string{"--flags-from-header", "--max-masked 0", "--strict-paths", "--functions-sha256 {functions_sha256}"} {
				if !strings.Contains(c.Build.VerifyCommand, flag) {
					t.Errorf("build.verify_command lacks %s: %s", flag, c.Build.VerifyCommand)
				}
			}
			if (vc.dir == "swat2") != (c.Work.Symbols == "symbols.toml" && c.Work.SymbolsSHA256 == strings.Repeat("d", 64)) ||
				(vc.dir == "swat2") != strings.Contains(c.Build.VerifyCommand, "--symbols {symbols} --symbols-sha256 {symbols_sha256}") {
				t.Errorf("symbol map pin: work %q %q, verify %s", c.Work.Symbols, c.Work.SymbolsSHA256, c.Build.VerifyCommand)
			}
			if strings.Join(c.Work.Generators, ",") != "seeds,flags,author" || c.Work.ShardCount != 1 || c.Work.Open != "open.toml" ||
				c.Work.OpenSHA256 != strings.Repeat("c", 64) || c.Work.Functions != "functions.toml" {
				t.Fatalf("work = %+v", c.Work)
			}
		})
	}
}

// The templates are published with the repository: placeholders for every host-specific name, never an internal host name,
// address or fleet-private path.
func TestVisualCppHostTemplatesNameNoInternalHost(t *testing.T) {
	for _, vc := range vcTemplates {
		raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "templates", vc.dir, "config.toml.template"))
		if err != nil {
			t.Fatal(err)
		}
		checkPublishable(t, vc.dir, string(raw))
	}
}
