package config

import (
	"strings"
	"testing"
)

const sha40 = "0123456789abcdef0123456789abcdef01234567"
const sha64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestValidateAcceptsValidFixture(t *testing.T) {
	c := mustParseValid(t)
	if err := Validate(c); err != nil {
		t.Fatalf("Validate(valid fixture): %v", err)
	}
}

func TestValidateAcceptsLongBaseCommitAndEmptyPublicKey(t *testing.T) {
	src := validFixtureTOML
	src = strings.Replace(src, sha40, sha64, 1)
	src = strings.Replace(src, `public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="`, `public_key = ""`, 1)
	c, err := Parse([]byte(src))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if err := Validate(c); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

func TestValidateRejectsInvalidConfigs(t *testing.T) {
	tests := []struct {
		name string
		src  []byte
		want string
	}{
		{"empty project id", mustReplace(validFixtureTOML, `id = "body-harvest"`, `id = ""`), "project.id"},
		{"uppercase project id", mustReplace(validFixtureTOML, `id = "body-harvest"`, `id = "BodyHarvest"`), "project.id"},
		{"project id with space", mustReplace(validFixtureTOML, `id = "body-harvest"`, `id = "body harvest"`), "project.id"},
		{"project id leading dash", mustReplace(validFixtureTOML, `id = "body-harvest"`, `id = "-body"`), "project.id"},
		{"http repo", mustReplace(validFixtureTOML, "https://github.com", "http://github.com"), "project.repo"},
		{"repo not a url", mustReplace(validFixtureTOML, `"https://github.com/jaytheham/body-harvest-decompilation"`, `"not-a-url"`), "project.repo"},
		{"repo no host", mustReplace(validFixtureTOML, "https://github.com", "https://"), "project.repo"},
		{"base commit too short", mustReplace(validFixtureTOML, sha40, sha40[:39]), "project.base_commit"},
		{"base commit non hex", mustReplace(validFixtureTOML, sha40, strings.Repeat("g", 40)), "project.base_commit"},
		{"rom name slash", mustReplace(validFixtureTOML, `name = "baserom.us.z64"`, `name = "roms/baserom.us.z64"`), "rom.name"},
		{"rom name backslash", mustReplace(validFixtureTOML, `name = "baserom.us.z64"`, `name = "roms\\baserom.us.z64"`), "rom.name"},
		{"rom sha short", mustReplace(validFixtureTOML, strings.Repeat("1", 64), "abc"), "rom.sha256"},
		{"rom sha non hex", mustReplace(validFixtureTOML, strings.Repeat("1", 64), strings.Repeat("z", 64)), "rom.sha256"},
		{"http server", mustReplace(validFixtureTOML, "https://pah.example.com", "http://pah.example.com"), "server.url"},
		{"server url not a url", mustReplace(validFixtureTOML, `"https://pah.example.com"`, `"localhost"`), "server.url"},
		{"public key bad base64", mustReplace(validFixtureTOML, `public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="`, `public_key = "!!!"`), "server.public_key"},
		{"public key wrong length", mustReplace(validFixtureTOML, `public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="`, `public_key = "AQ=="`), "server.public_key"},
		{"bad toolchain mode", mustReplace(validFixtureTOML, `mode = "local"`, `mode = "remote"`), "toolchain.mode"},
		{"absolute compiler dir", mustReplace(validFixtureTOML, `compiler_dir = "tools/ido5.3_recomp"`, `compiler_dir = "/tools/ido5.3_recomp"`), "toolchain.compiler_dir"},
		{"windows absolute compiler dir", mustReplace(validFixtureTOML, `compiler_dir = "tools/ido5.3_recomp"`, `compiler_dir = "C:\\tools\\ido5.3_recomp"`), "toolchain.compiler_dir"},
		{"compiler dir dot dot", mustReplace(validFixtureTOML, `compiler_dir = "tools/ido5.3_recomp"`, `compiler_dir = "tools/../secret"`), "toolchain.compiler_dir"},
		{"compiler dir sha short", mustReplace(validFixtureTOML, strings.Repeat("2", 64), "deadbeef"), "toolchain.compiler_dir_sha256"},
		{"extra asset with slash", mustReplace(validFixtureTOML, `"mips-linux-gnu", "splat"`, `"../secret", "splat"`), "toolchain.extra_assets"},
		{"extra asset with dotdot", mustReplace(validFixtureTOML, `"mips-linux-gnu", "splat"`, `"foo..bar", "splat"`), "toolchain.extra_assets"},
		{"manifest with slash", mustReplace(validFixtureTOML, `manifest = "assets.json"`, `manifest = ".reddington/assets.json"`), "assets.manifest"},
		{"manifest with backslash", mustReplace(validFixtureTOML, `manifest = "assets.json"`, `manifest = "assets\\manifest.json"`), "assets.manifest"},
		{"empty build command", mustReplace(validFixtureTOML, `command = "make -j{n} VERSION=us QUIET=1"`, `command = ""`), "build.command"},
		{"empty verify command", mustReplace(validFixtureTOML, `verify_command = "make verify"`, `verify_command = ""`), "build.verify_command"},
		{"bad match gate", mustReplace(validFixtureTOML, `match_gate = "rom-sha1"`, `match_gate = "sha1"`), "build.match_gate"},
		{"empty generators", mustReplace(validFixtureTOML, `generators = ["permute"]`, `generators = []`), "work.generators"},
		{"unknown generator", mustReplace(validFixtureTOML, `"permute"]`, `"permute", "solve:quantum"]`), "work.generators"},
		{"zero shard count", mustReplace(validFixtureTOML, "shard_count = 512", "shard_count = 0"), "work.shard_count"},
		{"negative shard count", mustReplace(validFixtureTOML, "shard_count = 512", "shard_count = -1"), "work.shard_count"},
		{"non hex salt", mustReplace(validFixtureTOML, `salt = "0123456789abcdef"`, `salt = "xyz"`), "work.salt"},
		{"empty salt", mustReplace(validFixtureTOML, `salt = "0123456789abcdef"`, `salt = ""`), "work.salt"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Parse(tc.src)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			err = Validate(c)
			if err == nil {
				t.Fatalf("Validate accepted invalid config: %+v", c)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not mention %q", err, tc.want)
			}
		})
	}
}

func TestValidateRejectsNilConfig(t *testing.T) {
	if err := Validate(nil); err == nil {
		t.Fatal("Validate(nil) succeeded")
	}
}

func TestValidateAcceptsImplementedSolveGenerators(t *testing.T) {
	for _, name := range []string{
		"solve:regs", "solve:types", "solve:addr", "solve:rodata",
		"solve:literals", "solve:loops", "solve:model", "solve:args",
	} {
		t.Run(name, func(t *testing.T) {
			c := mustParseValid(t)
			c.Work.Generators = []string{name}
			if err := Validate(c); err != nil {
				t.Fatalf("Validate rejected implemented generator %q: %v", name, err)
			}
		})
	}
}

func TestValidateRejectsUnimplementedGenerators(t *testing.T) {
	for _, name := range []string{"mine-diffs", "nm-sweep", "solve:quantum", "solve:pool", "solve:auto"} {
		t.Run(name, func(t *testing.T) {
			c := mustParseValid(t)
			c.Work.Generators = []string{name}
			if err := Validate(c); err == nil {
				t.Fatalf("Validate accepted unimplemented generator %q", name)
			}
		})
	}
}
