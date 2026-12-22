package verify

import (
	"testing"

	"reddington/internal/config"
)

func testConfig() *config.Config {
	return &config.Config{
		Project: config.Project{
			ID:         "body-harvest",
			Repo:       "https://github.com/jaytheham/body-harvest-decompilation",
			BaseCommit: "0123456789abcdef0123456789abcdef01234567",
		},
		ROM: config.ROM{
			Name:   "baserom.us.z64",
			Hashes: []string{"1111111111111111111111111111111111111111111111111111111111111111"},
		},
		Server: config.Server{
			URL:       "https://pah.example.com",
			PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		},
		Toolchain: config.Toolchain{
			Mode:              "local",
			CompilerDir:       "tools/ido5.3_recomp",
			CompilerDirSHA256: "2222222222222222222222222222222222222222222222222222222222222222",
			ExtraAssets:       []string{"mips-linux-gnu", "splat"},
		},
		Assets: config.Assets{Manifest: "assets.json"},
		Build: config.Build{
			Command:       "make -j4 VERSION=us QUIET=1",
			VerifyCommand: "make verify",
			MatchGate:     "rom-sha1",
		},
		Work: config.Work{
			Generators: []string{"permute"},
			ShardCount: 512,
			Salt:       "0123456789abcdef",
		},
	}
}

func TestInputFromConfigUsesDeclaredGateAndHash(t *testing.T) {
	c := testConfig()
	in, err := InputFromConfig(c, "job-1", "row-1", "/tmp/tree", "/tmp/tree/tools/ido5.3_recomp", map[string][]byte{"src.c": []byte("int x;\n")}, true)
	if err != nil {
		t.Fatal(err)
	}
	if in.VerifyCommand != "make verify" {
		t.Fatalf("verify command = %q", in.VerifyCommand)
	}
	if in.ToolchainSHA256 != c.Toolchain.CompilerDirSHA256 {
		t.Fatalf("toolchain hash = %q", in.ToolchainSHA256)
	}
	wantHash, err := config.ConfigHash(c)
	if err != nil {
		t.Fatal(err)
	}
	if in.ConfigHash != wantHash {
		t.Fatalf("config hash = %q want %q", in.ConfigHash, wantHash)
	}
	if !in.ContributorMatch {
		t.Fatal("match claim lost")
	}
}

func TestInputFromConfigRejectsInvalidConfig(t *testing.T) {
	c := testConfig()
	c.Work.ShardCount = 0
	if _, err := InputFromConfig(c, "j", "r", "/tmp", "/tmp/tools", map[string][]byte{"a.c": {}}, true); err == nil {
		t.Fatal("invalid config accepted")
	}
}
