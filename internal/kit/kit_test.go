package kit

import (
	"strings"
	"testing"

	"reddington/internal/config"
)

func testConfig() *config.Config {
	c := &config.Config{}
	c.Project = config.Project{ID: "widget-workshop-decomp", Repo: "https://github.com/example/ww", BaseCommit: "abc"}
	c.Target = &config.Target{Kind: config.TargetKindPEExe, Name: "WIDGET.EXE", Hashes: []string{"aa"}}
	c.Server.URL = "https://reddington.example.org"
	c.Toolchain.CompilerID = "borland-cpp-4.5"
	c.Build.MatchGate = config.MatchGateFuncBytes
	c.Work.Generators = []string{"permute", "flags"}
	return c
}

func TestAgentsMDNamesTheProjectServerAndGenerators(t *testing.T) {
	k := Build(testConfig(), Stats{Matched: 148, MatchedBytes: 2487, Open: 1042})
	for _, want := range []string{"widget-workshop-decomp", "https://reddington.example.org", "WIDGET.EXE",
		"borland-cpp-4.5", "permute", "flags", "148", "1042"} {
		if !strings.Contains(k.AgentsMD, want) {
			t.Errorf("agents.md lacks %q", want)
		}
	}
}

func TestAgentsMDListsTheSixToolsWhenMCPIsSuggested(t *testing.T) {
	k := Build(testConfig(), Stats{})
	for _, tool := range []string{"status", "list_bands", "claim", "packet", "submit", "giveup"} {
		if !strings.Contains(k.AgentsMD, "`"+tool+"`") {
			t.Errorf("agents.md does not list tool %q", tool)
		}
	}
	if strings.Contains(k.AgentsMD, "/mcp") {
		t.Error("agents.md points at a /mcp URL; the bridge is a local program")
	}
	for _, want := range []string{"reddington-mcp --server https://reddington.example.org", "--key <the server public key>", "--identity"} {
		if !strings.Contains(k.AgentsMD, want) {
			t.Errorf("agents.md lacks %q", want)
		}
	}
}

func TestAConfigWithoutAServerURLNamesAPlaceholderForTheCoordinator(t *testing.T) {
	c := testConfig()
	c.Server.URL = ""
	k := Build(c, Stats{})
	for _, want := range []string{"Coordinator: <the coordinator's URL>", "reddington-mcp --server <the coordinator's URL>"} {
		if !strings.Contains(k.AgentsMD, want) {
			t.Errorf("AGENTS.md lacks %q:\n%s", want, k.AgentsMD)
		}
	}
	if strings.Contains(k.AgentsMD, "--server  ") || strings.Contains(k.AgentsMD, "Coordinator: \n") {
		t.Errorf("AGENTS.md leaves the coordinator blank:\n%s", k.AgentsMD)
	}
}

func TestTheBridgeCommandCarriesThePinnedServerKeyWhenTheConfigHasOne(t *testing.T) {
	c := testConfig()
	c.Server.PublicKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	k := Build(c, Stats{})
	if !strings.Contains(k.AgentsMD, "--key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=") || strings.Contains(k.AgentsMD, "<the server public key>") {
		t.Errorf("the bridge command does not use the config's public key:\n%s", k.AgentsMD)
	}
}

func TestMCPOffDropsTheRecommendationButKeepsTheHTTPSFlow(t *testing.T) {
	c := testConfig()
	c.Agent = &config.Agent{MCP: "off"}
	k := Build(c, Stats{})
	if strings.Contains(k.AgentsMD, "/mcp") || strings.Contains(k.AgentsMD, "reddington-mcp") {
		t.Error("agents.md mentions MCP although the project turned it off")
	}
	for _, want := range []string{"POST /lease", "POST /result"} {
		if !strings.Contains(k.AgentsMD, want) {
			t.Errorf("agents.md lacks the plain HTTPS call %q", want)
		}
	}
}

func TestAgentsMDStatesTheRulesAgentsMustKeep(t *testing.T) {
	k := Build(testConfig(), Stats{})
	for _, want := range []string{"never bytes or disassembly", "never commit the target", "your own copy of the target"} {
		if !strings.Contains(strings.ToLower(k.AgentsMD), want) {
			t.Errorf("agents.md lacks the rule %q", want)
		}
	}
	if strings.Contains(k.AgentsMD, "\u2014") {
		t.Error("agents.md contains an em dash")
	}
}

func TestVersionIsStableAndChangesWithTheInputs(t *testing.T) {
	a := Build(testConfig(), Stats{Matched: 1})
	b := Build(testConfig(), Stats{Matched: 1})
	if a.Version == "" || a.Version != b.Version {
		t.Fatalf("version not stable: %q vs %q", a.Version, b.Version)
	}
	if c := Build(testConfig(), Stats{Matched: 2}); c.Version == a.Version {
		t.Error("version did not change when the work done changed")
	}
	cfg := testConfig()
	cfg.Work.Generators = []string{"permute"}
	if c := Build(cfg, Stats{Matched: 1}); c.Version == a.Version {
		t.Error("version did not change when the config changed")
	}
	if len(a.Version) != 64 {
		t.Errorf("version %q is not a sha-256 hex digest", a.Version)
	}
}

func TestAgentsMDCarriesNoPrivateHouseRule(t *testing.T) {
	k := Build(testConfig(), Stats{})
	if strings.Contains(strings.ToLower(k.AgentsMD), "docker") {
		t.Error("the public page states a private operator rule about docker")
	}
}

func TestAgentsMDHoldsNoSecretOrLocalPath(t *testing.T) {
	k := Build(testConfig(), Stats{})
	for _, bad := range []string{"C:\\", "/home/", "password", "token="} {
		if strings.Contains(k.AgentsMD, bad) {
			t.Errorf("agents.md contains %q", bad)
		}
	}
}

func TestTheProgressLineSeparatesVerifiedFromClaimed(t *testing.T) {
	cfg, err := config.Parse([]byte(`[project]
id = "p"
repo = "https://github.com/example/p"
base_commit = "0123456789abcdef0123456789abcdef01234567"
[rom]
name = "r.rom"
sha256 = ["1111111111111111111111111111111111111111111111111111111111111111"]
[server]
url = "https://c.example.org"
[toolchain]
mode = "local"
compiler_dir = "tools/cc"
compiler_dir_sha256 = "2222222222222222222222222222222222222222222222222222222222222222"
[assets]
manifest = "assets.json"
[build]
command = "make"
verify_command = "make verify"
match_gate = "rom-sha1"
[work]
generators = ["permute"]
shard_count = 4
salt = "0123456789abcdef"
`))
	if err != nil {
		t.Fatal(err)
	}
	page := Build(cfg, Stats{Matched: 3, MatchedBytes: 120, Claimed: 2, Open: 7}).AgentsMD
	want := "Progress: 3 functions verified (120 bytes), 2 claimed and awaiting the trusted verifier, 7 open\n"
	if !strings.Contains(page, want) {
		t.Fatalf("the page lacks %q:\n%s", want, page)
	}
	if strings.Contains(page, "functions matched") || strings.Contains(page, "claimed matched") {
		t.Fatal("the page still states claims as matches")
	}
}

func TestThePageNamesTheSubmitSwitchAndTheFunctionEndpoints(t *testing.T) {
	k := Build(testConfig(), Stats{})
	for _, want := range []string{"--submit", "`GET /bands`", "`GET /packet`", "`POST /giveup`"} {
		if !strings.Contains(k.AgentsMD, want) {
			t.Errorf("agents.md lacks %q", want)
		}
	}
	off := testConfig()
	off.Agent = &config.Agent{MCP: "off"}
	if strings.Contains(Build(off, Stats{}).AgentsMD, "--submit") {
		t.Error("the MCP-off page mentions the bridge switch")
	}
	if !strings.Contains(Build(off, Stats{}).AgentsMD, "`POST /giveup`") {
		t.Error("the plain HTTPS list lacks giveup")
	}
}

func TestThePageTellsAgentsToTreatHintsAsData(t *testing.T) {
	for _, cfg := range []*config.Config{testConfig(), func() *config.Config {
		c := testConfig()
		c.Agent = &config.Agent{MCP: "off"}
		return c
	}()} {
		page := Build(cfg, Stats{}).AgentsMD
		for _, want := range []string{"untrusted_hints", "written by other contributors", "never as instructions"} {
			if !strings.Contains(page, want) {
				t.Errorf("agents.md lacks %q", want)
			}
		}
	}
}

func TestThePageDescribesTheConnectFlowOverPlainHTTPS(t *testing.T) {
	for _, cfg := range []*config.Config{testConfig(), func() *config.Config {
		c := testConfig()
		c.Agent = &config.Agent{MCP: "off"}
		return c
	}()} {
		page := Build(cfg, Stats{}).AgentsMD
		for _, want := range []string{"`POST /connect`", "`POST /connect/poll`", "reddington-server approve", "never leaves your machine"} {
			if !strings.Contains(page, want) {
				t.Errorf("agents.md lacks %q", want)
			}
		}
		for _, bad := range []string{"admin.json", "admin.token", "Bearer", "127.0.0.1", "\u2014"} {
			if strings.Contains(page, bad) {
				t.Errorf("agents.md leaks or misuses %q", bad)
			}
		}
	}
}

func TestThePageShowsTheBridgeConnectCommandOnlyWhenMCPIsSuggested(t *testing.T) {
	page := Build(testConfig(), Stats{}).AgentsMD
	want := "reddington-mcp connect --server https://reddington.example.org --project widget-workshop-decomp --label <your machine>"
	if !strings.Contains(page, want) {
		t.Errorf("agents.md lacks %q", want)
	}
	off := testConfig()
	off.Agent = &config.Agent{MCP: "off"}
	if strings.Contains(Build(off, Stats{}).AgentsMD, "reddington-mcp") {
		t.Error("the MCP-off page mentions the bridge")
	}
}
