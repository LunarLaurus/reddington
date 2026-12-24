package main

import (
	"flag"
	"io"
	"testing"
)

func TestBridgeOptionsComeFromTheEnvironmentAndTheFlagWins(t *testing.T) {
	env := func(name string) string {
		return map[string]string{
			"REDDINGTON_SERVER": "https://env.example.org", "REDDINGTON_IDENTITY": "ada",
			"REDDINGTON_MCP_RATE_LIMIT": "7", "REDDINGTON_TARGET": "/t/prog.exe",
			"REDDINGTON_SUBMIT": "true",
		}[name]
	}
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	b := bindBackendOptions(fs, env)
	if err := b.parse([]string{"--identity", "grace"}); err != nil {
		t.Fatal(err)
	}
	o := b.options
	if o.ServerURL != "https://env.example.org" || o.Identity != "grace" || o.RateLimit != 7 || o.RateWindow != 3600 ||
		o.Target != "/t/prog.exe" {
		t.Fatalf("got %+v", o)
	}
	if o.Submit {
		t.Fatal("--submit lets the bridge sign results, so the environment must not switch it on")
	}
}

func TestTheBridgeStoreIsAFileUnlessTheKeyringIsOptedIn(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("APPDATA", dir)
	t.Setenv("HOME", dir)
	st := mcpStore("", nil, "https://a.example")
	if st.Keyring != nil || st.KeyFile == "" {
		t.Fatalf("default store %+v", st)
	}
	if got := mcpStore("/k/x.key", nil, "https://a.example"); got.KeyFile != "/k/x.key" {
		t.Fatalf("named file %+v", got)
	}
	if withOptIn(nil, false) != nil {
		t.Fatal("the OS keyring needs --use-keyring")
	}
}
