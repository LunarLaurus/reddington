package unified

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
)

// ran records what the front handed to a tool or to the client.
type ran struct {
	who, program string
	args         []string
}

func fakeApp(got *ran) App {
	app := App{Version: "dev", ClientHelp: func(w io.Writer) { _, _ = fmt.Fprintln(w, "client flags") }}
	app.Client = func(args []string, _, _ io.Writer) int {
		*got = ran{who: "client", args: args}
		return 7
	}
	for _, name := range []string{"assets", "config-check", "mcp", "tools", "worker", "x86gate"} {
		program := new(string)
		app.Tools = append(app.Tools, Tool{Name: name, Summary: "s", Program: program, Refreshes: name == "tools",
			Main: func(args []string, _ io.Reader, _, _ io.Writer) int {
				*got = ran{who: name, program: *program, args: args}
				return 7
			}})
	}
	return app
}

func testApp() App { return fakeApp(&ran{}) }

func TestDispatch(t *testing.T) {
	for _, tc := range []struct {
		argv0, args, who, program, want string
	}{
		{"reddington", "--repo u --target T", "client", "", "--repo u --target T"},
		{"reddington", "--repo tools", "client", "", "--repo tools"},
		{"reddington", "", "client", "", ""},
		{"reddington", "x86gate regress --list f", "x86gate", "reddington x86gate", "regress --list f"},
		{"reddington", "mcp", "mcp", "reddington mcp", ""},
		{"reddington", "worker connect --server u", "worker", "reddington worker", "connect --server u"},
		{"reddington", "help x86gate regress", "x86gate", "reddington x86gate", "help regress"},
		{"reddington", "x86gate help regress", "x86gate", "reddington x86gate", "help regress"},
		{"reddington", "x86gate regress --help", "x86gate", "reddington x86gate", "regress --help"},
		{"reddington", "x86gate --help", "x86gate", "reddington x86gate", "--help"},
		{"reddington", "x86gate refresh", "x86gate", "reddington x86gate", "refresh"},
		{"/usr/bin/reddington-x86gate", "--target a.exe", "x86gate", "reddington-x86gate", "--target a.exe"},
		{`C:\bin\Reddington-X86Gate.EXE`, "tools", "x86gate", "reddington-x86gate", "tools"},
		{"reddington-config-check", "f.toml", "config-check", "reddington-config-check", "f.toml"},
		{"reddington-tools", "progress --help", "tools", "reddington-tools", "progress --help"},
		// The downloaded asset, and the updater's staged file, are the front.
		{"./reddington-v0.99.0-linux-amd64", "x86gate stitch", "x86gate", "reddington x86gate", "stitch"},
		{"/tmp/.reddington-selfupdate-123", "--repo u", "client", "", "--repo u"},
		{"reddington-tools-v0.99.0-windows-amd64.exe", "--repo u", "client", "", "--repo u"},
	} {
		var got ran
		var out, errOut bytes.Buffer
		app := fakeApp(&got)
		code := app.Run(tc.argv0, strings.Fields(tc.args), nil, &out, &errOut)
		want := ran{tc.who, tc.program, strings.Fields(tc.want)}
		if code != 7 || got.who != want.who || got.program != want.program || !slices.Equal(got.args, want.args) {
			t.Errorf("%s %s: code %d, ran %+v, want %+v (stderr %q)", tc.argv0, tc.args, code, got, want, errOut.String())
		}
	}
}

func TestFrontHelpNamesEveryToolAndRunsNothing(t *testing.T) {
	for _, args := range []string{"help", "--help", "-h", "--repo u --help"} {
		var got ran
		var out, errOut bytes.Buffer
		code := fakeApp(&got).Run("reddington", strings.Fields(args), nil, &out, &errOut)
		if code != 0 || got.who != "" {
			t.Errorf("%s: code %d, ran %+v", args, code, got)
		}
		for _, want := range []string{"client flags", "x86gate", "config-check", "--update-from <url>", "refresh [--check]"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("%s: help lacks %q:\n%s", args, want, out.String())
			}
		}
	}
	var got ran
	var out, errOut bytes.Buffer
	for _, args := range []string{"help refresh", "refresh --help"} {
		out.Reset()
		if code := fakeApp(&got).Run("reddington", strings.Fields(args), nil, &out, &errOut); code != 0 || got.who != "" ||
			!strings.Contains(out.String(), "reddington refresh [--check] [DIR]") {
			t.Errorf("%s: code %d, out %q", args, code, out.String())
		}
	}
}

func TestVersionNamesTheProgramAsStarted(t *testing.T) {
	for _, tc := range []struct{ argv0, args, want string }{
		{"reddington", "--version", "reddington dev\n"},
		{"reddington", "x86gate --version", "reddington x86gate dev\n"},
		{"reddington-mcp.exe", "--version", "reddington-mcp dev\n"},
		{"reddington-tools", "version", "reddington-tools dev\n"},
	} {
		var out, errOut bytes.Buffer
		if code := testApp().Run(tc.argv0, strings.Fields(tc.args), nil, &out, &errOut); code != 0 || out.String() != tc.want {
			t.Errorf("%s %s: code %d, out %q", tc.argv0, tc.args, code, out.String())
		}
	}
}

// TestOnlyTheClientAndTheProjectToolsRefresh: the worker runs x86gate by name and reads what it prints, and the MCP
// bridge's stdout is the protocol, so neither starts a refresh.
func TestOnlyTheClientAndTheProjectToolsRefresh(t *testing.T) {
	oldStamp, oldEnv, oldVersion := stampPath, lookupEnv, version
	defer func() { stampPath, lookupEnv, version = oldStamp, oldEnv, oldVersion }()
	lookupEnv = func(string) string { return "" }
	for _, tc := range []struct {
		args    string
		refresh bool
	}{
		{"--repo u", true}, {"tools progress", true}, {"x86gate regress", false}, {"x86gate --target a", false},
		{"mcp", false}, {"worker", false}, {"tools help progress", false},
	} {
		stamp := t.TempDir() + "/refreshed.json"
		stampPath = func() (string, error) { return stamp, nil }
		t.Chdir(scaffolded(t))
		app := testApp()
		app.Version = "1.2.0"
		var out, errOut bytes.Buffer
		app.Run("reddington", strings.Fields(tc.args), nil, &out, &errOut)
		if did := strings.Contains(errOut.String(), "refreshed"); did != tc.refresh {
			t.Errorf("%s: refreshed %v, want %v (stderr %q)", tc.args, did, tc.refresh, errOut.String())
		}
		if out.Len() != 0 {
			t.Errorf("%s: the refresh wrote to stdout: %q", tc.args, out.String())
		}
	}
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}
