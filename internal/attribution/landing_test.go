package attribution

import (
	"strings"
	"testing"
)

func landingOptions() LandingOptions {
	return LandingOptions{
		ProjectID:  "demo",
		ReleaseTag: "v1.2.3",
		Credit:     Identity{Name: "Fleet Credit", Email: "1+handle@users.noreply.example", Login: "handle"},
		Functions: []LandedFunction{
			{Name: "demo_00401020", Address: 0x401020, Size: 11, Tail: "none"},
			{Name: "demo_00401000", Address: 0x401000, Size: 6, Tail: "padding, 10 bytes"},
		},
	}
}

func TestLandingBodyCitesTheReleaseCreditsTheLoginAndListsTheFunctionsByAddress(t *testing.T) {
	body, err := LandingBody(landingOptions())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Reddington release v1.2.3", "SAME with no masked byte", "handle", "2 functions",
		"Co-authored-by: Fleet Credit <1+handle@users.noreply.example>",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %q:\n%s", want, body)
		}
	}
	if strings.Index(body, "0x00401000") > strings.Index(body, "0x00401020") {
		t.Fatalf("functions are not in address order:\n%s", body)
	}
	if !strings.Contains(body, "| demo_00401000 | 0x00401000 | 6 | padding, 10 bytes |") {
		t.Fatalf("no table row for the padded function:\n%s", body)
	}
	again, _ := LandingBody(landingOptions())
	if again != body {
		t.Fatal("the body is not deterministic")
	}
}

func TestLandingCommitMessageCarriesTheTrailerAndNoPaths(t *testing.T) {
	msg, err := LandingCommitMessage(landingOptions())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(msg, "feat: Match 2 functions proved by Reddington v1.2.3\n") {
		t.Fatalf("subject: %q", msg)
	}
	if !strings.HasSuffix(msg, "Co-authored-by: Fleet Credit <1+handle@users.noreply.example>\n") {
		t.Fatalf("no trailer at the end: %q", msg)
	}
	for _, bad := range []string{"\\", "/home/", ":\\"} {
		if strings.Contains(msg, bad) {
			t.Fatalf("the message holds %q: %q", bad, msg)
		}
	}
}

func TestLandingTextRefusesBadInput(t *testing.T) {
	bad := map[string]func(*LandingOptions){
		"no project":                  func(o *LandingOptions) { o.ProjectID = "" },
		"no release tag":              func(o *LandingOptions) { o.ReleaseTag = "" },
		"a tag with a space":          func(o *LandingOptions) { o.ReleaseTag = "v1 2" },
		"a tag with a line":           func(o *LandingOptions) { o.ReleaseTag = "v1\nx" },
		"no credit login":             func(o *LandingOptions) { o.Credit.Login = "" },
		"a login with a newline":      func(o *LandingOptions) { o.Credit.Login = "a\nb" },
		"a bad identity":              func(o *LandingOptions) { o.Credit.Email = "nobody" },
		"no function":                 func(o *LandingOptions) { o.Functions = nil },
		"a function name with a pipe": func(o *LandingOptions) { o.Functions[0].Name = "a|b" },
		"a tail with a newline":       func(o *LandingOptions) { o.Functions[0].Tail = "a\nb" },
	}
	for name, mutate := range bad {
		opts := landingOptions()
		mutate(&opts)
		if _, err := LandingBody(opts); err == nil {
			t.Errorf("%s: body accepted", name)
		}
		if _, err := LandingCommitMessage(opts); err == nil {
			t.Errorf("%s: commit message accepted", name)
		}
	}
}

func TestOneFunctionReadsInTheSingular(t *testing.T) {
	opts := landingOptions()
	opts.Functions = opts.Functions[:1]
	msg, err := LandingCommitMessage(opts)
	if err != nil || !strings.HasPrefix(msg, "feat: Match 1 function proved by Reddington") {
		t.Fatalf("%q, %v", msg, err)
	}
}
