package attribution

import (
	"strings"
	"testing"
)

func TestCoAuthorLine(t *testing.T) {
	got, err := CoAuthorLine(Identity{Name: "Ada Lovelace", Email: "ada@example.com", Login: "ada"})
	if err != nil {
		t.Fatal(err)
	}
	want := "Co-authored-by: Ada Lovelace <ada@example.com>"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestCoAuthorLineRejectsHeaderInjection(t *testing.T) {
	cases := []Identity{
		{Name: "Ada\nBcc: attacker@example.com", Email: "ada@example.com"},
		{Name: "Ada", Email: "ada@example.com\nBcc: attacker@example.com"},
		{Name: "Ada\rTo: attacker@example.com", Email: "ada@example.com"},
		{Name: "", Email: "ada@example.com"},
		{Name: "Ada", Email: ""},
	}
	for _, in := range cases {
		if _, err := CoAuthorLine(in); err == nil {
			t.Errorf("accepted hostile identity %+v", in)
		}
	}
}

func TestPRBodyIsDeterministicAndDeduplicated(t *testing.T) {
	contributors := []Identity{
		{Name: "Bob", Email: "bob@example.com", Login: "bob"},
		{Name: "Ada", Email: "ada@example.com", Login: "ada"},
		{Name: "Ada", Email: "ada@example.com", Login: "ada"},
	}
	opts := PROptions{
		ProjectID:    "bh",
		ConfigHash:   "abc123",
		JobKey:       "job-1",
		Rows:         7,
		Contributors: contributors,
	}
	first, err := PRBody(opts)
	if err != nil {
		t.Fatal(err)
	}
	second, err := PRBody(opts)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatal("PR body is not deterministic")
	}
	if strings.Count(first, "Co-authored-by:") != 2 {
		t.Fatalf("duplicate contributor not removed:\n%s", first)
	}
	if !strings.Contains(first, "bh") || !strings.Contains(first, "job-1") || !strings.Contains(first, "7") {
		t.Fatalf("missing provenance in body:\n%s", first)
	}
	if strings.Index(first, "Ada") > strings.Index(first, "Bob") {
		t.Fatalf("contributors not sorted:\n%s", first)
	}
}

func TestPRBodyNeverContainsTokenShapedText(t *testing.T) {
	opts := PROptions{
		ProjectID: "bh",
		Contributors: []Identity{
			{Name: "Ada", Email: "ada@example.com", Login: "ada"},
		},
	}
	body, err := PRBody(opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"ghp_", "gho_", "ghu_", "github_pat_", "token="} {
		if strings.Contains(body, bad) {
			t.Fatalf("PR body contains token-shaped text %q", bad)
		}
	}
}
