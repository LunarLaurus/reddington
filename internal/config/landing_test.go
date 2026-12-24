package config

import (
	"strings"
	"testing"
)

func withLanding(labels string) string {
	return validFixtureTOML + "\n[landing]\npr_labels = " + labels + "\n"
}

func TestLandingLabelsAreValidated(t *testing.T) {
	bad := map[string]string{
		`["minor", "Minor"]`:                   "duplicate",
		`[]`:                                   "at least one",
		`[""]`:                                 "pr_labels",
		`[" minor"]`:                           "pr_labels",
		`["a\nb"]`:                             "control character",
		`["` + strings.Repeat("x", 101) + `"]`: "pr_labels",
		`["a","b","c","d","e","f","g","h","i","j","k","l","m","n","o","p","q"]`: "at most",
	}
	for labels, want := range bad {
		c, err := Parse([]byte(withLanding(labels)))
		if err != nil {
			t.Fatalf("Parse(%s): %v", labels, err)
		}
		if err := Validate(c); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("Validate(%s) = %v, want an error naming %q", labels, err, want)
		}
	}
	c, err := Parse([]byte(withLanding(`["minor", "type/feature"]`)))
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(c); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if got := strings.Join(c.Landing.PRLabels, ","); got != "minor,type/feature" {
		t.Fatalf("labels = %q", got)
	}
}

func TestLandingLabelsAreInTheConfigHashAndAbsenceChangesNothing(t *testing.T) {
	plain := mustParseValid(t)
	plainHash, err := ConfigHash(plain)
	if err != nil {
		t.Fatal(err)
	}
	hashOf := func(labels string) string {
		c, err := Parse([]byte(withLanding(labels)))
		if err != nil {
			t.Fatal(err)
		}
		h, err := ConfigHash(c)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	one, two := hashOf(`["minor"]`), hashOf(`["patch"]`)
	if one == plainHash || one == two {
		t.Fatalf("the labels do not change the hash: %s %s %s", plainHash, one, two)
	}
	if hashOf(`["minor"]`) != one {
		t.Fatal("the hash is not stable")
	}
	canon, err := Canonical(plain)
	if err != nil || strings.Contains(string(canon), "landing") {
		t.Fatalf("a config without labels grew a landing table: %v\n%s", err, canon)
	}
}
