package x86gate

import (
	"os"
	"regexp"
	"slices"
	"testing"
)

// TestTheProjectSkillNamesEveryCommand keeps the skill that every new project gets in step with this program: a command it does
// not name is one that an agent will write again by hand.
func TestTheProjectSkillNamesEveryCommand(t *testing.T) {
	source, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	skill, err := os.ReadFile("../../../internal/scaffold/templates/common/.claude/skills/reddington/SKILL.md")
	if err != nil {
		t.Fatal(err)
	}
	var commands []string
	for _, m := range regexp.MustCompile(`(?m)^\t\tcase "([a-z]+)":$`).FindAllSubmatch(source, -1) {
		commands = append(commands, string(m[1]))
	}
	if len(commands) < 17 {
		t.Fatalf("only %d commands read from main.go", len(commands))
	}
	rows := regexp.MustCompile(`(?m)^\|.*\|$`).FindAll(skill, -1)
	var named []string
	for _, row := range rows {
		for _, m := range regexp.MustCompile("`([a-z]+)`").FindAllSubmatch(row, -1) {
			named = append(named, string(m[1]))
		}
	}
	for _, c := range commands {
		if !slices.Contains(named, c) {
			t.Errorf("the skill's table does not name %s", c)
		}
	}
	for _, n := range named {
		if !slices.Contains(commands, n) {
			t.Errorf("the skill names %s, which is no command", n)
		}
	}
}
