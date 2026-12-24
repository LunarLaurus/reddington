package settings

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMarkdownListsEverySettingOnce(t *testing.T) {
	doc := Markdown()
	for _, sp := range Catalog() {
		if got := strings.Count(doc, "| "+sp.Key+" |"); got != 1 {
			t.Errorf("%s appears %d times in the reference", sp.Key, got)
		}
	}
	if strings.ContainsRune(doc, rune(0x2014)) {
		t.Error("the reference must not hold an em dash")
	}
}

func TestMarkdownNeverPrintsASecretDefault(t *testing.T) {
	for _, sp := range Catalog() {
		if sp.Secret && sp.Default != "" {
			t.Errorf("%s is secret and has a default", sp.Key)
		}
	}
}

// TestReferenceDocIsCurrent fails when docs/settings.md differs from the declarations. Regenerate with
// go run ./scripts/settingsdoc > docs/settings.md.
func TestReferenceDocIsCurrent(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "settings.md"))
	if err != nil {
		t.Fatalf("docs/settings.md: %v (generate it with go run ./scripts/settingsdoc)", err)
	}
	if strings.ReplaceAll(string(raw), "\r\n", "\n") != Markdown() {
		t.Fatal("docs/settings.md is out of date: run go run ./scripts/settingsdoc > docs/settings.md")
	}
}
