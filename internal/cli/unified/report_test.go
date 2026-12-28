package unified

import (
	"strings"
	"testing"

	"reddington/internal/scaffold"
)

// TestTheReportSaysWhyAFileWasHeldBack: an unedited file left alone is named with the kept file that holds it back.
func TestTheReportSaysWhyAFileWasHeldBack(t *testing.T) {
	var out strings.Builder
	report(&out, scaffold.Untouched{Kept: []string{"site/index.html"}, Held: []string{"site/main.js"},
		HeldFor: "site/index.html"}, true)
	want := "reddington: kept site/main.js (it works only with site/index.html, which is kept)\n"
	if !strings.Contains(out.String(), want) {
		t.Errorf("report %q lacks %q", out.String(), want)
	}
}
