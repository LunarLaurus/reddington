package x86gate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/x86fixture"
)

func TestRegressJSON(t *testing.T) {
	s := regressTree(t, 3)
	s.objects["f1.cpp"] = x86fixture.OMF([]x86fixture.Func{{Name: "@f1$qv", Code: []byte{0xb0, 0x63, 0xc3}}})
	s.fail["f2.cpp"] = true
	got, out, errText := regressRun(t, s, "--json")
	if got != 2 || errText != "" {
		t.Fatalf("exit %d, stderr %q", got, errText)
	}
	if strings.Count(out, "\n") < 3 || !strings.HasSuffix(out, "}\n") {
		t.Fatalf("not an indented JSON document ending in a newline: %q", out)
	}
	var rep struct {
		Functions []struct {
			Name      string         `json:"name"`
			Address   string         `json:"address"`
			Size      int            `json:"size"`
			Verdict   string         `json:"verdict"`
			Resolved  int            `json:"resolved"`
			Masked    int            `json:"masked"`
			FirstDiff *int           `json:"first_diff"`
			Detail    string         `json:"detail"`
			Distance  string         `json:"distance"`
			Lanes     map[string]int `json:"lanes"`
		} `json:"functions"`
		Summary struct {
			Functions     int `json:"functions"`
			Same          int `json:"same"`
			Different     int `json:"different"`
			Refused       int `json:"refused"`
			CompileFailed int `json:"compile_failed"`
			Errors        int `json:"errors"`
			Resolved      int `json:"resolved"`
			Masked        int `json:"masked"`
		} `json:"summary"`
		ExitCode int `json:"exit_code"`
	}
	dec := json.NewDecoder(strings.NewReader(out))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rep); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if len(rep.Functions) != 3 || rep.ExitCode != 2 {
		t.Fatalf("report = %+v", rep)
	}
	f0, f1, f2 := rep.Functions[0], rep.Functions[1], rep.Functions[2]
	if f0.Name != "f0" || f0.Address != "0x00401000" || f0.Size != 3 || f0.Verdict != "SAME" || f0.FirstDiff != nil {
		t.Errorf("f0 = %+v", f0)
	}
	if f1.Verdict != "DIFFERENT" || f1.FirstDiff == nil || *f1.FirstDiff != 1 || f1.Detail == "" ||
		!strings.HasPrefix(f1.Distance, "order=") || strings.Contains(f1.Detail, "DISTANCE") {
		t.Errorf("f1 = %+v", f1)
	}
	if f2.Verdict != "COMPILE-FAILED" || f2.FirstDiff != nil || f2.Detail == "" || f2.Distance != "" {
		t.Errorf("f2 = %+v", f2)
	}
	if rep.Summary.Functions != 3 || rep.Summary.Same != 1 || rep.Summary.Different != 1 || rep.Summary.CompileFailed != 1 {
		t.Errorf("summary = %+v", rep.Summary)
	}
	// A measured DIFFERENT function has every lane by name and no total; the others have none.
	if len(f1.Lanes) != len(gate.LaneNames) || f0.Lanes != nil || f2.Lanes != nil {
		t.Fatalf("lanes: %v %v %v", f0.Lanes, f1.Lanes, f2.Lanes)
	}
	for _, name := range gate.LaneNames {
		if _, ok := f1.Lanes[name]; !ok {
			t.Errorf("no lane %q", name)
		}
	}
	// No target bytes: the image is made of 0xb0 NN 0xc3 triples and the report may not print them as a hex dump.
	for _, bad := range []string{"b000c3", "b001c3", "b0 00 c3"} {
		if strings.Contains(strings.ToLower(out), bad) {
			t.Errorf("the report holds target bytes %q", bad)
		}
	}
}

func TestRegressJSONOnAnEmptyRunStillHasShape(t *testing.T) {
	s := regressTree(t, 1)
	_, out, _ := regressRun(t, s, "--json")
	if !strings.Contains(out, `"functions": [`) || !strings.Contains(out, `"summary": {`) || !strings.Contains(out, `"exit_code": 0`) {
		t.Fatalf("shape: %s", out)
	}
}

func TestRegressWritesTheGateTableWithNoDetail(t *testing.T) {
	s := regressTree(t, 3)
	s.objects["f1.cpp"] = x86fixture.OMF([]x86fixture.Func{{Name: "@f1$qv", Code: []byte{0xb0, 0x63, 0xc3}}})
	s.fail["f2.cpp"] = true
	table := filepath.Join(t.TempDir(), "tables", "gate.csv")
	got, out, errText := regressRun(t, s, "--csv", table)
	if got != 2 || errText != "" {
		t.Fatalf("exit %d, stderr %q", got, errText)
	}
	if !strings.Contains(out, "3 functions: 1 SAME") {
		t.Errorf("the usual lines are still printed: %q", out)
	}
	raw, err := os.ReadFile(table)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 5 || !strings.HasPrefix(lines[0], "# reddington-x86gate regress, ") ||
		!strings.Contains(lines[0], "3 functions: 1 SAME") || lines[1] != "address,size,verdict,resolved,masked" {
		t.Fatalf("table:\n%s", raw)
	}
	if lines[2] != "0x00401000,3,SAME,0,0" || !strings.HasPrefix(lines[3], "0x00401003,3,DIFFERENT,") ||
		!strings.HasPrefix(lines[4], "0x00401006,3,COMPILE-FAILED,") {
		t.Errorf("rows:\n%s", strings.Join(lines[2:], "\n"))
	}
}
