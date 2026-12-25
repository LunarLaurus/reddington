package kit

import (
	"fmt"
	"time"

	"os"
	"path/filepath"
	"reddington/internal/protocol"
	"strings"
	"testing"
)

// openList has three open functions with gaps in three bands, and no sizes.
const openList = "[[function]]\nname = \"ww_a\"\nsource = \"src/ww_a.cpp\"\naddress = \"0x00410000\"\ngap = 12\nsymbol = \"fn_a\"\n\n" +
	"[[function]]\nname = \"ww_b\"\nsource = \"src/ww_b.cpp\"\naddress = \"0x00411000\"\ngap = 200\n\n" +
	"[[function]]\nname = \"ww_c\"\nsource = \"src/ww_c.cpp\"\naddress = \"0x00412000\"\ngap = 5000\n"

func openSource(t *testing.T) (*Source, *fakeLedger, string, string) {
	t.Helper()
	cfgPath, hash := writeProjectWithOpen(t, twoFunctions, openList)
	ledger := &fakeLedger{}
	src := NewSource(ledger)
	if err := src.Add("kit-project", cfgPath, hash); err != nil {
		t.Fatal(err)
	}
	return src, ledger, hash, cfgPath
}

func TestBandsOfAnOpenProjectListOnlyWhatTheVerifierHasNotClosed(t *testing.T) {
	src, ledger, hash, _ := openSource(t)
	bands, ok := src.Bands("kit-project")
	if !ok || bands.Basis != "gap" {
		t.Fatalf("bands = %+v, ok %v: an open project bands by gap, an upper bound on the size", bands, ok)
	}
	var total int
	var labels []string
	for _, b := range bands.Bands {
		total += b.Total
		labels = append(labels, b.Label)
		if b.Matched != 0 || b.Open != b.Total {
			t.Errorf("band %+v: closed functions must not be listed", b)
		}
	}
	if total != 3 || strings.Join(labels, ",") != "1025+,65-256,1-16" {
		t.Fatalf("bands = %v with %d functions: want the three open functions, largest first (the matched list is not offered)", labels, total)
	}

	ledger.match("kit-project", hash, "ww_b")  // a claim keeps it listed, shown as claimed
	ledger.verify("kit-project", hash, "ww_a") // the verifier's confirmation removes it
	bands, _ = src.Bands("kit-project")
	total, claimed := 0, 0
	for _, b := range bands.Bands {
		total += b.Total
		claimed += b.Claimed
	}
	if total != 2 || claimed != 1 {
		t.Fatalf("after a claim and a confirmation: %d listed, %d claimed (%+v)", total, claimed, bands)
	}
}

func TestAnOpenFunctionsPacketHasAGapAndNoSize(t *testing.T) {
	src, _, _, _ := openSource(t)
	p, ok := src.Packet("kit-project", "ww_a")
	if !ok {
		t.Fatal("no packet for an open function")
	}
	if p.Size != 0 || p.Gap != 12 || p.Address != "0x00410000" || p.Source != "src/ww_a.cpp" || p.Symbol != "fn_a" {
		t.Fatalf("packet = %+v", p)
	}
	joined := strings.Join(p.Rules, "\n")
	if !strings.Contains(joined, "declare size= in your header (1..12)") || strings.Contains(joined, "padding") {
		t.Errorf("the rules do not tell the agent to declare size= in its header (1..gap): %v", p.Rules)
	}
	// A function of the matched list still has its packet, with its size.
	if m, ok := src.Packet("kit-project", "fn_a"); !ok || m.Size != 6 || m.Gap != 0 {
		t.Fatalf("matched packet = %+v, ok %v", m, ok)
	}
	// A verified open function has no packet: it is closed.
	src2, ledger, hash, _ := openSource(t)
	ledger.verify("kit-project", hash, "ww_a")
	if _, ok := src2.Packet("kit-project", "ww_a"); ok {
		t.Error("a function the verifier confirmed still has a packet")
	}
}

func TestTheOpenCountIsTheOpenListMinusWhatTheVerifierConfirmed(t *testing.T) {
	src, ledger, hash, _ := openSource(t)
	if page, _, _ := src.Page("kit-project"); !strings.Contains(page, progress(0, 0, 0, 3)) {
		t.Fatalf("page = %q", page)
	}
	ledger.match("kit-project", hash, "ww_b")
	ledger.verify("kit-project", hash, "ww_c")
	if page, _, _ := src.Page("kit-project"); !strings.Contains(page, progress(1, 0, 1, 2)) {
		t.Fatalf("page = %q: the confirmed open function has no listed size, the claim is claimed, two are open", page)
	}
}

func TestTheOpenListIsReadFromTheFolderAndRequired(t *testing.T) {
	_, _, hash, cfgPath := openSource(t)
	listPath := filepath.Join(filepath.Dir(cfgPath), "open.toml")
	if err := os.WriteFile(listPath, []byte(openList+"\n# edited\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := NewSource(&fakeLedger{}).Add("kit-project", cfgPath, hash); err != nil {
		t.Fatalf("an edited open list: %v", err)
	}
	if err := os.Remove(listPath); err != nil {
		t.Fatal(err)
	}
	err := NewSource(&fakeLedger{}).Add("kit-project", cfgPath, hash)
	if err == nil {
		t.Fatal("a missing open list was accepted though the config names one")
	}
	if !strings.HasPrefix(err.Error(), "kit: open list: read ") || strings.Contains(err.Error(), "function list") {
		t.Errorf("a missing open list: %q; want it to name the open list once and not the function list", err)
	}
}

func (f *fakeLedger) verifySized(project, hash, function string, size int) {
	f.events = append(f.events, protocol.LedgerEvent{Kind: "verified", ProjectID: project, ConfigHash: hash,
		Detail: fmt.Sprintf("%s rowkey %d", function, size), TSUnix: time.Now().Unix()})
}

func TestVerifiedBytesOfAnOpenFunctionComeFromTheVerifiersDeclaredSize(t *testing.T) {
	src, ledger, hash, _ := openSource(t)
	ledger.verifySized("kit-project", hash, "ww_a", 9)   // gap 12: a size inside the gap
	ledger.verifySized("kit-project", hash, "ww_b", 999) // gap 200: a size past the gap is not believed
	ledger.verify("kit-project", hash, "ww_c")           // an old-style confirmation has no size
	page, _, _ := src.Page("kit-project")
	if want := progress(3, 9, 0, 0); !strings.Contains(page, want) {
		t.Fatalf("the page lacks %q:\n%s", want, page)
	}
}

func TestAListedFunctionsBytesStillComeFromTheList(t *testing.T) {
	cfgPath, hash := writeProject(t, twoFunctions)
	ledger := &fakeLedger{}
	src := NewSource(ledger)
	if err := src.Add("kit-project", cfgPath, hash); err != nil {
		t.Fatal(err)
	}
	ledger.verifySized("kit-project", hash, "fn_a", 4000) // the list says 6; the list wins
	page, _, _ := src.Page("kit-project")
	if want := progress(1, 6, 0, 1); !strings.Contains(page, want) {
		t.Fatalf("the page lacks %q:\n%s", want, page)
	}
}
