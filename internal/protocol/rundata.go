package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// List names one of the lists a project commits in its .reddington folder.
type List string

// The lists of a project, by the key of the config that names them (work.functions, work.open, work.symbols).
const (
	ListFunctions List = "functions"
	ListOpen      List = "open"
	ListSymbols   List = "symbols"
)

// describe is how a message names the list: "the function list (work.functions)".
func (l List) describe() string {
	switch l {
	case ListFunctions:
		return "the function list (work.functions)"
	case ListOpen:
		return "the open list (work.open)"
	case ListSymbols:
		return "the symbol map (work.symbols)"
	}
	return fmt.Sprintf("the list %q", string(l))
}

// RunData is what a client takes from the coordinator before it works: the base commit and the SHA-256 of each list at it.
// It comes only from a manifest whose signature the client has verified. A list the project does not name has no digest.
type RunData struct {
	BaseCommit string
	Functions  string
	Open       string
	Symbols    string
}

// RunData returns the run data the manifest serves.
func (m Manifest) RunData() RunData {
	return RunData{BaseCommit: m.BaseCommit, Functions: m.FunctionsSHA256, Open: m.OpenSHA256, Symbols: m.SymbolsSHA256}
}

// Digest is the served SHA-256 of a list, or "" when the coordinator serves none.
func (d RunData) Digest(l List) string {
	switch l {
	case ListFunctions:
		return d.Functions
	case ListOpen:
		return d.Open
	case ListSymbols:
		return d.Symbols
	}
	return ""
}

// CheckList refuses the bytes of a list unless their SHA-256 is the one the coordinator serves for it. A list for which the
// coordinator serves no digest is refused too: there is nothing else to check it against, and a client never falls back to
// a digest of its own. file names the list in the message.
func (d RunData) CheckList(l List, file string, raw []byte) error {
	want := strings.ToLower(strings.TrimSpace(d.Digest(l)))
	if want == "" {
		return fmt.Errorf("the coordinator serves no SHA-256 for %s at base %s, so %s cannot be checked: the coordinator "+
			"must be given the project's config (config_path) and the config must name the list", l.describe(),
			d.baseText(), file)
	}
	sum := sha256.Sum256(raw)
	if got := hex.EncodeToString(sum[:]); got != want {
		return fmt.Errorf("%s has SHA-256 %s, but the coordinator serves %s for %s at base %s: check out that commit",
			file, got, want, l.describe(), d.baseText())
	}
	return nil
}

func (d RunData) baseText() string {
	if d.BaseCommit == "" {
		return "(none served)"
	}
	return d.BaseCommit
}
