package prgate

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// The daily limit of one author: dailyStart functions, dailyStep more per verified KB, never over dailyMost.
const (
	dailyStart = 5
	dailyStep  = 5
	dailyMost  = 100
)

// Author is what the verifier remembers of one forge login.
type Author struct {
	Blocked bool `json:"blocked,omitempty"`
	// Verified holds the size of every function of this author's that the gate answered SAME, by address.
	Verified map[string]int `json:"verified,omitempty"`
	// Day is the UTC day Used belongs to.
	Day string `json:"day,omitempty"`
	// Used holds the digest of every function source gated on Day, so that the same work is not counted twice.
	Used map[string]bool `json:"used,omitempty"`
}

// State is the verifier's memory, kept in one JSON file.
type State struct {
	// Done holds, by pull request number, the head and base commit last answered.
	Done    map[string]string  `json:"done"`
	Authors map[string]*Author `json:"authors"`
}

// LoadState reads the state file. A file that is not there is an empty state.
func LoadState(path string) (*State, error) {
	s := &State{}
	raw, err := os.ReadFile(path) //nolint:gosec // G304: the operator names the state file
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, fmt.Errorf("prgate: read state: %w", err)
	default:
		if err := json.Unmarshal(raw, s); err != nil {
			return nil, fmt.Errorf("prgate: state file %s: %w", path, err)
		}
	}
	if s.Done == nil {
		s.Done = map[string]string{}
	}
	if s.Authors == nil {
		s.Authors = map[string]*Author{}
	}
	return s, nil
}

// Save writes the state file through a temporary file, so that a stop never leaves half of one.
func (s *State) Save(path string) error {
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return fmt.Errorf("prgate: save state: %w", err)
	}
	if err := os.WriteFile(path+".tmp", raw, 0o600); err != nil {
		return fmt.Errorf("prgate: save state: %w", err)
	}
	if err := os.Rename(path+".tmp", path); err != nil {
		return fmt.Errorf("prgate: save state: %w", err)
	}
	return nil
}

// Author returns the record of a login, which forges compare without case.
func (s *State) Author(login string) *Author {
	key := strings.ToLower(login)
	a := s.Authors[key]
	if a == nil {
		a = &Author{}
		s.Authors[key] = a
	}
	return a
}

// Limit is how many functions the author may have gated in one day.
func (a *Author) Limit() int {
	total := 0
	for _, size := range a.Verified {
		total += size
	}
	return min(dailyMost, dailyStart+dailyStep*(total/1024))
}

// Admit counts the function sources, named by digest, against today's limit. When they do not all fit it counts none and
// says so.
func (a *Author) Admit(digests []string, now time.Time) bool {
	day := now.UTC().Format("2006-01-02")
	if a.Day != day {
		a.Day, a.Used = day, nil
	}
	fresh := map[string]bool{}
	for _, d := range digests {
		if !a.Used[d] {
			fresh[d] = true
		}
	}
	if len(a.Used)+len(fresh) > a.Limit() {
		return false
	}
	if a.Used == nil {
		a.Used = map[string]bool{}
	}
	for d := range fresh {
		a.Used[d] = true
	}
	return true
}

// Credit records the functions of a passed pull request that the gate answered SAME.
func (a *Author) Credit(findings []Finding) {
	for _, f := range findings {
		if f.Outcome == OutcomeGain && f.Claim.Head != nil && f.Claim.Head.Verdict == verdictSame {
			if a.Verified == nil {
				a.Verified = map[string]int{}
			}
			a.Verified[fmt.Sprintf("0x%08x", f.Claim.Address)] = f.Claim.Head.Size
		}
	}
}
