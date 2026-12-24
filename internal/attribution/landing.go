package attribution

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// LandedFunction is one function a landing puts on main.
type LandedFunction struct {
	// Name is the function's entry in the project's list, for example "demo_00401000".
	Name string
	// Address is the function's start.
	Address uint32
	// Size is the function's own size: the bytes the gate proved.
	Size int
	// Tail says what follows the function up to the next start: "none", "padding, N bytes" or "open, N bytes".
	Tail string
}

// LandingOptions is the provenance of a landing: fleet work that Reddington itself proved SAME, credited to the project's
// public handle. It holds public data only.
type LandingOptions struct {
	// ProjectID names the project.
	ProjectID string
	// ReleaseTag names the Reddington release that proved the functions.
	ReleaseTag string
	// Credit is the public identity fleet work is credited to. Its Login is required.
	Credit Identity
	// Functions are the functions in the landing.
	Functions []LandedFunction
}

var (
	releaseTagPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	loginPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}$`)
	cellPattern       = regexp.MustCompile(`^[A-Za-z0-9_.,() -]{1,64}$`)
)

// ValidReleaseTag says whether tag can name a release in public text: one token with no space, line break or path
// separator.
func ValidReleaseTag(tag string) bool { return releaseTagPattern.MatchString(tag) }

func (o LandingOptions) validate() ([]LandedFunction, error) {
	if strings.TrimSpace(o.ProjectID) == "" {
		return nil, errors.New("project id required")
	}
	if !ValidReleaseTag(o.ReleaseTag) {
		return nil, errors.New("a release tag of letters, digits, dots, hyphens and underscores is required")
	}
	if !loginPattern.MatchString(o.Credit.Login) {
		return nil, errors.New("the credited public login is required")
	}
	if err := o.Credit.Validate(); err != nil {
		return nil, err
	}
	if len(o.Functions) == 0 {
		return nil, errors.New("a landing needs at least one function")
	}
	funcs := append([]LandedFunction(nil), o.Functions...)
	for _, f := range funcs {
		if !cellPattern.MatchString(f.Name) || !cellPattern.MatchString(f.Tail) {
			return nil, fmt.Errorf("function %q or its tail %q is not plain text", f.Name, f.Tail)
		}
	}
	sort.Slice(funcs, func(i, j int) bool { return funcs[i].Address < funcs[j].Address })
	return funcs, nil
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

// LandingBody renders the pull request body of a landing: the release that proved the functions, who is credited, a table of
// the functions in address order and the co-author trailer. It names no path, host or token.
func LandingBody(o LandingOptions) (string, error) {
	funcs, err := o.validate()
	if err != nil {
		return "", err
	}
	trailer, err := CoAuthorLine(o.Credit)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Reddington landing for %s\n\n", o.ProjectID)
	fmt.Fprintf(&b, "- Proven by Reddington release %s: SAME with no masked byte.\n", o.ReleaseTag)
	fmt.Fprintf(&b, "- Fleet work, credited to %s.\n", o.Credit.Login)
	fmt.Fprintf(&b, "- %s.\n\n", plural(len(funcs), "function", "functions"))
	b.WriteString("| Function | Address | Size | Tail |\n|---|---|---|---|\n")
	for _, f := range funcs {
		fmt.Fprintf(&b, "| %s | 0x%08x | %d | %s |\n", f.Name, f.Address, f.Size, f.Tail)
	}
	b.WriteString("\nThe regenerated `.reddington/functions.toml` and `STATUS.md` are on the branch.\n\n")
	b.WriteString(trailer)
	b.WriteString("\n")
	return b.String(), nil
}

// LandingSubject is the one-line title of a landing, used for its commit and its pull request.
func LandingSubject(o LandingOptions) (string, error) {
	funcs, err := o.validate()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("feat: Match %s proved by Reddington %s", plural(len(funcs), "function", "functions"), o.ReleaseTag), nil
}

// LandingCommitMessage is the commit message of a landing: the subject, a short body and the co-author trailer.
func LandingCommitMessage(o LandingOptions) (string, error) {
	subject, err := LandingSubject(o)
	if err != nil {
		return "", err
	}
	trailer, err := CoAuthorLine(o.Credit)
	if err != nil {
		return "", err
	}
	return subject + "\n\nFleet work, credited to " + o.Credit.Login + ".\n\n" + trailer + "\n", nil
}
