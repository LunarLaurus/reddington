package gate

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// headerFlagsToken finds a flags= token that starts a word, so "myflags=" is not one.
var headerFlagsToken = regexp.MustCompile(`(?:^|[^A-Za-z0-9_])flags=`)

// HeaderFlags reads the switch set a source declares in its header, as in "// 0x0044081d MATCH flags=-3 -O1". The header
// is the block of "//" lines at the top of the file (blank lines before it are skipped; a blank or code line ends it). The
// rules are strict: at most one flags= in the block, its value must hold at least one switch, and every switch must be on
// the allow list of the object format's compiler. A header that breaks a rule is an error, never a partial answer. When
// the header has no flags=, found is false and the error is nil.
func HeaderFlags(source []byte, objFormat string) (flags string, found bool, err error) {
	var block []string
	started := false
	for _, line := range strings.Split(string(source), "\n") {
		line = strings.TrimSpace(line)
		if !started && line == "" {
			continue
		}
		if !strings.HasPrefix(line, "//") {
			break
		}
		started = true
		block = append(block, line)
	}
	var value string
	count := 0
	for _, line := range block {
		for _, loc := range headerFlagsToken.FindAllStringIndex(line, -1) {
			count++
			value = line[loc[1]:]
			value = value[:FlagsValueEnd(value)]
			if count > 1 {
				return "", false, fmt.Errorf("source header declares flags= more than once")
			}
		}
	}
	if count == 0 {
		return "", false, nil
	}
	set := strings.Fields(value)
	if len(set) == 0 {
		return "", false, fmt.Errorf("source header declares flags= with no switches")
	}
	if err := CheckSwitches(objFormat, set); err != nil {
		return "", false, fmt.Errorf("source header flags=: %w", err)
	}
	return strings.Join(set, " "), true, nil
}

// FlagsValueEnd returns where the switch set ends in the text after "flags=": the start of the first word that holds an
// "=" (a key=value such as "size=6"), or len(rest) when there is none. Switches never contain "=".
func FlagsValueEnd(rest string) int {
	for from := 0; from < len(rest); {
		for from < len(rest) && (rest[from] == ' ' || rest[from] == '\t') {
			from++
		}
		to := from
		for to < len(rest) && rest[to] != ' ' && rest[to] != '\t' {
			to++
		}
		if strings.Contains(rest[from:to], "=") {
			return from
		}
		from = to
	}
	return len(rest)
}

// headerStateLine matches the first header line of a source: its address and its state word, as in "// 0x0044081d MATCH".
var headerStateLine = regexp.MustCompile(`^//\s*0x[0-9a-fA-F]+\s+([A-Z]+)(?:\s|$)`)

// HeaderState returns the state word of a source's header ("MATCH", "OPEN", ...), or "" when the first header line has none.
// A source whose header says MATCH is already matched: nothing needs to try other switch sets on it.
func HeaderState(source []byte) string {
	for _, line := range strings.Split(string(source), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if m := headerStateLine.FindStringSubmatch(line); m != nil {
			return m[1]
		}
		return ""
	}
	return ""
}

// headerSizeToken finds a size= token that starts a word, so "mysize=" is not one.
var headerSizeToken = regexp.MustCompile(`(?:^|[^A-Za-z0-9_])size=`)

// headerBlock returns the "//" lines at the top of a source: blank lines before it are skipped, a blank or code line ends it.
func headerBlock(source []byte) []string {
	var block []string
	started := false
	for _, line := range strings.Split(string(source), "\n") {
		line = strings.TrimSpace(line)
		if !started && line == "" {
			continue
		}
		if !strings.HasPrefix(line, "//") {
			break
		}
		started = true
		block = append(block, line)
	}
	return block
}

// BodyAfterHeader returns the source without its header: the blank lines and the block of "//" lines at the top are dropped,
// and the rest starts at the first line that is neither. Two sources with the same body differ only in their header (the
// switch set, the size, a note), which says nothing new about the code.
func BodyAfterHeader(source []byte) []byte {
	rest := source
	for len(rest) > 0 {
		end := len(rest)
		next := len(rest)
		for i, c := range rest {
			if c == 0x0a {
				end, next = i, i+1
				break
			}
		}
		line := strings.TrimSpace(string(rest[:end]))
		if line != "" && !strings.HasPrefix(line, "//") {
			break
		}
		rest = rest[next:]
	}
	return rest
}

// HeaderSize reads the size in bytes a source declares for its function, as in "// 0x0044081d OPEN flags=-3 size=6". It is
// the only way an open function (one the function list gives no size) gets a size. The rules are strict: size= is read from
// the header block only, at most once, as a plain decimal number from 1 to MaxFunctionSize. A header that breaks a rule is an
// error. When the header has no size=, found is false and the error is nil.
func HeaderSize(source []byte) (size int, found bool, err error) {
	var value string
	count := 0
	for _, line := range headerBlock(source) {
		for _, loc := range headerSizeToken.FindAllStringIndex(line, -1) {
			count++
			rest := line[loc[1]:]
			end := strings.IndexAny(rest, " \t")
			if end < 0 {
				end = len(rest)
			}
			value = rest[:end]
			if count > 1 {
				return 0, false, fmt.Errorf("source header declares size= more than once")
			}
		}
	}
	if count == 0 {
		return 0, false, nil
	}
	n, convErr := strconv.Atoi(value)
	if convErr != nil || value != strconv.Itoa(n) || n < 1 || n > MaxFunctionSize {
		return 0, false, fmt.Errorf("source header size=%q is not a decimal number from 1 to %d", value, MaxFunctionSize)
	}
	return n, true, nil
}
