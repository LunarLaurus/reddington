package gate

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// headerBlock returns the "//" lines at the top of a source: blank lines before it are skipped, a blank or code line
// ends it. A "// DISTANCE" line is the gate's own measurement and declares nothing.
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
		if !strings.HasPrefix(line, "// DISTANCE ") {
			block = append(block, line)
		}
	}
	return block
}

var (
	headerFlagsToken = regexp.MustCompile(`(?:^|[^A-Za-z0-9_])flags=`)
	headerSizeToken  = regexp.MustCompile(`(?:^|[^A-Za-z0-9_])size=`)
)

// flagsValueEnd returns where the switch set ends in the text after "flags=": the start of the first word that begins
// like another key ("size=6"), or len(rest). A switch that holds "=" (-falign-loops=2) starts with "-".
func flagsValueEnd(rest string) int {
	for from := 0; from < len(rest); {
		for from < len(rest) && (rest[from] == ' ' || rest[from] == '\t') {
			from++
		}
		to := from
		for to < len(rest) && rest[to] != ' ' && rest[to] != '\t' {
			to++
		}
		if word := rest[from:to]; strings.Contains(word, "=") && !strings.HasPrefix(word, "-") {
			return from
		}
		from = to
	}
	return len(rest)
}

// headerFlags reads the switch set a source declares in its header, as in "// 0x8009811c MATCH flags=-O2 -G0". At most
// one flags= is allowed, it must hold a switch, and every switch must be on the family's allow list.
func headerFlags(source []byte, check func([]string) error) (flags string, found bool, err error) {
	var value string
	count := 0
	for _, line := range headerBlock(source) {
		for _, loc := range headerFlagsToken.FindAllStringIndex(line, -1) {
			count++
			value = line[loc[1]:]
			value = value[:flagsValueEnd(value)]
		}
	}
	switch {
	case count == 0:
		return "", false, nil
	case count > 1:
		return "", false, fmt.Errorf("source header declares flags= more than once")
	}
	set := strings.Fields(value)
	if len(set) == 0 {
		return "", false, fmt.Errorf("source header declares flags= with no switches")
	}
	if err := check(set); err != nil {
		return "", false, fmt.Errorf("source header flags=: %w", err)
	}
	return strings.Join(set, " "), true, nil
}

// HeaderSize reads the size in bytes a source declares for its function, as in "// 0x8009811c OPEN size=64". It is the
// only way an open function gets a size: a plain decimal number, once, in the header block.
func HeaderSize(source []byte) (size int, found bool, err error) {
	var value string
	count := 0
	for _, line := range headerBlock(source) {
		for _, loc := range headerSizeToken.FindAllStringIndex(line, -1) {
			count++
			value, _, _ = strings.Cut(strings.ReplaceAll(line[loc[1]:], "\t", " "), " ")
		}
	}
	switch {
	case count == 0:
		return 0, false, nil
	case count > 1:
		return 0, false, fmt.Errorf("source header declares size= more than once")
	}
	n, convErr := strconv.Atoi(value)
	if convErr != nil || value != strconv.Itoa(n) || n < 4 || n > MaxFunctionSize || n%4 != 0 {
		return 0, false, fmt.Errorf("source header size=%q is not a multiple of 4 from 4 to %d", value, MaxFunctionSize)
	}
	return n, true, nil
}
