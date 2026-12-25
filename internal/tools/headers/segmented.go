package headers

import (
	"regexp"
	"strconv"
	"strings"
)

// SegHeader is a header line of a 16-bit program, whose address is segment:offset, as `// 1:552a MATCH flags=/AM size=6`.
type SegHeader struct {
	// Address is the address as the line writes it.
	Address string
	// Segment and Offset are its numbers; the segment is decimal, the offset hexadecimal.
	Segment, Offset int
	State           string
	Flags           string
	Size            int
	HasSize         bool
}

var segHeaderLine = regexp.MustCompile(`^//\s*([0-9]{1,4}):([0-9a-fA-F]{1,4})\s+(MATCH|OPEN)\b(?:\s+flags=(.*?))?(?:\s+size=(\d+))?\s*$`)

// ParseSegmented parses one header line of a 16-bit program, or returns nil when the line is not one.
func ParseSegmented(line string) *SegHeader {
	m := segHeaderLine.FindStringSubmatch(strings.TrimSpace(line))
	if m == nil {
		return nil
	}
	seg, err := strconv.Atoi(m[1])
	if err != nil {
		return nil
	}
	off, err := strconv.ParseInt(m[2], 16, 32)
	if err != nil {
		return nil
	}
	h := &SegHeader{Address: m[1] + ":" + m[2], Segment: seg, Offset: int(off), State: m[3], Flags: strings.TrimSpace(m[4])}
	if m[5] != "" {
		n, err := strconv.Atoi(m[5])
		if err != nil {
			return nil
		}
		h.Size, h.HasSize = n, true
	}
	return h
}
