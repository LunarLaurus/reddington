package coff

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
)

const (
	arMagic      = "!<arch>\n"
	arHeaderSize = 60
	maxMembers   = 1 << 18
)

// Member is one object file of a COFF library.
type Member struct {
	// Name is the member's name, with the long-name table applied and the trailing slash removed.
	Name string
	// Data is the member's bytes.
	Data []byte
}

// Members splits a COFF library (an ar archive, as the Microsoft linker's LIB writes it) into its object members, in the
// order the archive holds them. The linker members (the symbol directories named "/") and the long-name table ("//") are
// not members. It never panics on malformed input: every fault wraps ErrCorrupt.
func Members(data []byte) ([]Member, error) {
	if !bytes.HasPrefix(data, []byte(arMagic)) {
		return nil, fmt.Errorf("%w: not an ar archive (no %q signature)", ErrCorrupt, strings.TrimSpace(arMagic))
	}
	var out []Member
	var longNames []byte
	for pos := len(arMagic); pos+arHeaderSize <= len(data); {
		head := data[pos : pos+arHeaderSize]
		name := strings.TrimSpace(string(head[:16]))
		size, err := strconv.Atoi(strings.TrimSpace(string(head[48:58])))
		if err != nil || size < 0 {
			return nil, fmt.Errorf("%w: the member header at byte %d has no size", ErrCorrupt, pos)
		}
		body := pos + arHeaderSize
		if body+size > len(data) {
			return nil, fmt.Errorf("%w: the member at byte %d declares %d bytes but %d remain", ErrCorrupt, pos, size,
				len(data)-body)
		}
		content := data[body : body+size]
		switch name {
		case "//":
			longNames = content
		case "/", "":
			// the first and second linker members: a symbol directory, not an object
		default:
			if rest, ok := strings.CutPrefix(name, "/"); ok && isDigits(rest) {
				start, err := strconv.Atoi(rest)
				if err != nil || start >= len(longNames) {
					return nil, fmt.Errorf("%w: the member at byte %d names offset %s of a long-name table that is not there",
						ErrCorrupt, pos, rest)
				}
				end := bytes.IndexByte(longNames[start:], 0)
				if end < 0 {
					end = len(longNames) - start
				}
				name = string(longNames[start : start+end])
			}
			if len(out) >= maxMembers {
				return nil, fmt.Errorf("%w: more than %d members", ErrCorrupt, maxMembers)
			}
			out = append(out, Member{Name: strings.TrimRight(name, "/"), Data: content})
		}
		pos = body + size + size&1
	}
	return out, nil
}

func isDigits(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}
