package x86gate

import (
	"fmt"
	"io"

	"reddington/internal/adapters/x86/libmatch"
	"reddington/internal/adapters/x86/ne"
)

// verdictNames are the words libmap prints for each verdict.
var verdictNames = map[libmatch.Verdict]string{
	libmatch.Placed: "PLACED", libmatch.Ambiguous: "AMBIGUOUS", libmatch.Absent: "ABSENT",
	libmatch.TooShort: "TOO-SHORT", libmatch.Unreadable: "UNREADABLE",
}

// libmapNE finds where the modules of one or more OMF libraries sit in one code segment of a 16-bit program: a line
// per code segment of each module, a summary, and the ranges of the segment the placed modules cover. A module the
// program did not link is ABSENT, which is no failure; the exit is 3 (a usage error) only when an input cannot be read.
// It is the 16-bit mode of libmatch, and what the libmap command, kept as an alias, has always done.
func libmapNE(img *ne.Image, segmentFlag *int, libs *[]string, stdout, stderr io.Writer) int {
	segment := segmentFlag
	if *segment < 1 || len(*libs) == 0 {
		return usageError(stderr, "libmap needs --target, --segment and at least one --lib")
	}
	if *segment > len(img.Segments) || !img.Segments[*segment-1].Code {
		return usageError(stderr, fmt.Sprintf("libmap: the program has no code segment %d", *segment))
	}
	code := img.Segments[*segment-1].Data
	var shapes []libmatch.Shape
	modules := 0
	for _, path := range *libs {
		lib, err := readLibrary(path, true)
		if err != nil {
			return usageError(stderr, "libmap: "+err.Error())
		}
		shapes = append(shapes, lib.Segments...)
		modules += lib.Modules
	}
	placements := libmatch.PlaceShapes(shapes, code)
	counts := map[libmatch.Verdict]int{}
	for _, p := range placements {
		counts[p.Verdict]++
		line := fmt.Sprintf("%s %s %s %d bytes", verdictNames[p.Verdict], p.Module, p.Segment, p.Bytes)
		switch p.Verdict {
		case libmatch.Placed:
			line += fmt.Sprintf(" at %d:%04x", *segment, p.At[0])
		case libmatch.Ambiguous:
			line += " at"
			for _, at := range p.At {
				line += fmt.Sprintf(" %d:%04x", *segment, at)
			}
			line += " and maybe more"
		case libmatch.Unreadable:
			line = fmt.Sprintf("UNREADABLE %s: %s", p.Module, p.Detail)
		}
		_, _ = fmt.Fprintln(stdout, line)
	}
	_, _ = fmt.Fprintf(stdout, "%d code segments of %d modules: %d placed, %d ambiguous, %d absent, %d too short, "+
		"%d unreadable\n", len(placements)-counts[libmatch.Unreadable], modules, counts[libmatch.Placed],
		counts[libmatch.Ambiguous], counts[libmatch.Absent], counts[libmatch.TooShort], counts[libmatch.Unreadable])
	for _, c := range libmatch.Covered(placements) {
		_, _ = fmt.Fprintf(stdout, "covered: %d:%04x-%d:%04x (%d bytes)\n", *segment, c[0], *segment, c[1], c[1]-c[0])
	}
	return 0
}
