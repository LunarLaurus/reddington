package foreign

import "bytes"

// ApproximatedMarker starts the comment line that says a draft was approximated: something the decompiler said had no C,
// and something else was written in its place. keep and sweep refuse such a draft.
const ApproximatedMarker = "// APPROXIMATED:"

// Approximated reports whether a source holds a marker line.
func Approximated(source []byte) bool {
	for _, line := range bytes.Split(source, []byte("\n")) {
		if bytes.HasPrefix(bytes.TrimSpace(line), []byte(ApproximatedMarker)) {
			return true
		}
	}
	return false
}
