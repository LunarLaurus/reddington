package landing

import "fmt"

// TailClass says what follows a function's own bytes up to the next function start.
type TailClass string

// The classes of a tail (1.9 of the server plan: trailing bytes).
const (
	// TailNone: the function runs up to the next start.
	TailNone TailClass = "none"
	// TailPadding: the tail is the linker's fill, proved from the target's own bytes.
	TailPadding TailClass = "padding"
	// TailOpen: any other tail, including one nobody read. It needs a start and an open entry of its own.
	TailOpen TailClass = "open"
)

// Tail is the tail of one landed function. A function lands as MATCH at its own size, and its tail is never counted by that
// landing.
type Tail struct {
	Class TailClass
	// Start is the address of the tail's first byte.
	Start uint32
	// Length is the number of bytes in the tail.
	Length int
}

// String is the tail as the pull request table shows it.
func (t Tail) String() string {
	if t.Class == TailNone || t.Length == 0 {
		return string(TailNone)
	}
	return fmt.Sprintf("%s, %d bytes", t.Class, t.Length)
}

// TailReader reads n bytes of the target at the virtual address va.
type TailReader func(va uint32, n int) ([]byte, error)

// ClassifyTail classifies the bytes between the end of the function at address (size bytes long) and the next start, gap
// bytes from address. No gap beyond the size means no tail. A tail is padding only when the target's own bytes were read and
// every one is a fill byte of the family; a tail nobody could read is open, never padding, so a count never rests on a guess.
func ClassifyTail(address uint32, size, gap int, read TailReader, fill []byte) Tail {
	if gap <= size {
		return Tail{Class: TailNone}
	}
	t := Tail{Class: TailOpen, Start: address + uint32(size), Length: gap - size} //nolint:gosec // G115: a function is at most 1 MiB
	if read == nil || len(fill) == 0 {
		return t
	}
	raw, err := read(t.Start, t.Length)
	if err != nil || len(raw) != t.Length {
		return t
	}
	isFill := func(b byte) bool {
		for _, f := range fill {
			if b == f {
				return true
			}
		}
		return false
	}
	for _, b := range raw {
		if !isFill(b) {
			return t
		}
	}
	t.Class = TailPadding
	return t
}
