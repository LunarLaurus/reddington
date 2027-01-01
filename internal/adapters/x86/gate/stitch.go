package gate

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"reddington/internal/adapters/x86/object"
	"reddington/internal/adapters/x86/pe"
)

// Status says what Stitch did with one function.
type Status string

// The three things Stitch can do with a function.
const (
	// StatusStitched means the function's patched bytes were written into the image.
	StatusStitched Status = "stitched"
	// StatusSkipped means a fixup could not be resolved, so the original bytes stay.
	StatusSkipped Status = "skipped"
	// StatusRefused means the function could not be stitched: it did not compile, was refused, has the wrong size, was
	// not found, or lies outside the file data.
	StatusRefused Status = "refused"
)

// StitchOptions are the choices of one Stitch run.
type StitchOptions struct {
	// FromZero starts from an image whose function ranges are zero-filled instead of the original, so equality with the
	// original proves the compiled bytes alone reproduce the stitched ranges. A range whose function is skipped or refused
	// is restored from the original at the end, so it neither helps nor hurts the proof.
	FromZero bool
}

// StitchEntry is the outcome for one function.
type StitchEntry struct {
	// Function is the list entry.
	Function Function
	// Status is what was done.
	Status Status
	// Reason says why a function was skipped or refused; it is empty for a stitched function.
	Reason string
	// Err is the *CompileError, *RefusedError or other error behind a refusal, when there is one.
	Err error
	// Different is true when the refusal is a difference in the code (wrong size, function not in the object), the kind
	// of result the single-function gate reports as DIFFERENT.
	Different bool
	// Resolved is the number of fixups written with a computed value.
	Resolved int
}

// StitchReport is the result of Stitch.
type StitchReport struct {
	// Entries are in list order.
	Entries []StitchEntry
	// Stitched, Skipped and Refused count the entries by status.
	Stitched, Skipped, Refused int
	// BytesStitched is the total size of the stitched functions.
	BytesStitched int
	// Image is the stitched image. It never shares memory with the original.
	Image []byte
	// Differing is the number of bytes where the image differs from the original.
	Differing int
	// Equal is true when Differing is zero.
	Equal bool
}

// Stitch builds a copy of original (a PE image file) in which every function of list that can be rebuilt carries the bytes
// its compiled source gives: the compiler's bytes with each fixup replaced by the value the linker would write. A function
// with a fixup that cannot be resolved is skipped, and one that cannot be rebuilt is refused; their ranges keep the
// original bytes. The report counts what was done and how many bytes of the image differ from the original, which is zero
// exactly when every stitched function reproduces the original. It returns an error only when the arguments are unusable:
// the image is not a PE32 i386 file, a function has no usable range, or two ranges overlap.
func Stitch(ctx context.Context, base Config, list []Function, original []byte, opt StitchOptions, run Runner) (*StitchReport, error) {
	img, err := pe.Parse(original)
	if err != nil {
		return nil, fmt.Errorf("image: %w", err)
	}
	if err := checkOverlap(list); err != nil {
		return nil, err
	}
	offsets := make([]int, len(list))
	for i, fn := range list {
		off, err := img.FileOffset(fn.Address, fn.Size)
		if err != nil {
			off = -1
		}
		offsets[i] = off
	}
	rep := &StitchReport{Image: startImage(original, list, offsets, opt.FromZero)}
	for i, fn := range list {
		e := stitchOne(ctx, base, fn, offsets[i], rep.Image, run)
		if e.Status != StatusStitched && opt.FromZero && offsets[i] >= 0 {
			copy(rep.Image[offsets[i]:offsets[i]+fn.Size], original[offsets[i]:])
		}
		switch e.Status {
		case StatusStitched:
			rep.Stitched++
			rep.BytesStitched += fn.Size
		case StatusSkipped:
			rep.Skipped++
		case StatusRefused:
			rep.Refused++
		}
		rep.Entries = append(rep.Entries, e)
	}
	for i := range original {
		if original[i] != rep.Image[i] {
			rep.Differing++
		}
	}
	rep.Equal = rep.Differing == 0
	return rep, nil
}

// startImage copies original and, when fromZero is set, zero-fills the range of every function that has one (offsets
// holds each function's file offset, or a negative number for a function without a usable range).
func startImage(original []byte, list []Function, offsets []int, fromZero bool) []byte {
	image := append([]byte(nil), original...)
	if fromZero {
		for i, fn := range list {
			if offsets[i] >= 0 {
				clear(image[offsets[i] : offsets[i]+fn.Size])
			}
		}
	}
	return image
}

// stitchOne rebuilds one function into image at file offset off (or refuses it when off is negative).
func stitchOne(ctx context.Context, base Config, fn Function, off int, image []byte, run Runner) StitchEntry {
	e := StitchEntry{Function: fn, Status: StatusRefused}
	if off < 0 {
		e.Err = fmt.Errorf("address 0x%08x (%d bytes) is not inside the file data of one section", fn.Address, fn.Size)
		e.Reason = e.Err.Error()
		return e
	}
	cfg := base
	cfg.Function = fn
	obj, err := Compile(ctx, cfg, run)
	if err != nil {
		e.Err, e.Reason = err, err.Error()
		return e
	}
	f, err := Select(obj, fn)
	if err != nil {
		if errors.Is(err, object.ErrNotFound) || errors.Is(err, object.ErrAmbiguous) {
			e.Different = true
		} else {
			e.Err = err
		}
		e.Reason = err.Error()
		return e
	}
	// The compiler's padding behind the function is cut exactly as the gate cuts it before comparing.
	if trimmed, ok := withoutPadding(f, fn.Size); ok {
		f = trimmed
	}
	if len(f.Bytes) != fn.Size {
		e.Different = true
		e.Reason = fmt.Sprintf("size differs: the object's function %q is %d bytes, declared %d", f.Name, len(f.Bytes), fn.Size)
		return e
	}
	patched, unresolved := Patch(f, fn.Address, cfg)
	if len(unresolved) > 0 {
		e.Status = StatusSkipped
		e.Reason = skipReason(unresolved)
		return e
	}
	copy(image[off:off+fn.Size], patched)
	e.Status = StatusStitched
	e.Resolved = len(f.Fixups)
	return e
}

// skipReason names the first few unresolved fixups.
func skipReason(unresolved []Unresolved) string {
	var parts []string
	for i, u := range unresolved {
		if i == 3 {
			parts = append(parts, fmt.Sprintf("and %d more", len(unresolved)-3))
			break
		}
		target := "an unnamed target"
		if u.Symbol != "" {
			target = fmt.Sprintf("%q", u.Symbol)
		}
		parts = append(parts, fmt.Sprintf("%d-byte fixup to %s at +%d", u.Width, target, u.Offset))
	}
	return "unresolved " + strings.Join(parts, ", ")
}

// checkOverlap refuses a list in which two functions cover some of the same addresses.
func checkOverlap(list []Function) error {
	idx := make([]int, len(list))
	for i := range idx {
		idx[i] = i
	}
	sort.Slice(idx, func(a, b int) bool { return list[idx[a]].Address < list[idx[b]].Address })
	for k := 1; k < len(idx); k++ {
		prev, cur := list[idx[k-1]], list[idx[k]]
		if int(prev.Address)+prev.Size > int(cur.Address) {
			return fmt.Errorf("functions %q and %q overlap", prev.Name, cur.Name)
		}
	}
	return nil
}
