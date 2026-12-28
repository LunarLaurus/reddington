package gate

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"

	"golang.org/x/arch/x86/x86asm"

	"reddington/internal/adapters/x86/object"
)

// cleanupSymbol names one clean-up routine of a function compiled with C++ exception handling: the parent's symbol,
// "|cleanup:" and the routine's position in the compiler's segment, from 0. Visual C++ writes the routines that
// destroy locals and members, and last the frame handler, into a .text$x segment behind the function, under labels
// ($L123) that change with every compile, so a list cannot name them any other way.
var cleanupSymbol = regexp.MustCompile(`^(.+)\|cleanup:(\d+)$`)

const cleanupSegment = ".text$x"

// selectCleanup returns routine number index of the parent's clean-up segment as a function of its own.
func selectCleanup(obj *object.Object, parent object.Function, index int) (object.Function, error) {
	segment := -1
	for _, fx := range parent.Fixups {
		target := fx.TargetSegment - 1
		if fx.Symbol != "" {
			for _, p := range obj.Publics {
				if p.Name == fx.Symbol {
					target = p.Segment
				}
			}
		}
		if target >= 0 && target < len(obj.Segments) && obj.Segments[target].Name == cleanupSegment {
			segment = target
		}
	}
	if segment < 0 {
		return object.Function{}, fmt.Errorf("%w: %q has no clean-up segment", object.ErrNotFound, parent.Name)
	}
	seg := obj.Segments[segment]
	ends, err := routineEnds(seg)
	if err != nil {
		return object.Function{}, err
	}
	if index < 0 || index >= len(ends) {
		return object.Function{}, fmt.Errorf("%w: %q has %d clean-up routines, so there is no routine %d",
			object.ErrNotFound, parent.Name, len(ends), index)
	}
	start := uint32(0)
	if index > 0 {
		start = ends[index-1]
	}
	end := ends[index]
	f := object.Function{Name: parent.Name + "|cleanup:" + strconv.Itoa(index), Segment: segment, Offset: start,
		Bytes: slices.Clone(seg.Data[start:end]), Mask: slices.Clone(seg.Mask[start:end])}
	for _, fx := range seg.Fixups {
		if fx.Offset >= start && int(fx.Offset)+fx.Width <= int(end) {
			fx.Offset -= start
			f.Fixups = append(f.Fixups, fx)
		}
	}
	return f, nil
}

// routineEnds cuts the segment after each ret and jmp that no earlier branch jumps past. The routine that destroys
// a returned object tests a flag first and jumps over its jmp to a ret, and that ret belongs to it.
func routineEnds(seg *object.Segment) ([]uint32, error) {
	size := min(int(seg.Length), len(seg.Data), len(seg.Mask))
	var ends []uint32
	for at, reach := 0, 0; at < size; {
		inst, err := x86asm.Decode(seg.Data[at:size], 32)
		if err == nil && inst.Len < 1 {
			err = errors.New("an instruction of no length")
		}
		if err != nil {
			return nil, fmt.Errorf("%w: the clean-up segment does not decode at byte %d: %w", object.ErrNotFound, at, err)
		}
		at += inst.Len
		if rel, ok := inst.Args[0].(x86asm.Rel); ok && inst.Op != x86asm.CALL && inst.Op != x86asm.JMP {
			reach = max(reach, at+int(rel))
		}
		if (inst.Op == x86asm.RET || inst.Op == x86asm.JMP) && at > reach {
			ends = append(ends, uint32(at)) //nolint:gosec // G115: at is at most the segment's uint32 length
		}
	}
	return ends, nil
}
