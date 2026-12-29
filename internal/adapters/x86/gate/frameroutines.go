package gate

import (
	"context"
	"encoding/binary"
	"errors"
	"slices"
)

// Routine is one clean-up routine of a function compiled with C++ exception handling, where the target has it.
type Routine struct {
	Address uint32
	Size    int
}

// frameInfoMagic starts the FuncInfo table Visual C++ 5 and 6 write for a frame handler.
const frameInfoMagic = 0x19930520

// maxStates bounds the states of one unwind table: a larger count means the bytes are no such table.
const maxStates = 4096

// FrameRoutines reads where the target keeps the clean-up routines of the function at fn, in the order the compiler
// writes them: each unwind action by address, then the frame handler. A function with no C++ frame has none, and no
// error. The routines lie one behind the other, so each ends where the next begins; the handler is 10 bytes.
func FrameRoutines(target string, fn Function) ([]Routine, error) {
	img, code, err := readTarget(target, fn)
	if err != nil {
		return nil, err
	}
	word := func(va uint32) (uint32, bool) {
		b, err := img.ReadAt(va, 4)
		if err != nil {
			return 0, false
		}
		return binary.LittleEndian.Uint32(b), true
	}
	handler := frameHandler(code)
	if handler == 0 {
		return nil, nil
	}
	// The handler is "mov eax, info; jmp __CxxFrameHandler".
	stub, err := img.ReadAt(handler, 10)
	if err != nil || stub[0] != 0xb8 || stub[5] != 0xe9 {
		return nil, nil
	}
	info := binary.LittleEndian.Uint32(stub[1:5])
	magic, ok := word(info)
	states, ok2 := word(info + 4)
	table, ok3 := word(info + 8)
	if !ok || !ok2 || !ok3 || magic != frameInfoMagic || states > maxStates {
		return nil, nil
	}
	var actions []uint32
	for i := uint32(0); i < states; i++ {
		action, ok := word(table + 8*i + 4)
		if !ok {
			return nil, errors.New("the unwind table leaves the image")
		}
		if action != 0 && action < handler {
			actions = append(actions, action)
		}
	}
	slices.Sort(actions)
	actions = slices.Compact(actions)
	var out []Routine
	for i, a := range actions {
		end := handler
		if i+1 < len(actions) {
			end = actions[i+1]
		}
		out = append(out, Routine{Address: a, Size: int(end - a)})
	}
	return append(out, Routine{Address: handler, Size: len(stub)}), nil
}

// frameHandler finds the handler a prologue installs: "push -1; push handler" among the first instructions, or
// "mov eax, handler; call __EH_prolog" at the start. It returns 0 when there is neither.
func frameHandler(code []byte) uint32 {
	for i := 0; i <= 16 && i+7 <= len(code); i++ {
		if code[i] == 0x6a && code[i+1] == 0xff && code[i+2] == 0x68 {
			return binary.LittleEndian.Uint32(code[i+3 : i+7])
		}
	}
	if len(code) >= 6 && code[0] == 0xb8 && code[5] == 0xe8 {
		return binary.LittleEndian.Uint32(code[1:5])
	}
	return 0
}

// Parent compiles a source and returns the compiler's own name for the function, which its clean-up routines are
// selected by.
func Parent(ctx context.Context, cfg Config, run Runner) (string, error) {
	obj, err := Compile(ctx, cfg, run)
	if err != nil {
		return "", err
	}
	f, err := Select(obj, cfg.Function)
	if err != nil {
		return "", err
	}
	return f.Name, nil
}
