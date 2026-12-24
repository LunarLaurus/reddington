// Package ehparent finds, for the functions of a Visual C++ program that are exception cleanup code, the function they are
// part of. A function with an exception frame pushes the address of its handler; the handler loads the address of the
// function's FuncInfo record (a magic number, a state count and the address of an unwind map) and jumps to the run-time
// library; the unwind map lists the cleanup funclets. So a funclet whose address stands in an unwind map belongs to the
// function that pushes the handler that loads that map. The compiler writes the funclet with its parent and a person never
// writes it alone.
//
// Nothing here is a guess about shape: a start gets a parent only when every link of that chain is found in the program's
// bytes and exactly one function holds the last link.
package ehparent

import (
	"bytes"
	"encoding/binary"
	"sort"

	"reddington/internal/adapters/x86/pe"
)

// Func is one function of the program: where it starts and how many bytes it spans.
type Func struct {
	Address uint32
	Size    int
}

const (
	// codeFlag is the section characteristic that marks code.
	codeFlag = 0x20
	// maxStates bounds the state count of a FuncInfo record the scan accepts.
	maxStates = 4096
	// magicLow and magicHigh are the FuncInfo magic numbers of Visual C++ 4 to 8.
	magicLow, magicHigh = 0x19930520, 0x19930522
)

// funcInfo is one FuncInfo record found in the data: its address and the address and length of its unwind map.
type funcInfo struct {
	address, unwind uint32
	states          uint32
}

// Find returns the parent of every start it can prove one for: the function (a start in owners) that pushes the handler of
// the unwind map that names the start as a cleanup action, or that is itself the handler. A start with no complete chain, or
// whose chain ends at more than one function, is not in the result. owners are the functions of the program known to hold
// code, sorted or not; starts are the addresses to look for.
func Find(img *pe.Image, starts []uint32, owners []Func) map[uint32]uint32 {
	sorted := append([]Func(nil), owners...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Address < sorted[j].Address })
	owner := func(a uint32) (uint32, bool) {
		i := sort.Search(len(sorted), func(i int) bool { return sorted[i].Address > a }) - 1
		if i >= 0 && a < sorted[i].Address+uint32(sorted[i].Size) { //nolint:gosec // G115: a function's size is small and positive
			return sorted[i].Address, true
		}
		return 0, false
	}
	isStart := make(map[uint32]bool, len(starts))
	for _, s := range starts {
		isStart[s] = true
	}

	infos := funcInfos(img)
	infoAt := make(map[uint32]bool, len(infos))
	for _, f := range infos {
		infoAt[f.address] = true
	}
	// Each unwind action that is one of the starts, with the FuncInfo records whose maps name it.
	actionInfos := map[uint32][]uint32{}
	for _, f := range infos {
		for i := uint32(0); i < f.states; i++ {
			if action, ok := readU32(img, f.unwind+8*i+4); ok && isStart[action] {
				actionInfos[action] = append(actionInfos[action], f.address)
			}
		}
	}
	// Each FuncInfo's handlers: mov eax, FuncInfo followed by a jmp.
	handlers := map[uint32][]uint32{}
	forEachCode(img, func(base uint32, code []byte) {
		for p := 0; p+10 <= len(code); p++ {
			if code[p] == 0xb8 && code[p+5] == 0xe9 {
				if v := binary.LittleEndian.Uint32(code[p+1:]); infoAt[v] {
					handlers[v] = append(handlers[v], base+uint32(p)) //nolint:gosec // G115: p is inside a section
				}
			}
		}
	})
	// Each handler's users: the code that holds its address as a 4-byte value.
	handlerSet := map[uint32]bool{}
	for _, hs := range handlers {
		for _, h := range hs {
			handlerSet[h] = true
		}
	}
	users := map[uint32][]uint32{}
	forEachCode(img, func(base uint32, code []byte) {
		for p := 0; p+4 <= len(code); p++ {
			if v := binary.LittleEndian.Uint32(code[p:]); handlerSet[v] {
				users[v] = append(users[v], base+uint32(p)) //nolint:gosec // G115: p is inside a section
			}
		}
	})
	parentsOf := func(info uint32) map[uint32]bool {
		out := map[uint32]bool{}
		for _, h := range handlers[info] {
			for _, at := range users[h] {
				if p, ok := owner(at); ok {
					out[p] = true
				}
			}
		}
		return out
	}

	result := map[uint32]uint32{}
	assign := func(start uint32, infoList []uint32) {
		all := map[uint32]bool{}
		for _, info := range infoList {
			for p := range parentsOf(info) {
				all[p] = true
			}
		}
		if len(all) != 1 {
			return
		}
		for p := range all {
			if p != start {
				result[start] = p
			}
		}
	}
	for action, list := range actionInfos {
		assign(action, list)
	}
	// A start that is itself a handler is part of the same parent.
	for info, hs := range handlers {
		for _, h := range hs {
			if isStart[h] {
				assign(h, []uint32{info})
			}
		}
	}
	return result
}

// funcInfos finds the FuncInfo records of the program: a magic number at a 4-byte boundary of a data section, a plausible state
// count and an unwind map that lies in the data.
func funcInfos(img *pe.Image) []funcInfo {
	var out []funcInfo
	for _, s := range img.Sections {
		if s.Characteristics&codeFlag != 0 {
			continue
		}
		n := int(min(s.RawSize, s.VirtualSize))
		b, err := img.ReadAt(s.VA, n)
		if err != nil {
			continue
		}
		for p := 0; p+12 <= len(b); p += 4 {
			magic := binary.LittleEndian.Uint32(b[p:])
			if magic < magicLow || magic > magicHigh {
				continue
			}
			states, unwind := binary.LittleEndian.Uint32(b[p+4:]), binary.LittleEndian.Uint32(b[p+8:])
			if states == 0 || states > maxStates || !img.Contains(unwind) {
				continue
			}
			out = append(out, funcInfo{address: s.VA + uint32(p), unwind: unwind, states: states}) //nolint:gosec // G115: p is inside a section
		}
	}
	return out
}

// forEachCode calls f with the bytes of every code section.
func forEachCode(img *pe.Image, f func(base uint32, code []byte)) {
	for _, s := range img.Sections {
		if s.Characteristics&codeFlag == 0 {
			continue
		}
		b, err := img.ReadAt(s.VA, int(min(s.RawSize, s.VirtualSize)))
		if err == nil {
			f(s.VA, bytes.Clone(b))
		}
	}
}

func readU32(img *pe.Image, a uint32) (uint32, bool) {
	b, err := img.ReadAt(a, 4)
	if err != nil {
		return 0, false
	}
	return binary.LittleEndian.Uint32(b), true
}
