package layout

import (
	"reflect"
	"testing"
)

func scan(t *testing.T, code ...byte) Result {
	t.Helper()
	return Scan(code, 0x401000)
}

// shape is the part of an access the tests compare.
func shape(a Access) [4]int {
	flags := 0
	if a.Read {
		flags |= 1
	}
	if a.Write {
		flags |= 2
	}
	if a.Address {
		flags |= 4
	}
	return [4]int{int(a.Offset), a.Width, flags, int(a.Mask)}
}

func shapes(r Result) [][4]int {
	var out [][4]int
	for _, a := range r.Accesses {
		out = append(out, shape(a))
	}
	return out
}

func TestAGetterReadsOneField(t *testing.T) {
	r := scan(t, 0x8B, 0x41, 0x08, 0xC3) // mov eax,[ecx+8]; ret
	if want := [][4]int{{8, 4, 1, 0}}; !reflect.DeepEqual(shapes(r), want) {
		t.Errorf("accesses %v, want %v", shapes(r), want)
	}
}

func TestSignAndFloatComeFromTheInstruction(t *testing.T) {
	r := scan(t, 0x0F, 0xBE, 0x41, 0x04, 0x0F, 0xB7, 0x51, 0x06, 0xD9, 0x41, 0x08, 0xDD, 0x41, 0x10, 0xC3)
	if len(r.Accesses) != 4 {
		t.Fatalf("accesses %v", r.Accesses)
	}
	if a := r.Accesses[0]; a.Sign != "signed" || a.Width != 1 {
		t.Errorf("movsx byte: %+v", a)
	}
	if a := r.Accesses[1]; a.Sign != "unsigned" || a.Width != 2 || a.Offset != 6 {
		t.Errorf("movzx word: %+v", a)
	}
	if a := r.Accesses[2]; a.Float != "float" || a.Width != 4 {
		t.Errorf("fld dword: %+v", a)
	}
	if a := r.Accesses[3]; a.Float != "double" || a.Width != 8 {
		t.Errorf("fld qword: %+v", a)
	}
}

func TestAByteTestWithAMaskIsABitAccess(t *testing.T) {
	r := scan(t, 0xF6, 0x41, 0x05, 0x04, 0xC3) // test byte ptr [ecx+5],4; ret
	if want := [][4]int{{5, 1, 1, 4}}; !reflect.DeepEqual(shapes(r), want) {
		t.Errorf("accesses %v, want %v", shapes(r), want)
	}
}

func TestAStoreOfAConstantKeepsTheValue(t *testing.T) {
	r := scan(t, 0xC7, 0x41, 0x0C, 0x05, 0x00, 0x00, 0x00, 0xC3) // mov dword ptr [ecx+0xc],5; ret
	if len(r.Accesses) != 1 {
		t.Fatalf("accesses %+v", r.Accesses)
	}
	if a := r.Accesses[0]; !a.Write || a.Read || !a.HasValue || a.Value != 5 {
		t.Errorf("accesses %+v", r.Accesses)
	}
}

func TestACopyOfThisInAnotherRegisterIsFollowed(t *testing.T) {
	// push esi; mov esi,ecx; mov eax,[esi+4]; pop esi; ret
	r := scan(t, 0x56, 0x8B, 0xF1, 0x8B, 0x46, 0x04, 0x5E, 0xC3)
	if want := [][4]int{{4, 4, 1, 0}}; !reflect.DeepEqual(shapes(r), want) {
		t.Errorf("accesses %v, want %v", shapes(r), want)
	}
}

func TestACallLosesEcxButNotACalleeSavedCopy(t *testing.T) {
	// mov esi,ecx; call next; mov eax,[ecx+4]; mov edx,[esi+8]; ret
	r := scan(t, 0x8B, 0xF1, 0xE8, 0, 0, 0, 0, 0x8B, 0x41, 0x04, 0x8B, 0x56, 0x08, 0xC3)
	if want := [][4]int{{8, 4, 1, 0}}; !reflect.DeepEqual(shapes(r), want) {
		t.Errorf("accesses %v, want %v: ecx after the call is not this, esi is", shapes(r), want)
	}
}

func TestADirectCallWithThisInEcxIsRecorded(t *testing.T) {
	r := scan(t, 0xE8, 0x10, 0x00, 0x00, 0x00, 0xC3) // call +0x10; ret
	if want := []uint32{0x401015}; !reflect.DeepEqual(r.ThisCalls, want) {
		t.Errorf("this calls %#x, want %#x", r.ThisCalls, want)
	}
	if want := []uint32{0x401000}; !reflect.DeepEqual(r.ThisCallSites, want) {
		t.Errorf("this call sites %#x, want %#x", r.ThisCallSites, want)
	}
}

func TestAJoinKeepsThisOnlyWhereEveryPathDoes(t *testing.T) {
	// test edx,edx; jz +2; xor ecx,ecx; mov eax,[ecx+4]; ret
	lost := scan(t, 0x85, 0xD2, 0x74, 0x02, 0x33, 0xC9, 0x8B, 0x41, 0x04, 0xC3)
	if len(lost.Accesses) != 0 {
		t.Errorf("accesses %v: one path set ecx to zero, so the read at the join is not of this", shapes(lost))
	}
	// test edx,edx; jz +5; mov edx,1; mov eax,[ecx+4]; ret
	kept := scan(t, 0x85, 0xD2, 0x74, 0x05, 0xBA, 0x01, 0x00, 0x00, 0x00, 0x8B, 0x41, 0x04, 0xC3)
	if want := [][4]int{{4, 4, 1, 0}}; !reflect.DeepEqual(shapes(kept), want) {
		t.Errorf("accesses %v, want %v", shapes(kept), want)
	}
}

func TestALoopKeepsThisAcrossTheBackEdge(t *testing.T) {
	// mov eax,[ecx+4]; dec edx; jnz -6; ret
	r := scan(t, 0x8B, 0x41, 0x04, 0x4A, 0x75, 0xFA, 0xC3)
	if want := [][4]int{{4, 4, 1, 0}}; !reflect.DeepEqual(shapes(r), want) {
		t.Errorf("accesses %v, want %v", shapes(r), want)
	}
}

func TestThisSavedInTheFrameIsFollowedBackOut(t *testing.T) {
	// push ebp; mov ebp,esp; push ecx; mov [ebp-4],ecx; mov eax,[ebp-4]; mov eax,[eax+0xc]; mov esp,ebp; pop ebp; ret
	r := scan(t, 0x55, 0x8B, 0xEC, 0x51, 0x89, 0x4D, 0xFC, 0x8B, 0x45, 0xFC, 0x8B, 0x40, 0x0C, 0x8B, 0xE5, 0x5D, 0xC3)
	if want := [][4]int{{12, 4, 1, 0}}; !reflect.DeepEqual(shapes(r), want) {
		t.Errorf("accesses %v, want %v", shapes(r), want)
	}
}

func TestWithoutAFramePrologueEbpIsARegisterAndHoldsNoSlot(t *testing.T) {
	// mov [ebp-4],ecx; mov eax,[ebp-4]; mov eax,[eax+0xc]; ret, in a function built with /Oy: ebp is the caller's.
	r := scan(t, 0x89, 0x4D, 0xFC, 0x8B, 0x45, 0xFC, 0x8B, 0x40, 0x0C, 0xC3)
	if len(r.Accesses) != 0 {
		t.Errorf("accesses %v: [ebp-4] is not a slot of this function's frame", shapes(r))
	}
}

func TestAChangedEbpLosesTheSavedThis(t *testing.T) {
	// push ebp; mov ebp,esp; mov [ebp-4],ecx; mov ebp,eax; mov eax,[ebp-4]; mov eax,[eax+0xc]; ret
	r := scan(t, 0x55, 0x8B, 0xEC, 0x89, 0x4D, 0xFC, 0x8B, 0xE8, 0x8B, 0x45, 0xFC, 0x8B, 0x40, 0x0C, 0xC3)
	if len(r.Accesses) != 0 {
		t.Errorf("accesses %v: ebp was changed, so [ebp-4] is not the slot this was saved in", shapes(r))
	}
}

func TestLeaIsAnAddressAndNotAWidth(t *testing.T) {
	r := scan(t, 0x8D, 0x41, 0x10, 0xC3) // lea eax,[ecx+0x10]; ret
	if len(r.Accesses) != 1 || !r.Accesses[0].Address || r.Accesses[0].Width != 0 || r.Accesses[0].Offset != 0x10 {
		t.Errorf("accesses %+v", r.Accesses)
	}
}

func TestACallThroughTheFirstWordIsAVirtualCall(t *testing.T) {
	r := scan(t, 0x8B, 0x01, 0xFF, 0x50, 0x08, 0xC3) // mov eax,[ecx]; call [eax+8]; ret
	if want := []int{2}; !reflect.DeepEqual(r.VirtualCalls, want) {
		t.Errorf("virtual calls %v, want slot %v", r.VirtualCalls, want)
	}
}

func TestAnIndirectJumpIsReportedAndWhatFollowsIsLeftOut(t *testing.T) {
	// jmp [eax*4]; mov eax,[ecx+4]; ret: the bytes after the jump are reached by no path the scan can see.
	r := scan(t, 0xFF, 0x24, 0x85, 0, 0, 0, 0, 0x8B, 0x41, 0x04, 0xC3)
	if r.Skipped != "an indirect jump" || len(r.Accesses) != 0 {
		t.Errorf("skipped %q, accesses %v", r.Skipped, r.Accesses)
	}
}

func TestAnIndexedAccessIsMarkedAndHasNoWidth(t *testing.T) {
	r := scan(t, 0x8B, 0x44, 0x81, 0x08, 0xC3) // mov eax,[ecx+eax*4+8]; ret
	if len(r.Accesses) != 1 || !r.Accesses[0].Indexed || r.Accesses[0].Width != 0 || r.Accesses[0].Offset != 8 {
		t.Errorf("accesses %+v", r.Accesses)
	}
}
