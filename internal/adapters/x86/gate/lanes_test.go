package gate

import "testing"

// An instruction taken from one place and put in another is one of Order's deletions and one of its insertions, and
// Moved names the pair. The bytes after it are not counted again as differing.
func TestAMovedInstructionIsShownInsideOrder(t *testing.T) {
	// inc eax; dec ecx; dec edx; ret against dec ecx; dec edx; inc eax; ret
	d := Measure([]byte{0x40, 0x49, 0x4a, 0xc3}, nil, []byte{0x49, 0x4a, 0x40, 0xc3}, nil)
	if d.Order != 2 || d.Inserted != 1 || d.Deleted != 1 || d.Moved != 1 {
		t.Errorf("order: %+v", d)
	}
	if d.Bytes != 3 || d.AlignedBytes != 0 {
		t.Errorf("bytes: %+v", d)
	}
}

func TestAnInsertedInstructionDoesNotCountEveryByteAfterIt(t *testing.T) {
	d := Measure([]byte{0x90, 0x40, 0x49, 0x4a, 0xc3}, nil, []byte{0x40, 0x49, 0x4a, 0xc3}, nil)
	if d.Order != 1 || d.Inserted != 1 || d.AlignedBytes != 0 || d.Bytes == 0 {
		t.Errorf("%+v", d)
	}
}

func TestTheTotalIsThePointsOfTheLanes(t *testing.T) {
	d := Distance{Order: 1, Size: 1, Slots: 1, RegsLocal: 1, RegsEval: 1, Bytes: 9, AlignedBytes: 1, References: 1,
		Inserted: 1}
	if got := d.Total(); got != 100+20+10+5+3+1+1 {
		t.Errorf("total %d", got)
	}
	if d.Refused() != 1 || len(d.Lanes()) != len(LaneNames) {
		t.Errorf("lanes %+v", d.Lanes())
	}
}

// A refusal the six ranked lanes do not see still shows: each of the other lanes alone gives a total above 0.
func TestARefusalTheSixLanesDoNotSeeStillShows(t *testing.T) {
	for name, d := range map[string]Distance{"references": {References: 1}, "data": {Data: 1}, "body": {Body: 1},
		"masked": {Masked: 1}, "no_ret": {NoRet: 1}, "bases": {Bases: 1}} {
		if d.Packed() != 0 || d.Total() == 0 {
			t.Errorf("%s: packed %d total %d", name, d.Packed(), d.Total())
		}
	}
}

func TestADifferentFunctionNeverTotalsNothing(t *testing.T) {
	d := Distance{}
	d.floor()
	if d.Total() == 0 {
		t.Errorf("%+v", d)
	}
}
