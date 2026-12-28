package gate

import (
	"strings"
	"testing"

	"reddington/internal/adapters/x86/ne"
	"reddington/internal/adapters/x86/object"
	fx "reddington/internal/adapters/x86/x86fixture"
)

// loadsSegment is how an interrupt function starts: mov ax,SEG; mov ds,ax; retf. The object names the segment `named`
// of its own module; with _DATA the linker puts it in DGROUP, so the loader must write the selector of the automatic
// data segment (segment 2 here).
func loadsSegment(t *testing.T, named string, relocs []fx.NEReloc) Verdict {
	t.Helper()
	code := []byte{0xb8, 0xff, 0xff, 0x8e, 0xd8, 0xcb}
	seg1 := make([]byte, 0x40)
	copy(seg1[0x10:], code)
	cfg := workspace16(t, fx.NE([]fx.NESegment{
		{Code: true, Data: seg1, Relocs: relocs},
		{Data: make([]byte, 0x200)},
		{Data: make([]byte, 0x20)},
	}, nil, []string{"KERNEL"}, nil))
	cfg.Function.Size = len(code)
	cfg.Symbols = map[string]uint32{"_F": 1<<16 | 0x10}
	v, _ := check16Verdict(t, cfg, fx.Module16{Name: "F", Code: []byte{0xb8, 0, 0, 0x8e, 0xd8, 0xcb},
		Refs: []fx.Ref16{{Offset: 1, Loc: fx.OMFSegment, Segment: named}}})
	return v
}

func TestSixteenBitOnlyAnInternalSegmentRelocationNamesDGROUP(t *testing.T) {
	c := &compare16{img: &ne.Image{AutoData: 2}}
	data := &object.Segment{Name: "_DATA"}
	r := ne.Reloc{Source: ne.SourceSegment, Kind: ne.TargetInternal, Segment: 2}
	if why := c.selectorOfDGROUP(data, r); why != "" {
		t.Errorf("a segment relocation to DGROUP: %s", why)
	}
	r.Kind = ne.TargetOrdinal
	if why := c.selectorOfDGROUP(data, r); why == "" {
		t.Error("an imported target with DGROUP's number was accepted")
	}
}

func TestSixteenBitTheSelectorOfDGROUPIsResolved(t *testing.T) {
	to := func(segment uint16) []fx.NEReloc {
		return []fx.NEReloc{{Source: fx.NESourceSegment, Flags: fx.NETargetInternal, Sites: []uint16{0x11},
			Target1: segment}}
	}
	if v := loadsSegment(t, "_DATA", to(2)); !v.Same || v.Resolved != 1 || v.Masked != 0 {
		t.Fatalf("verdict %+v", v)
	}
	cases := map[string]struct {
		named  string
		relocs []fx.NEReloc
		reason string
	}{
		"another data segment": {"_DATA", to(3), "DGROUP"},
		"no relocation":        {"_DATA", nil, "DGROUP"},
		"an offset relocation": {"_DATA", []fx.NEReloc{{Source: fx.NESourceOffset, Flags: fx.NETargetInternal,
			Sites: []uint16{0x11}, Target1: 2}}, "DGROUP"},
		"an imported target": {"_DATA", []fx.NEReloc{{Source: fx.NESourceSegment, Flags: fx.NETargetOrdinal,
			Sites: []uint16{0x11}, Target1: 1, Target2: 1}}, "DGROUP"},
		"the module's code segment": {"F_TEXT", to(2), "not checked by the 16-bit gate yet"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if v := loadsSegment(t, c.named, c.relocs); v.Same || !strings.Contains(v.Reason, c.reason) {
				t.Errorf("verdict %+v", v)
			}
		})
	}
}
