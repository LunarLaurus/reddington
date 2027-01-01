package gate

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

// stitchWorkspace is listWorkspace with the target image read back, so tests can compare the stitched image to it.
func stitchWorkspace(t *testing.T, n int) (Config, []Function, *listStub, []byte) {
	t.Helper()
	cfg, list, stub := listWorkspace(t, n)
	original, err := os.ReadFile(cfg.Target)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, list, stub, original
}

func TestStitchSameBytesGiveAnEqualImage(t *testing.T) {
	cfg, list, stub, original := stitchWorkspace(t, 3)
	keep := append([]byte(nil), original...)
	rep, err := Stitch(context.Background(), cfg, list, original, StitchOptions{}, stub)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Equal || rep.Differing != 0 || rep.Stitched != 3 || rep.BytesStitched != 9 || rep.Skipped != 0 || rep.Refused != 0 {
		t.Fatalf("report = %+v", rep)
	}
	if !bytes.Equal(rep.Image, original) {
		t.Fatal("the image differs from the original")
	}
	if !bytes.Equal(original, keep) {
		t.Fatal("Stitch changed the original it was given")
	}
	if &rep.Image[0] == &original[0] {
		t.Fatal("the image shares memory with the original")
	}
	for i, e := range rep.Entries {
		if e.Status != StatusStitched || e.Function.Name != list[i].Name {
			t.Errorf("entry %d = %+v", i, e)
		}
	}
}

func TestStitchCountsTheBytesThatDiffer(t *testing.T) {
	cfg, list, stub, original := stitchWorkspace(t, 3)
	stub.objects["f1.cpp"] = x86fixture.OMF([]x86fixture.Func{{Name: "@f1$qv", Code: []byte{0xb0, 0x63, 0xc3}}})
	rep, err := Stitch(context.Background(), cfg, list, original, StitchOptions{}, stub)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Equal || rep.Differing != 1 || rep.Stitched != 3 {
		t.Fatalf("report = %+v", rep)
	}
}

func TestStitchSkipsAFunctionWithAnUnresolvedFixup(t *testing.T) {
	cfg, list, stub, _ := stitchWorkspace(t, 3)
	list[1].Size = 7
	// A 7-byte call function; the target bytes at its range are whatever the image holds, so only skipping can keep them.
	stub.objects["f1.cpp"] = x86fixture.OMF([]x86fixture.Func{{Name: "@f1$qv", Code: []byte{0xe8, 0, 0, 0, 0, 0x90, 0xc3},
		Refs: []x86fixture.Ref{{Offset: 1, Symbol: "_printf", Rel: true}}}})
	list[2].Address = list[1].Address + 7 // keep the ranges apart (the image is longer than the list needs)
	original := x86fixture.PE(0x400000, append(append([]byte(nil), codeOf(0)...), make([]byte, 40)...))
	list[2].Source = "f2.cpp"
	rep, err := Stitch(context.Background(), cfg, list[:2], original, StitchOptions{}, stub)
	if err != nil {
		t.Fatal(err)
	}
	e := rep.Entries[1]
	if e.Status != StatusSkipped || !strings.Contains(e.Reason, `"_printf"`) || !strings.Contains(e.Reason, "+1") {
		t.Fatalf("entry = %+v", e)
	}
	if rep.Stitched != 1 || rep.Skipped != 1 || rep.BytesStitched != 3 || !rep.Equal {
		t.Fatalf("report = %+v", rep)
	}
}

// The gate passes a function whose object carries alignment padding behind it, so Stitch writes it too.
func TestStitchWritesAPaddedFunction(t *testing.T) {
	cfg, list, stub, original := stitchWorkspace(t, 3)
	stub.objects["f1.cpp"] = x86fixture.OMF([]x86fixture.Func{{Name: "@f1$qv", Code: append(codeOf(1), 0x90, 0x90, 0xcc)}})
	rep, err := Stitch(context.Background(), cfg, list, original, StitchOptions{FromZero: true}, stub)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Equal || rep.Stitched != 3 || rep.BytesStitched != 9 {
		t.Fatalf("report = %+v", rep)
	}
}

// Bytes behind the declared size that are not padding, and padding behind bytes that do not end the function, stay refused.
func TestStitchRefusesATailThatIsNotPadding(t *testing.T) {
	for name, f := range map[string]x86fixture.Func{
		"code behind": {Name: "@f1$qv", Code: append(codeOf(1), 0x90, 0xc3)},
		"reference behind": {Name: "@f1$qv", Code: append(codeOf(1), 0x90, 0x90, 0x90, 0x90),
			Refs: []x86fixture.Ref{{Offset: 3, Symbol: "_printf", Rel: true}}},
		"no ret before": {Name: "@f1$qv", Code: []byte{0xb0, 0x01, 0x40, 0x90}},
	} {
		cfg, list, stub, original := stitchWorkspace(t, 3)
		stub.objects["f1.cpp"] = x86fixture.OMF([]x86fixture.Func{f})
		rep, err := Stitch(context.Background(), cfg, list, original, StitchOptions{}, stub)
		if err != nil {
			t.Fatal(err)
		}
		if e := rep.Entries[1]; e.Status != StatusRefused || !e.Different {
			t.Errorf("%s: entry = %+v", name, e)
		}
	}
}

func TestStitchRefusesASizeMismatch(t *testing.T) {
	cfg, list, stub, original := stitchWorkspace(t, 3)
	list[1].Size = 2 // the object's function is 3 bytes
	rep, err := Stitch(context.Background(), cfg, list, original, StitchOptions{}, stub)
	if err != nil {
		t.Fatal(err)
	}
	e := rep.Entries[1]
	if e.Status != StatusRefused || !e.Different || e.Err != nil || !strings.Contains(e.Reason, "size differs") || rep.Refused != 1 {
		t.Fatalf("entry = %+v, report = %+v", e, rep)
	}
	if !rep.Equal {
		t.Fatal("a refused function changed the image")
	}
}

func TestStitchRefusesAnAddressOutsideTheFileData(t *testing.T) {
	cfg, list, stub, original := stitchWorkspace(t, 3)
	list[2].Address = 0x409000
	rep, err := Stitch(context.Background(), cfg, list, original, StitchOptions{}, stub)
	if err != nil {
		t.Fatal(err)
	}
	e := rep.Entries[2]
	var ce *CompileError
	if e.Status != StatusRefused || e.Err == nil || errors.As(e.Err, &ce) || e.Different || !strings.Contains(e.Reason, "not inside") {
		t.Fatalf("entry = %+v", e)
	}
	if !rep.Equal || rep.Stitched != 2 {
		t.Fatalf("report = %+v", rep)
	}
}

func TestStitchRecordsCompileAndRefusalErrors(t *testing.T) {
	cfg, list, stub, original := stitchWorkspace(t, 2)
	stub.fail["f0.cpp"] = true
	rep, err := Stitch(context.Background(), cfg, list, original, StitchOptions{}, stub)
	var ce *CompileError
	if err != nil || rep.Entries[0].Status != StatusRefused || !errors.As(rep.Entries[0].Err, &ce) || rep.Entries[1].Status != StatusStitched {
		t.Fatalf("report = %+v, err = %v", rep, err)
	}
}

func TestStitchRefusesOverlappingFunctions(t *testing.T) {
	cfg, list, stub, original := stitchWorkspace(t, 3)
	list[1].Address = list[0].Address + 2
	_, err := Stitch(context.Background(), cfg, list, original, StitchOptions{}, stub)
	if err == nil || !strings.Contains(err.Error(), "overlap") || stub.peak != 0 {
		t.Fatalf("err = %v, compiler ran: %v", err, stub.peak != 0)
	}
}

func TestStitchRefusesAnImageThatIsNotAPE(t *testing.T) {
	cfg, list, stub, _ := stitchWorkspace(t, 1)
	if _, err := Stitch(context.Background(), cfg, list, []byte("MZ nothing"), StitchOptions{}, stub); err == nil {
		t.Fatal("a non-PE image was accepted")
	}
}

func TestStitchWritesTheRel32TheLinkerWould(t *testing.T) {
	cfg, list, stub, _ := stitchWorkspace(t, 1)
	target := []byte{0xe8, 0xfb, 0x0f, 0x00, 0x00, 0xc3} // call 0x402000 from 0x401000
	original := x86fixture.PE(0x400000, target)
	list[0].Size = 6
	stub.objects["f0.cpp"] = x86fixture.OMF([]x86fixture.Func{{Name: "@f0$qv", Code: []byte{0xe8, 0, 0, 0, 0, 0xc3},
		Refs: []x86fixture.Ref{{Offset: 1, Symbol: "_g", Rel: true}}}})

	cfg.Symbols = map[string]uint32{"_g": 0x402000}
	rep, err := Stitch(context.Background(), cfg, list, original, StitchOptions{}, stub)
	if err != nil || !rep.Equal || rep.Stitched != 1 || !bytes.Equal(rep.Image, original) {
		t.Fatalf("right map: report = %+v, err = %v", rep, err)
	}

	cfg.Symbols = map[string]uint32{"_g": 0x402010} // the wrong function: the written rel32 differs from the original
	rep, err = Stitch(context.Background(), cfg, list, original, StitchOptions{}, stub)
	if err != nil || rep.Equal || rep.Differing != 2 {
		t.Fatalf("wrong map: report = %+v, err = %v", rep, err)
	}
}

func TestStitchFromZeroProvesCoverage(t *testing.T) {
	cfg, list, stub, original := stitchWorkspace(t, 3)
	rep, err := Stitch(context.Background(), cfg, list, original, StitchOptions{FromZero: true}, stub)
	if err != nil || !rep.Equal || rep.Differing != 0 || rep.Stitched != 3 {
		t.Fatalf("report = %+v, err = %v", rep, err)
	}
	// A skipped function is restored from the original, so equality speaks only for the stitched ranges.
	original = x86fixture.PE(0x400000, append(append(append(append([]byte(nil), codeOf(0)...), codeOf(1)...), []byte{0xe8, 9, 9, 9, 9, 0x90, 0xc3}...), 0, 0, 0))
	list[2].Size = 7
	list[2].Address = 0x401006
	stub.objects["f2.cpp"] = x86fixture.OMF([]x86fixture.Func{{Name: "@f2$qv", Code: []byte{0xe8, 0, 0, 0, 0, 0x90, 0xc3},
		Refs: []x86fixture.Ref{{Offset: 1, Symbol: "_x", Rel: true}}}})
	rep, err = Stitch(context.Background(), cfg, list, original, StitchOptions{FromZero: true}, stub)
	if err != nil || !rep.Equal || rep.Skipped != 1 || rep.Stitched != 2 || !bytes.Equal(rep.Image, original) {
		t.Fatalf("with a skipped function: report = %+v, err = %v", rep, err)
	}
}

func TestStartImageZeroFillsOnlyTheFunctionRanges(t *testing.T) {
	original := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	list := []Function{{Size: 2}, {Size: 3}, {Size: 1}}
	offsets := []int{1, 4, -1} // the third range is outside the file data
	got := startImage(original, list, offsets, true)
	if !bytes.Equal(got, []byte{1, 0, 0, 4, 0, 0, 0, 8}) {
		t.Fatalf("zeroed image = %v", got)
	}
	if !bytes.Equal(original, []byte{1, 2, 3, 4, 5, 6, 7, 8}) {
		t.Fatal("the original changed")
	}
	if got := startImage(original, list, offsets, false); !bytes.Equal(got, original) || &got[0] == &original[0] {
		t.Fatalf("plain copy = %v", got)
	}
}
