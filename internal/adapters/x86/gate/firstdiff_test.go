package gate

import (
	"context"
	"testing"
)

func TestVerdictFirstDiff(t *testing.T) {
	cfg := workspace(t, body, "int f() { return 0; }")
	v, err := Check(context.Background(), cfg, &stubRunner{object: omfWith(body)})
	if err != nil || !v.Same || v.FirstDiff != nil {
		t.Fatalf("same: verdict = %+v, err = %v", v, err)
	}
	v, err = Check(context.Background(), cfg, &stubRunner{object: omfWith(otherBit)})
	if err != nil || v.Same || v.FirstDiff == nil || *v.FirstDiff != 9 {
		t.Fatalf("different byte: verdict = %+v, err = %v", v, err)
	}
	// A wrong call target reports the position of the fixup.
	cfg = workspace(t, callTarget(), "void f() { printf(); }")
	cfg.Symbols = map[string]uint32{"_printf": 0x402010}
	v, err = Check(context.Background(), cfg, &stubRunner{object: callObject("omf")})
	if err != nil || v.Same || v.FirstDiff == nil || *v.FirstDiff != 4 {
		t.Fatalf("wrong call: verdict = %+v, err = %v", v, err)
	}
	// A size mismatch has no position.
	cfg = workspace(t, append(append([]byte(nil), body...), 0, 0), "int f() { return 0; }")
	cfg.Function.Size = len(body) + 1
	v, err = Check(context.Background(), cfg, &stubRunner{object: omfWith(body)})
	if err != nil || v.Same || v.FirstDiff != nil {
		t.Fatalf("size mismatch: verdict = %+v, err = %v", v, err)
	}
}
