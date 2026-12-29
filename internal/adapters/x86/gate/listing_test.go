package gate

import (
	"context"
	"reflect"
	"strings"
	"testing"
)

func inProgram(va uint32) bool { return va >= 0x400000 && va < 0x500000 }

func TestListingDiffKeepsWhatBothSidesShare(t *testing.T) {
	var l Listing
	// push ebp; mov eax, [address]; je +1; nop; ret   against the same with push esi and a fixup over the address, and padding
	target := []byte{0x55, 0xa1, 0x00, 0x10, 0x40, 0x00, 0x74, 0x01, 0x90, 0xc3}
	ours := []byte{0x56, 0xa1, 0, 0, 0, 0, 0x74, 0x01, 0x90, 0xc3, 0x90, 0x90}
	covered := make([]bool, len(ours))
	for i := 2; i < 6; i++ {
		covered[i] = true
	}
	l.fill(target, ours, covered, inProgram)
	got := strings.Join(l.Diff(), "\n")
	want := "-push ebp\n+push esi\n mov eax, dword ptr [A]\n je +0x9\n nop\n ret"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestListingShowsAConstantThatDiffersAndHidesOnlyAddresses(t *testing.T) {
	var l Listing
	// mov eax, 0x00012345 against mov eax, 0x00012346: neither lies in the program, so both stay visible.
	l.fill([]byte{0xb8, 0x45, 0x23, 0x01, 0x00}, []byte{0xb8, 0x46, 0x23, 0x01, 0x00}, nil, inProgram)
	got := strings.Join(l.Diff(), "\n")
	if !strings.Contains(got, "0x12345") || !strings.Contains(got, "0x12346") {
		t.Fatalf("a differing constant was hidden:\n%s", got)
	}
	// The same number inside the program is an address on both sides and reads A.
	l.fill([]byte{0xb8, 0x45, 0x23, 0x41, 0x00}, []byte{0xb8, 0x46, 0x23, 0x41, 0x00}, nil, inProgram)
	if got := strings.Join(l.Diff(), "\n"); strings.Contains(got, "0x4123") || !strings.Contains(got, " mov eax, A") {
		t.Fatalf("an address was shown:\n%s", got)
	}
}

func TestAListingNeverChangesTheVerdict(t *testing.T) {
	for name, object := range map[string][]byte{"same": omfWith(body), "different": omfWith(otherBit)} {
		cfg := workspace(t, body, "int f() { return 0; }")
		plain, plainErr := Check(context.Background(), cfg, &stubRunner{object: object})
		cfg.Listing = &Listing{}
		listed, listedErr := Check(context.Background(), cfg, &stubRunner{object: object})
		if plainErr != nil || listedErr != nil || !reflect.DeepEqual(plain, listed) {
			t.Fatalf("%s: without %+v (%v), with %+v (%v)", name, plain, plainErr, listed, listedErr)
		}
		if len(cfg.Listing.Target) == 0 || len(cfg.Listing.Candidate) == 0 {
			t.Fatalf("%s: the listing was not filled: %+v", name, cfg.Listing)
		}
	}
}
