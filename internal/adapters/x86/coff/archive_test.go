package coff

import (
	"errors"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

func TestMembersReadsShortAndLongNamesAndSkipsTheLinkerMembers(t *testing.T) {
	one := x86fixture.COFF([]x86fixture.Func{{Name: "_a", Code: []byte{0x33, 0xc0, 0xc3}}})
	two := x86fixture.COFF([]x86fixture.Func{{Name: "_b", Code: []byte{0x33, 0xc9, 0xc3}}}) // an odd length: padded
	lib := x86fixture.COFFLibrary(
		x86fixture.COFFMember{Name: "a.obj", Data: one},
		x86fixture.COFFMember{Name: "$NW\\a_name_longer_than_sixteen.obj", Data: two[:len(two)-len(two)%2+1]},
	)
	got, err := Members(lib)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Name != "a.obj" || got[1].Name != "$NW\\a_name_longer_than_sixteen.obj" {
		t.Fatalf("members = %+v", got)
	}
	if string(got[0].Data) != string(one) {
		t.Fatal("the first member's bytes are not the object")
	}
	if _, err := Parse(got[0].Data); err != nil {
		t.Fatal(err)
	}
}

func TestMembersRefusesWhatIsNotAnArchive(t *testing.T) {
	good := x86fixture.COFFLibrary(x86fixture.COFFMember{Name: "a.obj", Data: []byte{1, 2, 3, 4}})
	cases := map[string][]byte{
		"empty":        nil,
		"no signature": []byte("not an archive"),
		"cut off":      good[:len(good)-2],
	}
	for name, data := range cases {
		if _, err := Members(data); !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: err = %v, want ErrCorrupt", name, err)
		}
	}
}

func TestMembersNeverPanicsOnAnyTruncation(t *testing.T) {
	lib := x86fixture.COFFLibrary(
		x86fixture.COFFMember{Name: "a.obj", Data: []byte{1, 2, 3}},
		x86fixture.COFFMember{Name: "a_name_longer_than_sixteen.obj", Data: []byte{4, 5, 6, 7}})
	for n := range lib {
		_, _ = Members(lib[:n])
	}
}
