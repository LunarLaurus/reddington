package permute

import "testing"

// Add counts every field of both records, and a record added to the empty one is itself.
func TestRecordAddCountsEveryField(t *testing.T) {
	a := Record{Tried: 1, Nearer: 20, Kept: 300}
	b := Record{Tried: 4, Nearer: 50, Kept: 600}
	if got, want := a.Add(b), (Record{Tried: 5, Nearer: 70, Kept: 900}); got != want {
		t.Errorf("%+v, want %+v", got, want)
	}
	if got := (Record{}).Add(a); got != a {
		t.Errorf("%+v, want %+v", got, a)
	}
}
