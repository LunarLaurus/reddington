package progress

import "testing"

// Only the empty class and source at the end of a row are left off: a row keeps its first four fields, and one that
// says a state keeps every place before it.
func TestOnlyEmptyTailsAreDropped(t *testing.T) {
	rows := []any{
		[]any{1, 2, 0, "a", "", ""},
		[]any{1, 2, 2, "b", "", "src/b.cpp"},
		[]any{1, 2, 0, "c", "C", ""},
		[]any{1, 2, 1, "d", "", "", []any{3}},
	}
	data := Obj{{"modules", []any{Obj{{"functions", rows}}}}}
	dropEmptyTails(data)
	want := `{"modules":[{"functions":[[1,2,0,"a"],[1,2,2,"b","","src/b.cpp"],[1,2,0,"c","C"],[1,2,1,"d","","",[3]]]}]}`
	if got := Compact(data); got != want {
		t.Errorf("got %s", got)
	}
}
