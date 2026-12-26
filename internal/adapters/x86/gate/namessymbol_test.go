package gate

import "testing"

func TestASymbolIsNamedAsAWholeAndNotAsTheTailOfALongerName(t *testing.T) {
	for _, c := range []struct {
		prefix, symbol string
		want           bool
	}{
		{"?fn_00401000@v3@", "fn_00401000", true},
		{"fn_00401000@v3@", "fn_00401000", true},
		{"?a@v3@", "a", true},
		{"?ba@v3@", "a", false},
		{"?afn_00401000@v3@", "fn_00401000", false},
		{"??$tmpl@H@v3@", "tmpl", true},
		{"?ba@?a@v3@", "a", true}, // a later occurrence that is whole is still found
	} {
		if got := namesSymbol(c.prefix, c.symbol); got != c.want {
			t.Errorf("namesSymbol(%q, %q) = %v, want %v", c.prefix, c.symbol, got, c.want)
		}
	}
}
