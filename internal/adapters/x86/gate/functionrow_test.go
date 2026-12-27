package gate

import "testing"

// A row is the text the writers of function lists have always written, key by key, and the reader takes it back.
func TestFunctionRowWritesTheKeysAskedFor(t *testing.T) {
	f := Function{Name: "n_00401000", Symbol: "fn_00401000", Source: "src/n.cpp", Address: 0x401000, Size: 12, Flags: "/O2 /Gr"}
	head := "[[function]]\nname = \"n_00401000\"\n"
	tail := "source = \"src/n.cpp\"\naddress = \"0x00401000\"\nsize = 12\n"
	for _, tc := range []struct {
		with RowColumns
		want string
	}{
		{RowSymbol | RowFlags, head + "symbol = \"fn_00401000\"\n" + tail + "flags = \"/O2 /Gr\"\n\n"},
		{RowSymbol, head + "symbol = \"fn_00401000\"\n" + tail + "\n"},
		{RowFlags, head + tail + "flags = \"/O2 /Gr\"\n\n"},
		{0, head + tail + "\n"},
	} {
		if got := FunctionRow(f, tc.with); got != tc.want {
			t.Errorf("columns %d wrote %q, want %q", tc.with, got, tc.want)
		}
	}
	// an empty value is written as asked, not left out
	empty := FunctionRow(Function{Name: "e", Source: "e.c", Address: 0x10, Size: 1}, RowSymbol|RowFlags)
	if want := "[[function]]\nname = \"e\"\nsymbol = \"\"\nsource = \"e.c\"\naddress = \"0x00000010\"\nsize = 1\nflags = \"\"\n\n"; empty != want {
		t.Errorf("wrote %q, want %q", empty, want)
	}
}

func TestFunctionRowIsReadBackByTheLoader(t *testing.T) {
	f := Function{Name: "n_00401000", Symbol: "fn_00401000", Source: "src/n.cpp", Address: 0x401000, Size: 12, Flags: "/O2 /Gr"}
	back, err := ParseFunctions([]byte(FunctionRow(f, RowSymbol|RowFlags) + FunctionRow(Function{Name: "m", Source: "m.cpp",
		Address: 0x401100, Size: 3, Flags: "-3"}, RowFlags)))
	if err != nil || len(back) != 2 {
		t.Fatalf("%d entries, %v", len(back), err)
	}
	f.AddressText = "0x00401000"
	if back[0].Name != f.Name || back[0].Symbol != f.Symbol || back[0].Source != f.Source || back[0].Address != f.Address ||
		back[0].Size != f.Size || back[0].Flags != f.Flags || back[1].Symbol != "" || back[1].Address != 0x401100 {
		t.Errorf("%+v", back)
	}
}
