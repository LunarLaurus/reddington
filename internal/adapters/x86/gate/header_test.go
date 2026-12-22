package gate

import (
	"strings"
	"testing"
)

func TestHeaderFlags(t *testing.T) {
	good := map[string]struct {
		source string
		flags  string
		found  bool
	}{
		"plain":             {"// 0x0044081d MATCH flags=-3 -O1\nint f();\n", "-3 -O1", true},
		"size after":        {"// 0x0044081d MATCH flags=-3 -O1 size=6\nint f();\n", "-3 -O1", true},
		"two keys after":    {"// 0x1 MATCH flags=-3 size=6 note=x\nint f();\n", "-3", true},
		"spacing":           {"//   0x1 OPEN   flags=-3   -r-  \nint f();\n", "-3 -r-", true},
		"crlf":              {"// 0x1 OPEN flags=-3 -O2\r\nint f();\r\n", "-3 -O2", true},
		"leading blank":     {"\n\n// 0x1 OPEN flags=-3\nint f();\n", "-3", true},
		"second comment":    {"// 0x1 OPEN\n// flags=-3 -O1 -r-\nint f();\n", "-3 -O1 -r-", true},
		"no header flags":   {"// 0x1 OPEN\nint f();\n", "", false},
		"no comment":        {"int f();\n", "", false},
		"flags in body":     {"// 0x1 OPEN\nint f(); // flags=-4\n", "", false},
		"after a blank":     {"// 0x1 OPEN\n\n// flags=-3\nint f();\n", "", false},
		"empty source":      {"", "", false},
		"word ending flags": {"// 0x1 OPEN myflags=-4\nint f();\n", "", false},
	}
	for name, c := range good {
		flags, found, err := HeaderFlags([]byte(c.source), "omf")
		if err != nil || flags != c.flags || found != c.found {
			t.Errorf("%s: got %q, %v, %v; want %q, %v", name, flags, found, err, c.flags, c.found)
		}
	}
}

func TestHeaderFlagsRefusesAHeaderThatIsNotStrict(t *testing.T) {
	bad := map[string]string{
		"two flags= on one line": "// 0x1 OPEN flags=-3 flags=-4\nint f();\n",
		"two flags= lines":       "// 0x1 OPEN flags=-3\n// flags=-4\nint f();\n",
		"include path":           "// 0x1 OPEN flags=-3 -Ievil\nint f();\n",
		"output name":            "// 0x1 OPEN flags=-3 -oout.obj\nint f();\n",
		"assembler":              "// 0x1 OPEN flags=-3 -Ex\nint f();\n",
		"response file":          "// 0x1 OPEN flags=@resp\nint f();\n",
		"empty":                  "// 0x1 OPEN flags=\nint f();\n",
		"a file name":            "// 0x1 OPEN flags=-3 evil.cpp\nint f();\n",
	}
	for name, source := range bad {
		if flags, found, err := HeaderFlags([]byte(source), "omf"); err == nil {
			t.Errorf("%s: accepted as %q, %v", name, flags, found)
		}
	}
	if _, _, err := HeaderFlags([]byte("// flags=-3\n"), "elf"); err == nil {
		t.Error("an unknown object format was accepted")
	}
	if flags, _, err := HeaderFlags([]byte("// flags=/O2 /Gy\n"), "coff"); err != nil || flags != "/O2 /Gy" {
		t.Errorf("coff: %q, %v", flags, err)
	}
	if err := func() error { _, _, err := HeaderFlags([]byte("// flags=-Ievil\n"), "omf"); return err }(); err == nil ||
		!strings.Contains(err.Error(), "header") {
		t.Errorf("the error does not say it is about the header: %v", err)
	}
}

func TestHeaderState(t *testing.T) {
	cases := map[string]string{
		"// 0x0044081d MATCH flags=-3 -O1 size=6\nint f();\n": "MATCH",
		"// 0x0044081d OPEN flags=-3\nint f();\n":             "OPEN",
		"// 0x0044081d   MATCH\nint f();\n":                   "MATCH",
		"\n\n// 0x0044081d MATCH flags=-3\n":                  "MATCH",
		"// 0x0044081d\nint f();\n":                           "",
		"// MATCH flags=-3\nint f();\n":                       "",
		"int f();\n// 0x0044081d MATCH\n":                     "",
		"":                                                    "",
		"// 0x0044081d match\n":                               "",
	}
	for source, want := range cases {
		if got := HeaderState([]byte(source)); got != want {
			t.Errorf("HeaderState(%q) = %q, want %q", source, got, want)
		}
	}
}

func TestHeaderSize(t *testing.T) {
	good := map[string]struct {
		size  int
		found bool
	}{
		"// 0x0044081d OPEN flags=-3 -O1 size=6\nint f();\n": {6, true},
		"// 0x0044081d OPEN size=12 flags=-3\nint f();\n":    {12, true},
		"// 0x0044081d OPEN\n// size=40\nint f();\n":         {40, true},
		"// 0x0044081d OPEN flags=-3\nint f();\n":            {0, false},
		"// 0x0044081d OPEN flags=-3\nint f(); // size=9\n":  {0, false},
		"// 0x0044081d OPEN mysize=7\nint f();\n":            {0, false},
		"": {0, false},
		"// 0x0044081d OPEN flags=-3 size=6 refs: call 0x1\n": {6, true},
	}
	for source, c := range good {
		size, found, err := HeaderSize([]byte(source))
		if err != nil || size != c.size || found != c.found {
			t.Errorf("HeaderSize(%q) = %d, %v, %v; want %d, %v", source, size, found, err, c.size, c.found)
		}
	}
	for name, source := range map[string]string{
		"two sizes":    "// 0x1 OPEN size=6 size=8\nint f();\n",
		"two lines":    "// 0x1 OPEN size=6\n// size=8\nint f();\n",
		"zero":         "// 0x1 OPEN size=0\nint f();\n",
		"negative":     "// 0x1 OPEN size=-4\nint f();\n",
		"not a number": "// 0x1 OPEN size=abc\nint f();\n",
		"empty":        "// 0x1 OPEN size=\nint f();\n",
		"too large":    "// 0x1 OPEN size=99999999\nint f();\n",
		"hex":          "// 0x1 OPEN size=0x10\nint f();\n",
	} {
		if size, found, err := HeaderSize([]byte(source)); err == nil {
			t.Errorf("%s: accepted as %d, %v", name, size, found)
		}
	}
}

func TestBodyAfterHeader(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"// 0x1 MATCH flags=-3\nint f();\n", "int f();\n"},
		{"\n\n// a\n// b\nint f();\n", "int f();\n"},
		{"int f();\n// not a header\n", "int f();\n// not a header\n"},
		{"// only a header", ""},
		{"", ""},
		{"// h\r\nint f();\r\n", "int f();\r\n"},
		{"// h\n\nint f();\n", "int f();\n"},
		{"   // indented header\nint f();", "int f();"},
	} {
		if got := string(BodyAfterHeader([]byte(c.in))); got != c.want {
			t.Errorf("BodyAfterHeader(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
