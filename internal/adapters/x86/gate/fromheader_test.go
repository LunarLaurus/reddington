package gate

import (
	"context"
	"errors"
	"testing"
)

func headerSource(header string) string { return header + "\nint f() { return 0; }\n" }

func TestFlagsFromHeaderPrecedence(t *testing.T) {
	override := "-4"
	cases := []struct {
		name       string
		header     string
		fromHeader bool
		fileFlags  *string
		want       string // the switch that must be on the command line
		notWant    string
	}{
		{"header beats the list", "// 0x1 OPEN flags=-3 -O2", true, nil, "-O2", ""},
		{"the flags file beats the header", "// 0x1 OPEN flags=-3 -O2", true, &override, "-4", "-O2"},
		{"no flags= in the header: the list", "// 0x1 OPEN", true, nil, "-3", "-O2"},
		{"the option is off: the list", "// 0x1 OPEN flags=-3 -O2", false, nil, "-3", "-O2"},
	}
	for _, c := range cases {
		cfg := workspace(t, body, headerSource(c.header))
		cfg.FlagsFromHeader = c.fromHeader
		cfg.Flags = c.fileFlags
		stub := &stubRunner{object: omfWith(body)}
		if v, err := Check(context.Background(), cfg, stub); err != nil || !v.Same {
			t.Fatalf("%s: verdict %+v, err %v", c.name, v, err)
		}
		if !contains(stub.args, c.want) || (c.notWant != "" && contains(stub.args, c.notWant)) {
			t.Errorf("%s: arguments %v", c.name, stub.args)
		}
	}
}

func TestAHeaderThatBreaksTheRulesIsRefusedBeforeCompiling(t *testing.T) {
	for name, header := range map[string]string{
		"two flags=":  "// 0x1 OPEN flags=-3 flags=-4",
		"an include":  "// 0x1 OPEN flags=-3 -Ievil",
		"empty flags": "// 0x1 OPEN flags=",
	} {
		cfg := workspace(t, body, headerSource(header))
		cfg.FlagsFromHeader = true
		stub := &stubRunner{object: omfWith(body)}
		_, err := Check(context.Background(), cfg, stub)
		var re *RefusedError
		if !errors.As(err, &re) || stub.name != "" {
			t.Errorf("%s: err = %v, compiler ran: %v", name, err, stub.name != "")
		}
	}
	// The same header is harmless to a run that does not read headers.
	cfg := workspace(t, body, headerSource("// 0x1 OPEN flags=-3 -Ievil"))
	if v, err := Check(context.Background(), cfg, &stubRunner{object: omfWith(body)}); err != nil || !v.Same {
		t.Fatalf("option off: %+v, %v", v, err)
	}
}
