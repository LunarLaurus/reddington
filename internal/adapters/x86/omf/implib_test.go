package omf

import (
	"errors"
	"testing"
)

// omfRecord frames one record: type, 16-bit length, body, checksum.
func omfRecord(typ byte, body ...byte) []byte {
	n := len(body) + 1
	out := append([]byte{typ, byte(n), byte(n >> 8)}, body...)
	sum := int(typ) + n&0xff + n>>8
	for _, b := range body {
		sum += int(b)
	}
	return append(out, byte(-sum))
}

func counted(s string) []byte { return append([]byte{byte(len(s))}, s...) }

// impdef is a COMENT record of class A0, subtype 01: an import by ordinal, or by name when ordinal is 0.
func impdef(internal, module string, ordinal uint16, entry string) []byte {
	body := []byte{0x00, 0xa0, 0x01}
	if ordinal != 0 {
		body = append(body, 1)
		body = append(body, counted(internal)...)
		body = append(body, counted(module)...)
		body = append(body, byte(ordinal), byte(ordinal>>8))
	} else {
		body = append(body, 0)
		body = append(body, counted(internal)...)
		body = append(body, counted(module)...)
		body = append(body, counted(entry)...)
	}
	return omfRecord(recCOMENT, body...)
}

// library lays out modules on pages of pageSize bytes after a library header, then the end record, as LIB writes them.
func library(pageSize int, modules ...[]byte) []byte {
	hdr := omfRecord(recLibHdr, make([]byte, pageSize-4)...)
	out := hdr
	for _, m := range modules {
		out = append(out, m...)
		for len(out)%pageSize != 0 {
			out = append(out, 0)
		}
	}
	return append(out, omfRecord(0xf1, make([]byte, 8)...)...)
}

func importModule(internal, module string, ordinal uint16, entry string) []byte {
	m := omfRecord(recTHEADR, counted(internal)...)
	m = append(m, impdef(internal, module, ordinal, entry)...)
	return append(m, omfRecord(recMODEND, 0x00)...)
}

func TestAnImportLibraryNamesEachImport(t *testing.T) {
	lib := library(16,
		importModule("MESSAGEBEEP", "USER", 104, ""),
		importModule("GLOBALCOMPACT", "KERNEL", 25, ""),
		importModule("_lclose", "KERNEL", 0, "_LCLOSE"),
		importModule("BYNAME", "GDI", 0, ""))
	imps, err := Imports(lib)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]Import{
		"MESSAGEBEEP":   {Module: "USER", Ordinal: 104},
		"GLOBALCOMPACT": {Module: "KERNEL", Ordinal: 25},
		"_lclose":       {Module: "KERNEL", Name: "_LCLOSE"},
		"BYNAME":        {Module: "GDI", Name: "BYNAME"},
	}
	if len(imps) != len(want) {
		t.Fatalf("imports = %+v", imps)
	}
	for k, v := range want {
		if imps[k] != v {
			t.Errorf("%s = %+v, want %+v", k, imps[k], v)
		}
	}
}

func TestAnImportLibraryThatIsNotOneIsRefused(t *testing.T) {
	if _, err := Imports(omfRecord(recTHEADR, counted("x")...)); !errors.Is(err, ErrCorrupt) {
		t.Errorf("an object, not a library: %v", err)
	}
	lib := library(16, importModule("A", "USER", 1, ""))
	// The module starts on the second page: THEADR "A" is 6 bytes, so the IMPDEF record starts at 22 and its internal name
	// at 22+3+4.
	lib[22+3+4+1] ^= 0xff
	if _, err := Imports(lib); !errors.Is(err, ErrCorrupt) {
		t.Errorf("a bad checksum: %v", err)
	}
	if _, err := Imports(lib[:20]); !errors.Is(err, ErrCorrupt) {
		t.Errorf("a cut-off library: %v", err)
	}
}
