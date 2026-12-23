package survey

import (
	"encoding/binary"
	"testing"
	"unicode/utf16"
)

// block32 builds a 32-bit version block: length, value length, type 1, the key in UTF-16, padding to 4, then body.
func block32(key string, valueWords int, body []byte) []byte {
	head := make([]byte, 6)
	for _, r := range utf16.Encode([]rune(key + "\x00")) {
		head = binary.LittleEndian.AppendUint16(head, r)
	}
	for len(head)%4 != 0 {
		head = append(head, 0)
	}
	head = append(head, body...)
	out := head
	binary.LittleEndian.PutUint16(out[0:], uint16(len(out)))
	binary.LittleEndian.PutUint16(out[2:], uint16(valueWords))
	binary.LittleEndian.PutUint16(out[4:], 1)
	for len(out)%4 != 0 {
		out = append(out, 0)
	}
	return out
}

// string32 builds one String of a 32-bit StringTable; an empty value has a value length of 0, as the MFC wizard writes it.
func string32(key, value string) []byte {
	var body []byte
	words := 0
	if value != "" {
		for _, r := range utf16.Encode([]rune(value + "\x00")) {
			body = binary.LittleEndian.AppendUint16(body, r)
		}
		words = len(body) / 2
	}
	return block32(key, words, body)
}

// block16 builds a 16-bit version block: length, value length in bytes, the key in 8-bit characters, padding, body.
func block16(key string, value []byte, children []byte) []byte {
	out := make([]byte, 4)
	out = append(out, key...)
	out = append(out, 0)
	for len(out)%4 != 0 {
		out = append(out, 0)
	}
	out = append(out, value...)
	for len(out)%4 != 0 {
		out = append(out, 0)
	}
	out = append(out, children...)
	binary.LittleEndian.PutUint16(out[0:], uint16(len(out)))
	binary.LittleEndian.PutUint16(out[2:], uint16(len(value)))
	return out
}

func versionInfo32(pairs ...string) []byte {
	var strs []byte
	for i := 0; i+1 < len(pairs); i += 2 {
		strs = append(strs, string32(pairs[i], pairs[i+1])...)
	}
	return block32("VS_VERSION_INFO", 0, block32("StringFileInfo", 0, block32("040904B0", 0, strs)))
}

func TestVersionStringsAreReadFromTheStringTable(t *testing.T) {
	data := append([]byte("MZ some code before it "), versionInfo32("CompanyName", "Intel Corporation",
		"FileDescription", "Intel RDX:  DMIX", "ProductName", "Intel RDX", "FileVersion", "3.0.1.34")...)
	got := VersionStrings(data)
	want := map[string]string{"CompanyName": "Intel Corporation", "FileDescription": "Intel RDX:  DMIX",
		"ProductName": "Intel RDX", "FileVersion": "3.0.1.34"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
}

func TestAnEmptyValueIsEmptyNotTheNextKey(t *testing.T) {
	got := VersionStrings(versionInfo32("CompanyName", "", "FileDescription", "AUDIOMGR DLL"))
	if got["CompanyName"] != "" || got["FileDescription"] != "AUDIOMGR DLL" {
		t.Fatalf("got %q", got)
	}
	if _, ok := got["CompanyName"]; !ok {
		t.Error("the empty CompanyName is not reported as present")
	}
}

func TestSixteenBitVersionStrings(t *testing.T) {
	s := block16("CompanyName", []byte("Maxis\x00"), nil)
	s = append(s, block16("ProductName", []byte("SimAnt\x00"), nil)...)
	data := block16("VS_VERSION_INFO", nil, block16("StringFileInfo", nil, block16("040904E4", nil, s)))
	got := VersionStrings(append([]byte("MZ"), data...))
	if got["CompanyName"] != "Maxis" || got["ProductName"] != "SimAnt" {
		t.Fatalf("got %q", got)
	}
}

func TestNoVersionResourceGivesNothing(t *testing.T) {
	if got := VersionStrings([]byte("MZ no resource here, StringFileInfo is only text")); len(got) != 0 {
		t.Fatalf("got %q", got)
	}
}
