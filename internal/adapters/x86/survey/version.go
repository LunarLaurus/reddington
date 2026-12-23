package survey

import (
	"bytes"
	"encoding/binary"
	"unicode/utf16"
)

// VersionStrings reads the strings of a program's version resource: CompanyName, ProductName, FileDescription and the
// others, as the StringFileInfo block holds them. It finds the block by its key and then walks the block structure, so
// an empty value is reported as empty, never as the key that follows it. Both forms are read: the 32-bit one of PE files
// (UTF-16 keys and values) and the 16-bit one of NE files (8-bit characters). A file without the block gives an empty map.
func VersionStrings(data []byte) map[string]string {
	out := map[string]string{}
	wide := utf16Bytes("StringFileInfo\x00")
	for at := bytes.Index(data, wide); at >= 0; {
		if start := at - 6; start >= 0 && readBlock(data, start, true, 0, out) {
			return out
		}
		next := bytes.Index(data[at+1:], wide)
		if next < 0 {
			break
		}
		at += 1 + next
	}
	narrow := []byte("StringFileInfo\x00")
	for at := bytes.Index(data, narrow); at >= 0; {
		if start := at - 4; start >= 0 && readBlock(data, start, false, 0, out) {
			return out
		}
		next := bytes.Index(data[at+1:], narrow)
		if next < 0 {
			break
		}
		at += 1 + next
	}
	return map[string]string{}
}

// header is the start of a version block: its total length, the value's length, where the key ends and the value begins.
type header struct {
	length, valueLen int
	key              string
	value            int // offset of the value, aligned to 4 from the block's start
}

// readHeader parses the block at start; ok is false when it does not fit in data.
func readHeader(data []byte, start int, wide bool) (h header, ok bool) {
	fixed := 4
	if wide {
		fixed = 6
	}
	if start+fixed > len(data) {
		return h, false
	}
	h.length = int(binary.LittleEndian.Uint16(data[start:]))
	h.valueLen = int(binary.LittleEndian.Uint16(data[start+2:]))
	if h.length < fixed || start+h.length > len(data) {
		return h, false
	}
	at, end := start+fixed, start+h.length
	if wide {
		var key []uint16
		for ; at+1 < end; at += 2 {
			c := binary.LittleEndian.Uint16(data[at:])
			if c == 0 {
				break
			}
			key = append(key, c)
		}
		if at+1 >= end {
			return h, false
		}
		h.key, at = string(utf16.Decode(key)), at+2
	} else {
		n := bytes.IndexByte(data[at:end], 0)
		if n < 0 {
			return h, false
		}
		h.key, at = string(data[at:at+n]), at+n+1
	}
	h.value = start + (at-start+3)&^3
	return h, h.value <= end
}

// readBlock walks a StringFileInfo block (depth 0), its StringTables (depth 1) and their Strings (depth 2) into out. It
// reports whether the block at start is a well-formed StringFileInfo with at least one table.
func readBlock(data []byte, start int, wide bool, depth int, out map[string]string) bool {
	h, ok := readHeader(data, start, wide)
	if !ok || (depth == 0 && h.key != "StringFileInfo") {
		return false
	}
	end := start + h.length
	if depth == 2 {
		out[h.key] = value(data[h.value:end], h.valueLen, wide)
		return true
	}
	found := false
	for at := h.value; at+4 <= end; {
		child, ok := readHeader(data, at, wide)
		if !ok || child.length == 0 || at+child.length > end {
			break
		}
		if readBlock(data, at, wide, depth+1, out) {
			found = true
		}
		at += (child.length + 3) &^ 3
	}
	return found
}

// value is a String's text, cut at its first NUL. valueLen counts UTF-16 units in wide blocks and bytes in narrow ones;
// writers disagree on whether it holds the NUL, so the cut is what decides.
func value(raw []byte, valueLen int, wide bool) string {
	if valueLen == 0 {
		return ""
	}
	if wide {
		var units []uint16
		for i := 0; i+1 < len(raw) && len(units) < valueLen; i += 2 {
			c := binary.LittleEndian.Uint16(raw[i:])
			if c == 0 {
				break
			}
			units = append(units, c)
		}
		return string(utf16.Decode(units))
	}
	if valueLen < len(raw) {
		raw = raw[:valueLen]
	}
	if n := bytes.IndexByte(raw, 0); n >= 0 {
		raw = raw[:n]
	}
	return string(raw)
}

// utf16Bytes is s in UTF-16 little-endian.
func utf16Bytes(s string) []byte {
	var out []byte
	for _, c := range utf16.Encode([]rune(s)) {
		out = binary.LittleEndian.AppendUint16(out, c)
	}
	return out
}
