package x86fixture

// ImportEntry is one import of a fixture import library: by ordinal when Ordinal is not 0, else by Entry name. Symbol is
// the name a caller links against (the IMPDEF record's internal name).
type ImportEntry struct {
	Symbol, Module, Entry string
	Ordinal               uint16
}

// ImportLib builds a Microsoft import library: a library header record, one module per entry (THEADR, an IMPDEF COMENT,
// MODEND) on 16-byte pages, and the end record.
func ImportLib(entries ...ImportEntry) []byte {
	const page = 16
	out := OMFRecord(0xf0, make([]byte, page-4))
	for _, e := range entries {
		out = append(out, OMFRecord(0x80, OMFName(e.Symbol))...)
		body := []byte{0x00, 0xa0, 0x01}
		if e.Ordinal != 0 {
			body = append(body, 1)
			body = append(append(body, OMFName(e.Symbol)...), OMFName(e.Module)...)
			body = append(body, low8(int(e.Ordinal)), low8(int(e.Ordinal>>8)))
		} else {
			body = append(body, 0)
			body = append(append(append(body, OMFName(e.Symbol)...), OMFName(e.Module)...), OMFName(e.Entry)...)
		}
		out = append(out, OMFRecord(0x88, body)...)
		out = append(out, OMFRecord(0x8a, []byte{0x00})...)
		for len(out)%page != 0 {
			out = append(out, 0)
		}
	}
	return append(out, OMFRecord(0xf1, make([]byte, 8))...)
}

// Library builds an OMF library of whole object modules (as OMF16 writes them): a library header record, each module on
// 16-byte pages, and the end record.
func Library(modules ...[]byte) []byte {
	const page = 16
	out := OMFRecord(0xf0, make([]byte, page-4))
	for _, m := range modules {
		out = append(out, m...)
		for len(out)%page != 0 {
			out = append(out, 0)
		}
	}
	return append(out, OMFRecord(0xf1, make([]byte, 8))...)
}
