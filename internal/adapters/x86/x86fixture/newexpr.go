package x86fixture

import "encoding/binary"

// NewExpression is a synthetic program holding one new-expression, `return new T;`, with the exception frame Visual C++
// gives it: the function at 0x401000, its handler at 0x401100, the table the handler loads in the data section, the unwind
// funclet that calls delete, and the library's frame handler the handler jumps to at FrameHandler.
type NewExpression struct {
	// Image is the program, Function the bytes of the new-expression and its address.
	Image    []byte
	Function []byte
	Address  uint32
}

// FrameHandler is where the synthetic library places its frame handler.
const FrameHandler = 0x401500

// NewExpressionProgram builds the program.
func NewExpressionProgram() NewExpression {
	le := func(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }
	rel := func(at int, to uint32) []byte { return le(to - uint32(0x401000+at+5)) } //nolint:gosec // G115: test addresses
	cat := func(parts ...[]byte) []byte {
		var out []byte
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}
	fn := cat([]byte{0x6a, 0xff, 0x68}, le(0x401100), []byte{0x64, 0xa1, 0, 0, 0, 0, 0x50, 0x64, 0x89, 0x25, 0, 0, 0, 0, 0x51},
		[]byte{0x6a, 0x3c, 0xe8}, rel(0x18, 0x401300), []byte{0x83, 0xc4, 0x04, 0x89, 0x44, 0x24, 0x00, 0x85, 0xc0},
		[]byte{0xc7, 0x44, 0x24, 0x0c, 0, 0, 0, 0, 0x74, 0x16, 0x8b, 0xc8, 0xe8}, rel(0x32, 0x401200),
		[]byte{0x8b, 0x4c, 0x24, 0x04, 0x64, 0x89, 0x0d, 0, 0, 0, 0, 0x83, 0xc4, 0x10, 0xc3},
		[]byte{0x8b, 0x4c, 0x24, 0x04, 0x33, 0xc0, 0x64, 0x89, 0x0d, 0, 0, 0, 0, 0x83, 0xc4, 0x10, 0xc3})
	text := make([]byte, 0x600)
	for i := range text {
		text[i] = 0xcc
	}
	copy(text, fn)
	copy(text[0xf0:], cat([]byte{0x8b, 0x45, 0xf0, 0x50, 0xe8}, rel(0xf0+4, 0x401400), []byte{0xc3}))
	copy(text[0x100:], cat([]byte{0xb8}, le(0x402000), []byte{0xe9}, le(FrameHandler-0x40110a)))
	data := make([]byte, 0x80)
	copy(data, cat(le(0x19930520), le(1), le(0x402020)))
	copy(data[0x20:], cat(le(0xffffffff), le(0x4010f0)))
	return NewExpression{Image: PEWithData(0x400000, text, data), Function: fn, Address: 0x401000}
}
