package draft

import (
	"strings"
	"testing"
)

// sar r,1; jns; adc r,0 is a signed division by two.
func TestASignedHalvingWrittenWithAdc(t *testing.T) {
	// mov eax,[esp+4]; sar eax,1; jns +3; adc eax,0; ret
	code := []byte{0x8b, 0x44, 0x24, 0x04, 0xd1, 0xf8, 0x79, 0x03, 0x83, 0xd0, 0x00, 0xc3}
	_, body := drafted(t, program(false, map[uint32][]byte{0: code}))
	if !strings.Contains(body, "p1 / 2") {
		t.Errorf("%s", body)
	}
}
