package asmsrc

import (
	"strings"
	"testing"
)

func TestGenuineFindsInstructionsNoCompilerWrites(t *testing.T) {
	for name, tc := range map[string]struct {
		bits int
		code []byte
		want string
	}{
		"32-bit stc":     {32, []byte{0x55, 0x8b, 0xec, 0xf9, 0x5d, 0xc3}, "uses stc"},
		"32-bit pushad":  {32, []byte{0x60, 0x61, 0xc3}, "uses popad;uses pushad"},
		"32-bit xlat":    {32, []byte{0xd7, 0xc3}, "uses xlatb"},
		"16-bit stc":     {16, []byte{0x55, 0x8b, 0xec, 0xf9, 0x5d, 0xcb}, "uses stc"},
		"16-bit clc":     {16, []byte{0xf8, 0xcb}, "uses clc"},
		"16-bit jcxz":    {16, []byte{0xe3, 0x01, 0x90, 0xcb}, "uses jcxz"},
		"16-bit call-jz": {16, []byte{0x9a, 0, 0, 0, 0, 0x74, 0x00, 0xcb}, "reads flags a call returned"},
		"16-bit std":     {16, []byte{0xfd, 0xf3, 0xa5, 0xfc, 0xcb}, "uses std"},
		"16-bit loop":    {16, []byte{0x49, 0xe2, 0xfd, 0xcb}, "uses loop"},
		"16-bit xchg":    {16, []byte{0x86, 0xc4, 0xcb}, "exchanges two byte registers"},
		"16-bit int 3":   {16, []byte{0xcc, 0xcb}, "uses int 3"},
		"16-bit int 03":  {16, []byte{0xcd, 0x03, 0xcb}, "uses int 3"},
		"16-bit shl-jae": {16, []byte{0xd1, 0xe0, 0x73, 0x00, 0xcb}, "branches on the bit a shift moved out"},
		"16-bit shr-jb":  {16, []byte{0xd1, 0xe8, 0x72, 0x00, 0xcb}, "branches on the bit a shift moved out"},
	} {
		got := Genuine(0x1000, tc.code, tc.bits)
		if strings.Join(got, ";") != tc.want {
			t.Errorf("%s: reasons %q, want %q", name, got, tc.want)
		}
	}
}

func TestGenuineLeavesOutWhatACompilerWrites(t *testing.T) {
	for name, tc := range map[string]struct {
		bits int
		code []byte
	}{
		"32-bit long shift (rcl)":        {32, []byte{0xd1, 0xe0, 0xd1, 0xd2, 0xc3}},
		"32-bit out":                     {32, []byte{0xee, 0xc3}},
		"32-bit std":                     {32, []byte{0xfd, 0xf3, 0xa5, 0xfc, 0xc3}},
		"32-bit loop":                    {32, []byte{0x49, 0xe2, 0xfd, 0xc3}},
		"16-bit long shift (rcl)":        {16, []byte{0xd1, 0xe0, 0xd1, 0xd2, 0xcb}},
		"16-bit interrupt (pusha)":       {16, []byte{0x60, 0x61, 0xcf}},
		"16-bit disable and enable":      {16, []byte{0xfa, 0xfb, 0xcb}},
		"16-bit port intrinsic (in)":     {16, []byte{0xec, 0xcb}},
		"16-bit direction flag and copy": {16, []byte{0xfc, 0xf3, 0xa5, 0xcb}},
		"16-bit string load":             {16, []byte{0xac, 0xcb}},
		"16-bit int 21h":                 {16, []byte{0xcd, 0x21, 0xcb}},
		"16-bit word exchange":           {16, []byte{0x93, 0x87, 0xfe, 0xcb}},
		"16-bit shift then jnz":          {16, []byte{0xd1, 0xe0, 0x75, 0x00, 0xcb}},
		"16-bit shift, move, then jae":   {16, []byte{0xd1, 0xe0, 0x8b, 0xc8, 0x73, 0x00, 0xcb}},
		"32-bit byte exchange":           {32, []byte{0x86, 0xc4, 0xc3}},
		"32-bit shift then jae":          {32, []byte{0xd1, 0xe0, 0x73, 0x00, 0xc3}},
		"a plain function":               {32, []byte{0x55, 0x8b, 0xec, 0x33, 0xc0, 0x5d, 0xc3}},
		"bytes that do not decode":       {32, []byte{0x0f, 0x0b, 0x06, 0x62}},
		"a width with no signs for it":   {64, []byte{0xf9, 0xc3}},
		"16-bit code that is not code":   {16, []byte{0xf9, 0xd6, 0xd6, 0xd6}},
		"32-bit data after the return":   {32, []byte{0xc3, 0xf9, 0xff, 0xff, 0xff, 0xff, 0xff}},
		"32-bit jump table past a ret":   {32, []byte{0xc3, 0x00, 0x00, 0x00, 0x00}},
		"16-bit empty":                   {16, nil},
		"32-bit single ret":              {32, []byte{0xc3}},
		"16-bit far return":              {16, []byte{0xcb}},
		"16-bit far call and return":     {16, []byte{0x9a, 0, 0, 0, 0, 0xcb}},
		"16-bit call then a test, jnz":   {16, []byte{0x9a, 0, 0, 0, 0, 0x0b, 0xc0, 0x75, 0x00, 0xcb}},
		"32-bit call then a test, jnz":   {32, []byte{0xe8, 0, 0, 0, 0, 0x85, 0xc0, 0x75, 0x00, 0xc3}},
		"32-bit and 16-bit mixed bytes":  {32, []byte{0x66, 0xf7, 0xd8, 0xc3}},
	} {
		if got := Genuine(0x1000, tc.code, tc.bits); len(got) != 0 {
			t.Errorf("%s: flagged %q", name, got)
		}
	}
}
