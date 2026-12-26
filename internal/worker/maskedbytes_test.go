package worker

import "testing"

func TestMaskedBytesTakesTheLastValueAsGoFlagsDoes(t *testing.T) {
	for command, want := range map[string]string{
		"gate":                               "0",
		"gate --max-masked 4":                "4",
		"gate -max-masked=3":                 "3",
		"gate --max-masked 0 --max-masked 4": "4",
		"gate --max-masked=2 --max-masked 5 --other": "5",
		"gate --max-masked 7 -max-masked=0":          "0",
	} {
		if got := maskedBytes(command); got != want {
			t.Errorf("maskedBytes(%q) = %q, want %q", command, got, want)
		}
	}
}
