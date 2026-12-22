package worker

import (
	"strings"
	"testing"
)

func TestExitThreeCarriesTheFirstLinesOfTheGateOutput(t *testing.T) {
	out := "ERROR the function list does not match its pinned SHA-256\nsecond line\nthird line\nfourth line\nfifth line\n"
	_, err := score(t, &fakeRunner{exit: 3, output: out})
	if err == nil {
		t.Fatal("exit 3 produced no error")
	}
	msg := err.Error()
	for _, want := range []string{"exit 3", "does not match its pinned SHA-256", "second line", "third line"} {
		if !strings.Contains(msg, want) {
			t.Errorf("the error lacks %q: %s", want, msg)
		}
	}
	if strings.Contains(msg, "fourth line") || strings.Contains(msg, "\n") {
		t.Errorf("the error holds more than three lines or a line break: %q", msg)
	}
}

func TestAnUnknownExitCodeCarriesTheOutputToo(t *testing.T) {
	_, err := score(t, &fakeRunner{exit: 9, output: "segmentation fault in the gate\n"})
	if err == nil || !strings.Contains(err.Error(), "exit code 9") || !strings.Contains(err.Error(), "segmentation fault") {
		t.Fatalf("err = %v", err)
	}
}

func TestTheOutputInAnErrorIsCapped(t *testing.T) {
	_, err := score(t, &fakeRunner{exit: 3, output: strings.Repeat("x", 100000) + "\n"})
	if err == nil || len(err.Error()) > 700 {
		t.Fatalf("the error is %d bytes: %v", len(err.Error()), err)
	}
}

func TestAnEmptyOutputAddsNothingToTheError(t *testing.T) {
	_, err := score(t, &fakeRunner{exit: 3})
	if err == nil || strings.Contains(err.Error(), "output:") {
		t.Fatalf("err = %v", err)
	}
}

func TestControlCharactersInTheOutputAreNotCopiedIntoTheError(t *testing.T) {
	_, err := score(t, &fakeRunner{exit: 3, output: "bad\x1b[31mred\x00thing\r\n"})
	if err == nil {
		t.Fatal("no error")
	}
	for _, r := range err.Error() {
		if r < 0x20 || r == 0x7f {
			t.Fatalf("the error holds the control character %#x: %q", r, err.Error())
		}
	}
}
