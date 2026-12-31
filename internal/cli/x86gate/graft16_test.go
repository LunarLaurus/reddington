package x86gate

import (
	"reflect"
	"testing"
)

func TestAGraftThatLosesACallIsNamed(t *testing.T) {
	body := "extern int __far Kept();\nextern int __far Lost();\nvoid f(void) { Kept(1); /* Lost() */ }\n"
	got := uncalled(body, []string{"Kept", "Lost", "Kept"})
	if !reflect.DeepEqual(got, []string{"Lost"}) {
		t.Errorf("uncalled %v", got)
	}
}
