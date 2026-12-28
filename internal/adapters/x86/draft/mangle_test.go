package draft

import (
	"reflect"
	"testing"
)

func TestAMemberImportIsReadFromItsName(t *testing.T) {
	m, ok := parseMember("?Set@CThing@@QAEXHPAVCOther@@0E@Z")
	if !ok || m.class != "CThing" || m.method != "Set" || m.ret != "void" {
		t.Fatalf("got %+v %v", m, ok)
	}
	want := []string{"int", "class COther *", "class COther *", "unsigned char"}
	if !reflect.DeepEqual(m.params, want) {
		t.Fatalf("params %q", m.params)
	}
}

func TestOtherNamesAreNotTakenForMembers(t *testing.T) {
	for _, name := range []string{"??1CThing@@UAE@XZ", "?f@@YAHH@Z", "?Get@CThing@@QAE?AUtagPOINT@@XZ",
		"?Get@CThing@@UAEHXZ", "?Set@CThing@@QAEXN@Z", "GetTickCount"} {
		if m, ok := parseMember(name); ok {
			t.Errorf("%s was read as %+v", name, m)
		}
	}
}

func TestAPointerToConstantKeepsItsConst(t *testing.T) {
	// The name is decorated differently without it, so the call would name another member.
	m, ok := parseMember("?Set@CThing@@QAEXPBD@Z")
	if !ok || len(m.params) != 1 || m.params[0] != "const char *" {
		t.Errorf("%v %+v", ok, m)
	}
}
