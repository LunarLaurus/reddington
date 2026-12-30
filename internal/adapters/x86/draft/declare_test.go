package draft

import "testing"

func TestDeclareReadsMembersStaticOrNot(t *testing.T) {
	for name, want := range map[string]string{
		"?Set@CThing@@QAEXVtagAB@@HPAVCOther@@@Z": "void Set(class tagAB, int, class COther *);",
		"?Get@CThing@@SAPAVCOther@@XZ":            "static class COther * Get(void);",
		"?Is@CThing@@QBEEH@Z":                     "unsigned char Is(int) const;",
	} {
		m, ok := ReadImport(name)
		if !ok || m.Declaration != want {
			t.Errorf("%s: %v %+v", name, ok, m)
		}
	}
	if _, ok := ReadImport("??1CThing@@UAE@XZ"); ok {
		t.Error("a destructor was declared")
	}
}

func TestDeclareReadsAFunctionOfNoClass(t *testing.T) {
	m, ok := ReadImport("?Far@@YAJUtagPOINT@@0@Z")
	if !ok || m.Class != "" || m.Declaration != "long Far(struct tagPOINT, struct tagPOINT);" {
		t.Fatalf("%v %+v", ok, m)
	}
}
