package gate

import "testing"

func TestCheckSwitches(t *testing.T) {
	for _, set := range [][]string{{"-3"}, {"-3", "-r-"}, {"-3", "-O1"}, {"-3", "-O1", "-r-"}, {"-3", "-O2", "-r-"}, {}} {
		if err := CheckSwitches("omf", set); err != nil {
			t.Errorf("omf %v refused: %v", set, err)
		}
	}
	for _, set := range [][]string{{"-E"}, {"-3", "-Ievil"}, {"-oout.obj"}, {"@resp"}, {"f.cpp"}, {""}} {
		if err := CheckSwitches("omf", set); err == nil {
			t.Errorf("omf %v accepted", set)
		}
	}
	if err := CheckSwitches("coff", []string{"/O2", "/Gy"}); err != nil {
		t.Errorf("coff refused: %v", err)
	}
	if err := CheckSwitches("coff", []string{"/Fofoo"}); err == nil {
		t.Error("coff /Fo accepted")
	}
	if err := CheckSwitches("elf", []string{"-3"}); err == nil {
		t.Error("an unknown object format was accepted")
	}
	if err := CheckSwitches("", []string{"-3"}); err != nil {
		t.Errorf("the default format (omf) refused -3: %v", err)
	}
}
