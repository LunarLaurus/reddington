package tools

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// link.order and the claims are the program's own, beside its sources.

func TestNextReadsTheQueueOfTheProgramOfTheFolder(t *testing.T) {
	t.Chdir(t.TempDir())
	record := "sha256 = [\"" + strings.Repeat("a", 64) + "\", \"" + strings.Repeat("b", 64) + "\"]\n\n" +
		"[[version]]\nname = \"base\"\ntitle = \"Base\"\n"
	for _, p := range [][2]string{{"gm", "a"}, {"ex", "b"}} {
		record += "\n[[version.file]]\nprefix = \"" + p[0] + "\"\ntitle = \"T\"\nexe = \"" + p[0] +
			".EXE\"\ncompiler = \"msvc-6.0-8168\"\nsha256 = \"" + strings.Repeat(p[1], 64) + "\"\n"
	}
	for name, text := range map[string]string{
		".reddington/scaffold.toml":            record,
		"targets/base/ex/src/.gitkeep":         "",
		"targets/base/ex/queue.toml":           "dir = \"game\"\n",
		"targets/base/ex/tables/functions.csv": "address,size,kind,detail,file\n0x00410100,20,game,,small.cpp\n",
		"targets/base/ex/tables/queue.csv": "order,group,address,size,file,name,like,percent\n" +
			"1,D,0x00410100,20,small.cpp,fn_00410100,,\n",
	} {
		if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	next := func(args ...string) (int, string) {
		var out, errs bytes.Buffer
		code := Main(append([]string{"next"}, args...), &out, &errs)
		return code, out.String() + errs.String()
	}
	if got, text := next("check"); got != 2 || !strings.Contains(text, "several programs") {
		t.Errorf("from the top: %d %s", got, text)
	}
	t.Chdir("targets/base/ex")
	if got, text := next("check"); got != 0 || !strings.Contains(text, "OK targets/base/ex/tables/queue.csv: 1 functions") {
		t.Errorf("check: %d %s", got, text)
	}
	if got, text := next("claim", "0x00410100", "ann"); got != 0 || !strings.Contains(text, "targets/base/ex/src/game/small.cpp") {
		t.Errorf("claim: %d %s", got, text)
	}
	if _, err := os.Stat("claims/0x00410100.txt"); err != nil {
		t.Errorf("the claim is not in the program's folder: %v", err)
	}
	var out, errs bytes.Buffer
	if got := Main([]string{"link-order"}, &out, &errs); got != 0 {
		t.Errorf("link-order: %d %s", got, out.String()+errs.String())
	}
	if _, err := os.Stat("link.order"); err != nil {
		t.Errorf("link.order is not in the program's folder: %v", err)
	}
}
