package permute

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"sort"
	"testing"
)

// listed is one digest over every candidate of a kind, in order: names, kinds, paths and bytes.
func listed(t *testing.T, kind string, base map[string][]byte) (int, string) {
	t.Helper()
	g, err := NewGenerator(kind, base)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := g.Generate("0123456789abcdef", 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	for _, c := range cs {
		fmt.Fprintf(h, "%s\x00%s\x00", c.Name, c.Kind)
		paths := make([]string, 0, len(c.Files))
		for p := range c.Files {
			paths = append(paths, p)
		}
		sort.Strings(paths)
		for _, p := range paths {
			fmt.Fprintf(h, "%s\x00%d\x00%s", p, len(c.Files[p]), c.Files[p])
		}
	}
	return len(cs), hex.EncodeToString(h.Sum(nil))
}

// before is what each kind listed for testdata/every_rewrite.c when permute still had a package of its own. A worker's shard is
// a set of positions in this list, so neither its order nor one byte of it may change.
var before = map[string]struct {
	n      int
	digest string
}{
	"permute":        {33, "846a8b1e8804ad792963d1d17caf224aabde3defa9668c6fedd4d2ed2090d98f"},
	"solve:regs":     {15, "5eb398247db50a4804c553cb52abde56db3797ce9ba4871d79f590d4164d75f4"},
	"solve:types":    {6, "9330703939b3073b015856712a65e6c80fd2696eff70a698e44dfb144c27d08d"},
	"solve:addr":     {2, "6f0b1bac23e58885a1ea888811d4d1a8c7575f95f0bfeca69b13ce7214708222"},
	"solve:rodata":   {2, "3282df2fa4530e771eb43d88946b1b16d1c0f9e94ec7938fa4771c99e6956891"},
	"solve:literals": {2, "dcf6997e51ff955bcb004bb23902cc956fb4f6435c1067dc9841a315bf58c6d2"},
	"solve:loops":    {3, "37a660497e0b2b19b08188d1000fd34808496be2d813ed5dec514f40bf2b57f5"},
	"solve:model":    {1, "6d11adfa73ef12149c4ba114396ade0c673e92d2ba79a351ca3a44a41bb3b556"},
	"solve:args":     {1, "e8bff7def7e11add47423fc43c9b0517bbcdca14ba93fa46a4b01a9611703a0e"},
}

func TestTheListsOfARomProjectNeverChange(t *testing.T) {
	raw, err := os.ReadFile("testdata/every_rewrite.c")
	if err != nil {
		t.Fatal(err)
	}
	base := map[string][]byte{"src/every_rewrite.c": raw, "src/b/second file.c": []byte("int f(int a, int b) { return a < b; }\n")}
	big := map[string][]byte{}
	dir := os.Getenv("PERMUTE_GOLDEN_DIR") // any folder of sources, to compare two builds on more than the test's own file
	if dir != "" {
		es, _ := os.ReadDir(dir)
		for _, e := range es {
			b, _ := os.ReadFile(dir + "/" + e.Name())
			big["src/"+e.Name()] = b
		}
	}
	for _, k := range append([]string{"permute"}, SolveKinds...) {
		n, d := listed(t, k, base)
		if w := before[k]; n != w.n || d != w.digest || n == 0 {
			t.Errorf("%s lists %d candidates with digest %s, want %d with %s", k, n, d, w.n, w.digest)
		}
		if dir != "" {
			m, e := listed(t, k, big)
			t.Logf("G\t%s\t%d %s", k, m, e)
		}
	}
}
