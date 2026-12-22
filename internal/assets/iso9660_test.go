package assets

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"sort"
	"strings"
	"testing"
)

func openTestISO(t *testing.T, image []byte) *ISOImage {
	t.Helper()
	im, err := OpenISO(bytes.NewReader(image), int64(len(image)))
	if err != nil {
		t.Fatalf("OpenISO: %v", err)
	}
	return im
}

func isoPaths(t *testing.T, im *ISOImage) []string {
	t.Helper()
	entries, err := im.Entries()
	if err != nil {
		t.Fatalf("Entries: %v", err)
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		p := e.Path
		if e.IsDir {
			p += "/"
		}
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func patternBytes(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + i/251)
	}
	return b
}

// sampleTree is a small compiler-shaped tree with long names that differ from
// the 8.3 names.
func sampleTree() *isoNode {
	return isoDir("", "",
		isoDir("Borland C++ 4.5", "BC45",
			isoDir("Bin", "BIN",
				isoFile("bcc32.exe", "BCC32.EXE", patternBytes(5000)),
				isoFile("empty.cfg", "EMPTY.CFG", nil),
			),
			isoFile("ReadMe", "README.", []byte("hello readme")),
		),
		isoFile("Autorun.inf", "AUTORUN.INF", []byte("[autorun]")),
	)
}

func TestISOPrimaryTreeStripsVersionAndTrailingDot(t *testing.T) {
	im := openTestISO(t, buildISO(sampleTree(), false))
	if im.Joliet() {
		t.Fatal("image without a supplementary descriptor reported Joliet")
	}
	got := strings.Join(isoPaths(t, im), "\n")
	want := strings.Join([]string{
		"AUTORUN.INF", "BC45/", "BC45/BIN/", "BC45/BIN/BCC32.EXE", "BC45/BIN/EMPTY.CFG", "BC45/README",
	}, "\n")
	if got != want {
		t.Fatalf("primary tree:\n%s\nwant:\n%s", got, want)
	}
}

func TestISOJolietTreeIsPreferredAndFilesRead(t *testing.T) {
	im := openTestISO(t, buildISO(sampleTree(), true))
	if !im.Joliet() {
		t.Fatal("Joliet descriptor was not used")
	}
	got := strings.Join(isoPaths(t, im), "\n")
	want := strings.Join([]string{
		"Autorun.inf", "Borland C++ 4.5/", "Borland C++ 4.5/Bin/", "Borland C++ 4.5/Bin/bcc32.exe",
		"Borland C++ 4.5/Bin/empty.cfg", "Borland C++ 4.5/ReadMe",
	}, "\n")
	if got != want {
		t.Fatalf("joliet tree:\n%s\nwant:\n%s", got, want)
	}
	entries, _ := im.Entries()
	for _, e := range entries {
		if e.IsDir {
			continue
		}
		r, err := im.Open(e)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(r)
		if err != nil {
			t.Fatalf("read %s: %v", e.Path, err)
		}
		switch e.Path {
		case "Borland C++ 4.5/Bin/bcc32.exe":
			if !bytes.Equal(data, patternBytes(5000)) {
				t.Fatalf("bcc32.exe content differs (%d bytes)", len(data))
			}
		case "Borland C++ 4.5/Bin/empty.cfg":
			if len(data) != 0 {
				t.Fatalf("empty file has %d bytes", len(data))
			}
		case "Borland C++ 4.5/ReadMe":
			if string(data) != "hello readme" {
				t.Fatalf("ReadMe = %q", data)
			}
		}
	}
	dir := entries[0]
	for _, e := range entries {
		if e.IsDir {
			dir = e
			break
		}
	}
	if _, err := im.Open(dir); err == nil {
		t.Fatal("Open of a directory must fail")
	}
}

func TestISODirectoryLongerThanOneSector(t *testing.T) {
	var kids []*isoNode
	for i := 0; i < 150; i++ {
		kids = append(kids, isoFile(fmt.Sprintf("a-rather-long-file-name-%03d.hpp", i), fmt.Sprintf("F%05d.HPP", i), []byte{byte(i)}))
	}
	root := isoDir("", "", isoDir("Include", "INCLUDE", kids...))
	image := buildISO(root, true)
	im := openTestISO(t, image)
	entries, err := im.Entries()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 151 {
		t.Fatalf("got %d entries, want 151 (the directory spans several sectors)", len(entries))
	}
	last := entries[len(entries)-1]
	r, _ := im.Open(last)
	data, _ := io.ReadAll(r)
	if last.Path != "Include/a-rather-long-file-name-149.hpp" || len(data) != 1 || data[0] != 149 {
		t.Fatalf("last entry %q = %v", last.Path, data)
	}
}

// countingReaderAt records how much of the image a caller touches.
type countingReaderAt struct {
	r     io.ReaderAt
	bytes int64
}

func (c *countingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	n, err := c.r.ReadAt(p, off)
	c.bytes += int64(n)
	return n, err
}

func TestISOListingDoesNotReadFileData(t *testing.T) {
	big := make([]byte, 300<<10)
	root := isoDir("", "", isoFile("big.bin", "BIG.BIN", big), isoFile("small.txt", "SMALL.TXT", []byte("x")))
	image := buildISO(root, true)
	cr := &countingReaderAt{r: bytes.NewReader(image)}
	im, err := OpenISO(cr, int64(len(image)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := im.Entries(); err != nil {
		t.Fatal(err)
	}
	if cr.bytes > 64<<10 {
		t.Fatalf("listing read %d bytes of a %d byte image; it must not load file data", cr.bytes, len(image))
	}
}

func TestISOWalkSkipDirPrunes(t *testing.T) {
	im := openTestISO(t, buildISO(sampleTree(), true))
	var seen []string
	err := im.Walk(func(e ISOEntry) error {
		seen = append(seen, e.Path)
		if e.Path == "Borland C++ 4.5" {
			return fs.SkipDir
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range seen {
		if strings.HasPrefix(p, "Borland C++ 4.5/") {
			t.Fatalf("visited %q inside a skipped directory", p)
		}
	}
}

func TestISOKeepsFirstOfRepeatedVersions(t *testing.T) {
	root := isoDir("", "", isoFile("a.txt", "A.TXT", []byte("v2")), isoFile("a.txt", "A.TXT", []byte("v1")))
	im := openTestISO(t, buildISO(root, false))
	entries, err := im.Entries()
	if err != nil || len(entries) != 1 {
		t.Fatalf("entries=%v err=%v, want one", entries, err)
	}
	r, _ := im.Open(entries[0])
	if data, _ := io.ReadAll(r); string(data) != "v2" {
		t.Fatalf("kept %q, want the first record", data)
	}
}

func TestISORejectsHostileImages(t *testing.T) {
	loopRoot := func() *isoNode {
		root := isoDir("", "")
		loop := isoDir("loop", "LOOP")
		loop.pointTo = root
		root.children = append(root.children, loop)
		return root
	}
	multi := isoFile("big.bin", "BIG.BIN", []byte("abc"))
	multi.flags = 0x80
	cases := []struct {
		name  string
		image func() []byte
		want  string
	}{
		{"directory loop", func() []byte { return buildISO(loopRoot(), true) }, "already read"},
		{"multi extent", func() []byte { return buildISO(isoDir("", "", multi), true) }, "multi-extent"},
		{"slash in name", func() []byte {
			return buildISO(isoDir("", "", isoFile("a/b", "AB", []byte("x"))), true)
		}, "not allowed"},
		{"dotdot name", func() []byte {
			return buildISO(isoDir("", "", isoFile("..", "AB", []byte("x"))), true)
		}, "not a usable"},
		{"extent past the end", func() []byte {
			img := buildISO(isoDir("", "", isoFile("a.bin", "A.BIN", patternBytes(9000))), true)
			return img[:len(img)-4096]
		}, "past the end"},
		{"not an iso", func() []byte { return make([]byte, 40*isoTestSector) }, "CD001"},
		{"too small", func() []byte { return make([]byte, 1000) }, "too small"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			image := tc.image()
			im, err := OpenISO(bytes.NewReader(image), int64(len(image)))
			if err == nil {
				_, err = im.Entries()
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v does not mention %q", err, tc.want)
			}
		})
	}
}
