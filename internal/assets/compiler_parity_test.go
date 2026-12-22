package assets

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"reddington/internal/verify"
)

// referenceDirHash is an independent statement of what verify.HashDir promises: the SHA-256 over the files sorted by their
// slash-separated relative path, each as "path NUL bytes NUL". It knows nothing about the host's path separator, file
// modes or times, which is what makes the hash the same on Windows and Linux.
func referenceDirHash(files map[string]string) string {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	h := sha256.New()
	for _, name := range names {
		h.Write([]byte(name))
		h.Write([]byte{0})
		h.Write([]byte(files[name]))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// A compiler CD holds the compiler tree and, beside it, other programs with directories of the same names (the real
// Borland C++ 4.5 disc has DTEXT23/BIN next to BC45/BIN). The include rule must select the compiler tree by its full path,
// and the unpacked tree must hash to exactly the files of that tree, whatever the host.
func TestACompilerTreeFromACDHashesToItsFilesOnAnyHost(t *testing.T) {
	root := isoDir("", "",
		isoDir("BC45", "BC45",
			isoDir("BIN", "BIN", isoFile("BCC32.EXE", "BCC32.EXE", []byte("compiler")), isoFile("BCC32.CFG", "BCC32.CFG", []byte("-I"))),
			isoDir("INCLUDE", "INCLUDE", isoDir("SYS", "SYS", isoFile("STAT.H", "STAT.H", []byte("stat"))), isoFile("STDIO.H", "STDIO.H", []byte("io"))),
			isoDir("LIB", "LIB", isoFile("CW32.LIB", "CW32.LIB", []byte("lib"))),
			isoDir("DOC", "DOC", isoFile("README.TXT", "README.TXT", []byte("not part of the compiler"))),
		),
		isoDir("DTEXT23", "DTEXT23", isoDir("BIN", "BIN", isoFile("DTEXT.DLL", "DTEXT.DLL", []byte("viewer")))),
	)
	f := newFixture(t, "reddington-compiler-parity", buildISO(root, false), UnpackISO9660,
		&UnpackRule{Include: []string{"BC45/BIN", "BC45/INCLUDE", "BC45/LIB"}})
	got, err := f.install(t)
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	compilerDir := filepath.Join(got.Unpacked, "BC45")
	want := map[string]string{
		"BIN/BCC32.EXE": "compiler", "BIN/BCC32.CFG": "-I", "INCLUDE/STDIO.H": "io", "INCLUDE/SYS/STAT.H": "stat", "LIB/CW32.LIB": "lib",
	}
	if g := strings.Join(listTree(t, compilerDir), " "); g != "BIN/BCC32.CFG BIN/BCC32.EXE INCLUDE/STDIO.H INCLUDE/SYS/STAT.H LIB/CW32.LIB" {
		t.Fatalf("the compiler tree holds %s", g)
	}
	if _, err := os.Stat(filepath.Join(got.Unpacked, "DTEXT23")); !os.IsNotExist(err) {
		t.Fatalf("the sibling program directory was unpacked: %v", err)
	}
	if have, expect := verify.HashDir(compilerDir), referenceDirHash(want); have != expect {
		t.Fatalf("HashDir = %s, want %s: the names (upper case, no ;1 suffix) and bytes of the disc must be what is hashed", have, expect)
	}
}
