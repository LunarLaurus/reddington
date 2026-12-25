package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sampleEntries() []entry {
	return []entry{
		{name: "reddington", data: []byte("binary"), executable: true},
		{name: "LICENSE", data: []byte("licence text")},
		{name: "README.txt", data: []byte("readme")},
	}
}

func TestZipIsDeterministicAndSorted(t *testing.T) {
	dir := t.TempDir()
	first, err := writeZip(filepath.Join(dir, "a.zip"), "base", sampleEntries())
	if err != nil {
		t.Fatal(err)
	}
	reversed := sampleEntries()
	reversed[0], reversed[2] = reversed[2], reversed[0]
	second, err := writeZip(filepath.Join(dir, "b.zip"), "base", reversed)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatalf("same entries gave different zips: %s and %s", first, second)
	}

	data, err := os.ReadFile(filepath.Join(dir, "a.zip"))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != first {
		t.Fatalf("returned hash %s is not the sha256 of the file", first)
	}
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range reader.File {
		names = append(names, f.Name)
		if !f.Modified.Equal(fixedTime) {
			t.Errorf("%s has time %v, want the fixed time", f.Name, f.Modified)
		}
		wantExec := f.Name == "base/reddington"
		if isExec := f.Mode()&0o111 != 0; isExec != wantExec {
			t.Errorf("%s executable = %v, want %v", f.Name, isExec, wantExec)
		}
	}
	want := "base/LICENSE,base/README.txt,base/reddington"
	if strings.Join(names, ",") != want {
		t.Fatalf("entries = %v, want %s", names, want)
	}
}

func TestCheckVersion(t *testing.T) {
	if err := checkVersion("v1.2.3", "1.2.3"); err != nil {
		t.Errorf("matching tag refused: %v", err)
	}
	if err := checkVersion("", "1.2.3"); err != nil {
		t.Errorf("no tag refused: %v", err)
	}
	if err := checkVersion("v1.2.4", "1.2.3"); err == nil {
		t.Error("a tag that differs from VERSION was accepted")
	}
	if err := checkVersion("", ""); err == nil {
		t.Error("an empty VERSION was accepted")
	}
}

func TestNamesAndReadme(t *testing.T) {
	if got := zipBase("1.2.3", "windows", "amd64"); got != "reddington-v1.2.3-windows-amd64" {
		t.Errorf("zipBase = %s", got)
	}
	base := zipBase("1.2.3", "windows", "amd64")
	win := readme("1.2.3", "windows", base)
	if !strings.Contains(win, "reddington.exe") || !strings.Contains(win, base+".zip.sha256") {
		t.Errorf("windows README does not name the .exe files and the checksum file:\n%s", win)
	}
	if strings.Contains(readme("1.2.3", "linux", "x"), ".exe") {
		t.Error("linux README mentions .exe")
	}
	if flags := ldflags("1.2.3"); !strings.Contains(flags, "-X main.version=1.2.3") {
		t.Errorf("ldflags = %s", flags)
	}
}
