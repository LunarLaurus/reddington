package assets

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
)

// memFetcher serves one fixed byte slice and counts how often it is asked.
type memFetcher struct {
	data  []byte
	opens atomic.Int32
}

func (m *memFetcher) Open(_ context.Context, _ string) (io.ReadCloser, error) {
	m.opens.Add(1)
	return io.NopCloser(bytes.NewReader(m.data)), nil
}

type testEntry struct {
	name     string
	body     []byte
	typeflag byte        // tar only; 0 means a regular file
	mode     fs.FileMode // zip only; 0 means a regular file
	link     string
	dir      bool
}

func makeZip(t *testing.T, entries []testEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		h := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		switch {
		case e.dir:
			h.Name = strings.TrimSuffix(e.name, "/") + "/"
			h.SetMode(fs.ModeDir | 0o755)
		case e.mode != 0:
			h.SetMode(e.mode)
		default:
			h.SetMode(0o644)
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if !e.dir {
			if _, err := w.Write(e.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func makeTarGz(t *testing.T, entries []testEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Mode: 0o644, Typeflag: tar.TypeReg, Size: int64(len(e.body))}
		switch {
		case e.dir:
			h.Typeflag, h.Mode, h.Size = tar.TypeDir, 0o755, 0
		case e.typeflag == tar.TypeXGlobalHeader:
			h = &tar.Header{Typeflag: tar.TypeXGlobalHeader, Name: "pax_global_header",
				PAXRecords: map[string]string{"comment": "0123456789abcdef"}}
		case e.typeflag != 0:
			h.Typeflag, h.Linkname, h.Size = e.typeflag, e.link, 0
			h.Devmajor, h.Devminor = 1, 3
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Size > 0 {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// unpackFixture installs data as asset "tool" of project p, config h.
type unpackFixture struct {
	app   string
	inst  Installer
	fetch *memFetcher
	m     AssetManifest
}

func newFixture(t *testing.T, app string, data []byte, kind string, rule *UnpackRule) *unpackFixture {
	t.Helper()
	setTestDataEnv(t)
	f := &memFetcher{data: data}
	return &unpackFixture{
		app:   app,
		fetch: f,
		inst:  Installer{App: app, Fetcher: f},
		m: AssetManifest{
			Name: "tool", URL: "https://example.invalid/tool", SHA256: sha256Hex(data),
			Size: int64(len(data)), Unpack: kind, Rule: rule,
		},
	}
}

func (f *unpackFixture) install(t *testing.T) (InstalledAsset, error) {
	t.Helper()
	return f.inst.Install(context.Background(), "p", "h", f.m)
}

func (f *unpackFixture) unpackedRoot(t *testing.T) string {
	t.Helper()
	dir, err := UnpackedDir(f.app, "p", "h", "tool")
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// listTree returns the slash-separated paths of the regular files under root.
func listTree(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() {
			rel, _ := filepath.Rel(root, p)
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	sort.Strings(out)
	return out
}

// assertNothingHalfInstalled fails when an unpack left a tree or any temporary
// directory behind in the config directory.
func assertNothingHalfInstalled(t *testing.T, f *unpackFixture) {
	t.Helper()
	if _, err := os.Stat(f.unpackedRoot(t)); !os.IsNotExist(err) {
		t.Fatalf("unpacked tree exists after a failed unpack: %v", err)
	}
	assertNoTemp(t, f)
}

func assertNoTemp(t *testing.T, f *unpackFixture) {
	t.Helper()
	asset, err := UnpackedDir(f.app, "p", "h", "tool")
	if err != nil {
		t.Fatal(err)
	}
	configDir := filepath.Dir(filepath.Dir(asset))
	_ = filepath.WalkDir(configDir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && strings.HasPrefix(d.Name(), ".reddington-") {
			t.Errorf("temporary leftover %s", p)
		}
		return nil
	})
}

func joinLines(s []string) string { return strings.Join(s, "\n") }

func TestUnpackZipKeepsOnlyIncludedAndStrips(t *testing.T) {
	data := makeZip(t, []testEntry{
		{name: "repo-abc/", dir: true},
		{name: "repo-abc/src/main.cpp", body: []byte("int main(){}")},
		{name: "repo-abc/src/sub/util.h", body: []byte("#pragma once")},
		{name: "repo-abc/docs/guide.md", body: []byte("guide")},
		{name: "repo-abc/SRCX/other.txt", body: []byte("no")},
		{name: "top.txt", body: []byte("above the strip depth")},
	})
	f := newFixture(t, "reddington-unpack-zip", data, UnpackZip, &UnpackRule{Strip: 1, Include: []string{"SRC"}})
	got, err := f.install(t)
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	if got.Unpacked != f.unpackedRoot(t) {
		t.Fatalf("Unpacked = %q, want %q", got.Unpacked, f.unpackedRoot(t))
	}
	want := "src/main.cpp\nsrc/sub/util.h"
	if g := joinLines(listTree(t, got.Unpacked)); g != want {
		t.Fatalf("unpacked files:\n%s\nwant:\n%s", g, want)
	}
	// The download itself is stored exactly as downloaded.
	stored, err := os.ReadFile(got.Path)
	if err != nil || !bytes.Equal(stored, data) {
		t.Fatalf("stored download differs from the served bytes: %v", err)
	}
	assertNoTemp(t, f)
}

func TestUnpackTarGzSkipsPaxGlobalHeader(t *testing.T) {
	data := makeTarGz(t, []testEntry{
		{typeflag: tar.TypeXGlobalHeader},
		{name: "proj-rev/", dir: true},
		{name: "proj-rev/lib/a.cpp", body: []byte("a")},
		{name: "proj-rev/README", body: []byte("r")},
		{name: "proj-rev/link", typeflag: tar.TypeSymlink, link: "../../outside"},
	})
	// The symlink is outside the include set, so it is never created.
	f := newFixture(t, "reddington-unpack-targz", data, UnpackTarGz, &UnpackRule{Strip: 1, Include: []string{"lib"}})
	got, err := f.install(t)
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	if g := joinLines(listTree(t, got.Unpacked)); g != "lib/a.cpp" {
		t.Fatalf("unpacked files: %s", g)
	}
}

func TestUnpackISOIncludeIsCaseInsensitiveAndWholeComponent(t *testing.T) {
	root := isoDir("", "",
		isoDir("Borland C++ 4.5", "BC45",
			isoDir("Bin", "BIN", isoFile("bcc32.exe", "BCC32.EXE", []byte("compiler"))),
			isoDir("Lib", "LIB", isoFile("cw32.lib", "CW32.LIB", []byte("library"))),
			isoDir("Examples", "EXAMPLES", isoFile("hello.cpp", "HELLO.CPP", []byte("x"))),
		),
		isoDir("Borland C++ 4.5 Extras", "BC45X", isoFile("junk.txt", "JUNK.TXT", []byte("j"))),
	)
	data := buildISO(root, true)
	rule := &UnpackRule{Include: []string{"borland c++ 4.5/bin", "BORLAND C++ 4.5/LIB"}}
	f := newFixture(t, "reddington-unpack-iso", data, UnpackISO9660, rule)
	got, err := f.install(t)
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	want := "Borland C++ 4.5/Bin/bcc32.exe\nBorland C++ 4.5/Lib/cw32.lib"
	if g := joinLines(listTree(t, got.Unpacked)); g != want {
		t.Fatalf("unpacked files:\n%s\nwant:\n%s", g, want)
	}
	content, err := os.ReadFile(filepath.Join(got.Unpacked, "Borland C++ 4.5", "Bin", "bcc32.exe"))
	if err != nil || string(content) != "compiler" {
		t.Fatalf("bcc32.exe = %q, %v", content, err)
	}
}

func TestUnpackISOPrimaryNamesWithoutJoliet(t *testing.T) {
	data := buildISO(sampleTree(), false)
	f := newFixture(t, "reddington-unpack-isoplain", data, UnpackISO9660, nil)
	got, err := f.install(t)
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	want := "AUTORUN.INF\nBC45/BIN/BCC32.EXE\nBC45/BIN/EMPTY.CFG\nBC45/README"
	if g := joinLines(listTree(t, got.Unpacked)); g != want {
		t.Fatalf("unpacked files:\n%s\nwant:\n%s", g, want)
	}
}

func TestUnpackRejectsUnsafeEntries(t *testing.T) {
	type attack struct {
		name  string
		entry testEntry
		want  string
	}
	common := []attack{
		{"traversal", testEntry{name: "../evil.txt", body: []byte("x")}, ".."},
		{"nested traversal", testEntry{name: "a/b/../../../evil.txt", body: []byte("x")}, ".."},
		{"absolute", testEntry{name: "/etc/evil.txt", body: []byte("x")}, "absolute"},
		{"backslash traversal", testEntry{name: `..\evil.txt`, body: []byte("x")}, "backslash"},
		{"drive letter", testEntry{name: "C:/evil.txt", body: []byte("x")}, "colon"},
	}
	zipOnly := []attack{
		{"zip symlink", testEntry{name: "link", mode: fs.ModeSymlink | 0o777, body: []byte("target")}, "symbolic link"},
		{"zip named pipe", testEntry{name: "fifo", mode: fs.ModeNamedPipe | 0o644}, "named pipe"},
		{"zip device", testEntry{name: "dev", mode: fs.ModeDevice | fs.ModeCharDevice | 0o644}, "device"},
	}
	tarOnly := []attack{
		{"tar symlink", testEntry{name: "link", typeflag: tar.TypeSymlink, link: "/etc/passwd"}, "type"},
		{"tar hard link", testEntry{name: "hard", typeflag: tar.TypeLink, link: "other"}, "type"},
		{"tar char device", testEntry{name: "dev", typeflag: tar.TypeChar}, "type"},
		{"tar block device", testEntry{name: "blk", typeflag: tar.TypeBlock}, "type"},
		{"tar fifo", testEntry{name: "fifo", typeflag: tar.TypeFifo}, "type"},
	}
	run := func(t *testing.T, kind string, build func([]testEntry) []byte, a attack) {
		// A good entry first, so a half-built tree would exist if the unpack were not atomic.
		data := build([]testEntry{{name: "good/file.txt", body: []byte("fine")}, a.entry})
		f := newFixture(t, "reddington-unpack-attack", data, kind, nil)
		_, err := f.install(t)
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), a.want) {
			t.Fatalf("error %v does not mention %q", err, a.want)
		}
		assertNothingHalfInstalled(t, f)
		// Nothing escaped next to the asset directory either.
		escaped := filepath.Join(filepath.Dir(filepath.Dir(f.unpackedRoot(t))), "evil.txt")
		if _, err := os.Stat(escaped); !os.IsNotExist(err) {
			t.Fatalf("a file escaped to %s", escaped)
		}
		// The verified download stays, so a fixed rule can unpack without fetching again.
		if f.fetch.opens.Load() != 1 {
			t.Fatalf("fetches = %d, want 1", f.fetch.opens.Load())
		}
		asset, _ := UnpackedDir(f.app, "p", "h", "tool")
		if _, err := os.Stat(filepath.Join(filepath.Dir(filepath.Dir(asset)), "tool")); err != nil {
			t.Fatalf("verified download was not kept: %v", err)
		}
	}
	for _, a := range append(append([]attack{}, common...), zipOnly...) {
		t.Run("zip/"+a.name, func(t *testing.T) {
			run(t, UnpackZip, func(e []testEntry) []byte { return makeZip(t, e) }, a)
		})
	}
	for _, a := range append(append([]attack{}, common...), tarOnly...) {
		t.Run("tar/"+a.name, func(t *testing.T) {
			run(t, UnpackTarGz, func(e []testEntry) []byte { return makeTarGz(t, e) }, a)
		})
	}
}

func TestUnpackRejectsSecondEntryWithTheSameName(t *testing.T) {
	data := makeTarGz(t, []testEntry{
		{name: "a/x.txt", body: []byte("one")},
		{name: "a/x.txt", body: []byte("two")},
	})
	f := newFixture(t, "reddington-unpack-dup", data, UnpackTarGz, nil)
	if _, err := f.install(t); err == nil {
		t.Fatal("a duplicate entry must fail")
	}
	assertNothingHalfInstalled(t, f)
}

func TestUnpackEnforcesLimitsOnWhatIsWritten(t *testing.T) {
	zeros := make([]byte, 100<<10)
	var many []testEntry
	for i := 0; i < 10; i++ {
		many = append(many, testEntry{name: "f" + string(rune('a'+i)) + ".bin", body: zeros})
	}
	cases := []struct {
		name   string
		kind   string
		data   []byte
		rule   *UnpackRule
		limits UnpackLimits
		want   string
	}{
		{"zip total bytes", UnpackZip, makeZip(t, many), nil, UnpackLimits{MaxBytes: 512 << 10}, "limit"},
		{"tar total bytes", UnpackTarGz, makeTarGz(t, many), nil, UnpackLimits{MaxBytes: 512 << 10}, "limit"},
		{"zip one entry claims too much", UnpackZip,
			makeZip(t, []testEntry{{name: "bomb.bin", body: make([]byte, 300<<10)}}), nil, UnpackLimits{MaxBytes: 64 << 10}, "limit"},
		{"zip file count", UnpackZip, makeZip(t, many), nil, UnpackLimits{MaxFiles: 4}, "files"},
		{"tar file count", UnpackTarGz, makeTarGz(t, many), nil, UnpackLimits{MaxFiles: 4}, "files"},
		{"zip entry count", UnpackZip, makeZip(t, many), nil, UnpackLimits{MaxEntries: 4}, "entries"},
		{"tar entry count", UnpackTarGz, makeTarGz(t, many), nil, UnpackLimits{MaxEntries: 4}, "entries"},
		{"tar skipped data still counts", UnpackTarGz,
			makeTarGz(t, []testEntry{{name: "skip/big.bin", body: make([]byte, 400<<10)}, {name: "keep/a.txt", body: []byte("a")}}),
			&UnpackRule{Include: []string{"keep"}}, UnpackLimits{MaxBytes: 32 << 10}, "expands"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, "reddington-unpack-limit", tc.data, tc.kind, tc.rule)
			f.inst.Limits = tc.limits
			_, err := f.install(t)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v does not mention %q", err, tc.want)
			}
			assertNothingHalfInstalled(t, f)
		})
	}
}

func TestUnpackDefaultLimitsAreDocumentedAndSane(t *testing.T) {
	l := UnpackLimits{}.withDefaults()
	if l.MaxBytes != DefaultMaxUnpackedBytes || l.MaxFiles != DefaultMaxUnpackedFiles || l.MaxEntries != DefaultMaxArchiveEntries {
		t.Fatalf("defaults not applied: %+v", l)
	}
	if DefaultMaxUnpackedBytes < 700<<20 {
		t.Fatalf("the byte limit %d is below the size of one CD", DefaultMaxUnpackedBytes)
	}
}

func TestInterruptedUnpackLeavesNothingBehind(t *testing.T) {
	var entries []testEntry
	for i := 0; i < 20; i++ {
		entries = append(entries, testEntry{name: "d/" + string(rune('a'+i)) + ".bin", body: patternBytes(40 << 10)})
	}
	full := makeTarGz(t, entries)
	truncated := full[:len(full)*2/3] // the stream ends in the middle of an entry
	f := newFixture(t, "reddington-unpack-cut", truncated, UnpackTarGz, nil)
	if _, err := f.install(t); err == nil {
		t.Fatal("a truncated archive must fail to unpack")
	}
	assertNothingHalfInstalled(t, f)

	// A cancelled context stops the unpack the same way.
	data := makeZip(t, entries)
	g := newFixture(t, "reddington-unpack-cancel", data, "", nil)
	if _, err := g.install(t); err != nil {
		t.Fatalf("plain install: %v", err)
	}
	g.m.Unpack = UnpackZip
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := g.inst.Install(ctx, "p", "h", g.m); err == nil {
		t.Fatal("a cancelled install must fail")
	}
	assertNothingHalfInstalled(t, g)
}

func TestFailedReUnpackKeepsThePreviousTree(t *testing.T) {
	data := makeZip(t, []testEntry{{name: "a.txt", body: []byte("a")}, {name: "b.txt", body: []byte("b")}})
	f := newFixture(t, "reddington-unpack-keep", data, UnpackZip, nil)
	if _, err := f.install(t); err != nil {
		t.Fatal(err)
	}
	// A changed rule forces a new unpack; it fails on the limit.
	f.m.Rule = &UnpackRule{Include: []string{"a.txt", "b.txt"}}
	f.inst.Limits = UnpackLimits{MaxFiles: 1}
	if _, err := f.install(t); err == nil {
		t.Fatal("expected the limit to fail the second unpack")
	}
	if g := joinLines(listTree(t, f.unpackedRoot(t))); g != "a.txt\nb.txt" {
		t.Fatalf("previous tree damaged: %s", g)
	}
	assertNoTemp(t, f)
}

func TestInstallIsIdempotentAndRepairsMissingTree(t *testing.T) {
	data := makeZip(t, []testEntry{{name: "a.txt", body: []byte("a")}})
	f := newFixture(t, "reddington-unpack-idem", data, UnpackZip, nil)
	got, err := f.install(t)
	if err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(got.Unpacked, "marker.txt")
	if err := os.WriteFile(marker, []byte("still here"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := f.install(t); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("a current tree was unpacked again: %v", err)
	}
	if f.fetch.opens.Load() != 1 {
		t.Fatalf("fetches = %d, want 1", f.fetch.opens.Load())
	}
	// Remove the tree: the next install rebuilds it from the stored file, offline.
	if err := os.RemoveAll(got.Unpacked); err != nil {
		t.Fatal(err)
	}
	again, err := f.install(t)
	if err != nil {
		t.Fatal(err)
	}
	if g := joinLines(listTree(t, again.Unpacked)); g != "a.txt" {
		t.Fatalf("rebuilt tree: %s", g)
	}
	if f.fetch.opens.Load() != 1 {
		t.Fatalf("rebuild fetched again: %d", f.fetch.opens.Load())
	}
}

func TestWrongHashDeletesDownloadAndUnpacksNothing(t *testing.T) {
	data := makeZip(t, []testEntry{{name: "a.txt", body: []byte("a")}})
	f := newFixture(t, "reddington-unpack-badhash", data, UnpackZip, nil)
	f.m.SHA256 = sha256Hex([]byte("something else"))
	if _, err := f.install(t); err == nil || !strings.Contains(err.Error(), "sha256") {
		t.Fatalf("want a sha256 error, got %v", err)
	}
	assertNothingHalfInstalled(t, f)
	asset, _ := UnpackedDir(f.app, "p", "h", "tool")
	entries, err := os.ReadDir(filepath.Dir(filepath.Dir(asset)))
	if err == nil && len(entries) != 0 {
		t.Fatalf("config directory is not empty after a bad hash: %v", entries)
	}
}

func TestOversizedDownloadIsRejectedWithoutFillingTheDisk(t *testing.T) {
	data := bytes.Repeat([]byte("x"), 4096)
	f := newFixture(t, "reddington-unpack-big", data, "", nil)
	f.m.Size = 100 // the server sends far more than the pin
	_, err := f.install(t)
	if err == nil || !strings.Contains(err.Error(), "size mismatch") {
		t.Fatalf("want a size mismatch, got %v", err)
	}
	assertNoTemp(t, f)
}

func TestListAndTidyUnderstandTheUnpackedTree(t *testing.T) {
	data := makeZip(t, []testEntry{{name: "a.txt", body: []byte("12345")}, {name: "d/b.txt", body: []byte("123")}})
	f := newFixture(t, "reddington-unpack-tidy", data, UnpackZip, nil)
	if _, err := f.install(t); err != nil {
		t.Fatal(err)
	}
	// Debris from an interrupted unpack of another asset.
	debris := filepath.Join(filepath.Dir(f.unpackedRoot(t)), unpackTempPrefix+"123")
	if err := os.MkdirAll(filepath.Join(debris, "half"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(debris, "half", "x"), []byte("xx"), 0o644); err != nil {
		t.Fatal(err)
	}

	list, err := List(f.app, "p", "h")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Name != "tool" || list[0].Unpacked != f.unpackedRoot(t) ||
		list[0].UnpackedFiles != 2 || list[0].UnpackedSize != 8 {
		t.Fatalf("List = %+v", list)
	}

	// Keeping the asset by name keeps its tree and stamp whole; the debris goes.
	report, err := Tidy(f.app, false, map[string]bool{"tool": true})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Removed) != 1 || !strings.HasSuffix(report.Removed[0], "/unpacked/"+unpackTempPrefix+"123") ||
		report.ReclaimedBytes != 2 {
		t.Fatalf("keep report: %+v", report)
	}
	if g := joinLines(listTree(t, f.unpackedRoot(t))); g != "a.txt\nd/b.txt" {
		t.Fatalf("kept tree damaged: %s", g)
	}
	if _, err := os.Stat(stampPath(mustAssetFile(t, f), "tool")); err != nil {
		t.Fatalf("stamp of a kept tree was removed: %v", err)
	}

	// Without a keep list the tree is one Removed entry and its bytes are summed.
	dry, err := Tidy(f.app, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	var trees int
	for _, r := range dry.Removed {
		if strings.Contains(r, "/unpacked/") {
			trees++
		}
	}
	if trees != 2 { // the tree and its stamp
		t.Fatalf("removed entries for the unpacked directory: %d, report %+v", trees, dry)
	}
	if _, err := os.Stat(f.unpackedRoot(t)); err != nil {
		t.Fatalf("dry run removed the tree: %v", err)
	}
	if _, err := Tidy(f.app, false, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(f.unpackedRoot(t)); !os.IsNotExist(err) {
		t.Fatalf("tidy left the tree: %v", err)
	}
	if _, err := os.Stat(filepath.Dir(f.unpackedRoot(t))); !os.IsNotExist(err) {
		t.Fatalf("tidy left the empty unpacked directory: %v", err)
	}
}

func mustAssetFile(t *testing.T, f *unpackFixture) string {
	t.Helper()
	dir, err := UnpackedDir(f.app, "p", "h", "tool")
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(filepath.Dir(filepath.Dir(dir)), "tool")
}

// A host that keeps its assets in one named directory (a container volume) sets Installer.Root: the download is stored at
// Root/<name> and the unpacked tree at Root/unpacked/<name>, with no project or config-hash level in between.
func TestAnInstallerWithARootStoresAssetsDirectlyUnderIt(t *testing.T) {
	data := makeZip(t, []testEntry{{name: "a.txt", body: []byte("a")}, {name: "d/b.txt", body: []byte("b")}})
	f := newFixture(t, "reddington-unpack-root", data, UnpackZip, nil)
	root := filepath.Join(t.TempDir(), "assets")
	f.inst.Root = root
	got, err := f.install(t)
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	if got.Path != filepath.Join(root, "tool") || got.Unpacked != filepath.Join(root, "unpacked", "tool") {
		t.Fatalf("paths = %q and %q, want them directly under %q", got.Path, got.Unpacked, root)
	}
	if g := joinLines(listTree(t, got.Unpacked)); g != "a.txt\nd/b.txt" {
		t.Fatalf("unpacked files: %s", g)
	}
	stored, err := os.ReadFile(got.Path)
	if err != nil || !bytes.Equal(stored, data) {
		t.Fatalf("stored download differs from the served bytes: %v", err)
	}
	// A second install is answered from the stored file, offline.
	if _, err := f.install(t); err != nil || f.fetch.opens.Load() != 1 {
		t.Fatalf("second install: err %v, fetches %d", err, f.fetch.opens.Load())
	}
	// Nothing went to the per-project cache.
	cache, derr := UnpackedDir(f.app, "p", "h", "tool")
	if derr != nil {
		t.Fatal(derr)
	}
	if _, err := os.Stat(cache); !os.IsNotExist(err) {
		t.Fatalf("the per-project cache was used as well: %v", err)
	}
}
