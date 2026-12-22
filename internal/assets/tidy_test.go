package assets

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/platform"
)

func installFixture(t *testing.T, app, project, hash, name, content string) string {
	t.Helper()
	root := t.TempDir()
	writeFile(t, filepath.Join(root, name), []byte(content))
	payload := []byte(content)
	inst := Installer{App: app, Fetcher: FileFetcher{Root: root}}
	if _, err := inst.Install(context.Background(), project, hash, AssetManifest{
		Name: name, URL: name, SHA256: sha256Hex(payload), Size: int64(len(payload)),
	}); err != nil {
		t.Fatal(err)
	}
	target, err := platform.AssetDir(app, project, hash, name)
	if err != nil {
		t.Fatal(err)
	}
	return target
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func TestTidyDryRunThenDeletePreservesStateLogsAndIdentity(t *testing.T) {
	setTestDataEnv(t)
	app := "reddington-assets-tidy"
	keepPath := installFixture(t, app, "proj-a", "hash-1", "keep.bin", "keep me")
	dropPath := installFixture(t, app, "proj-b", "hash-2", "drop.bin", "delete me")
	keepSize := int64(len("keep me"))
	dropSize := int64(len("delete me"))
	_ = keepSize

	stateDir, err := platform.StateDir(app)
	if err != nil {
		t.Fatal(err)
	}
	logsDir, err := platform.LogsDir(app)
	if err != nil {
		t.Fatal(err)
	}
	dataDir, err := platform.DataDir(app)
	if err != nil {
		t.Fatal(err)
	}
	stateFile := filepath.Join(stateDir, "local.json")
	logFile := filepath.Join(logsDir, "client.log")
	identityFile := filepath.Join(dataDir, "config.toml")
	writeFile(t, stateFile, []byte(`{"server":"https://example.com"}`))
	writeFile(t, logFile, []byte("a log line\n"))
	writeFile(t, identityFile, []byte("[identity]\nname = \" contributor \"\n"))

	keep := map[string]bool{"proj-a/hash-1/keep.bin": true}
	preview, err := Tidy(app, true, keep)
	if err != nil {
		t.Fatal(err)
	}
	if preview.ReclaimedBytes != dropSize {
		t.Fatalf("preview reclaimed %d, want %d", preview.ReclaimedBytes, dropSize)
	}
	if len(preview.Removed) != 1 || !strings.Contains(preview.Removed[0], "drop.bin") {
		t.Fatalf("preview removed %+v", preview.Removed)
	}
	if !fileExists(keepPath) || !fileExists(dropPath) {
		t.Fatal("dry run deleted a file")
	}

	result, err := Tidy(app, false, keep)
	if err != nil {
		t.Fatal(err)
	}
	if result.ReclaimedBytes != dropSize {
		t.Fatalf("reclaimed %d, want %d", result.ReclaimedBytes, dropSize)
	}
	if fileExists(dropPath) {
		t.Fatal("removable asset survived tidy")
	}
	if !fileExists(keepPath) {
		t.Fatal("kept asset was deleted")
	}
	for _, p := range []string{stateFile, logFile, identityFile} {
		if !fileExists(p) {
			t.Fatalf("tidy touched protected file %s", p)
		}
	}

	again, err := Tidy(app, false, keep)
	if err != nil {
		t.Fatal(err)
	}
	if again.ReclaimedBytes != 0 || len(again.Removed) != 0 {
		t.Fatalf("second tidy: %+v", again)
	}
}

func TestTidyOnFreshAppIsEmpty(t *testing.T) {
	setTestDataEnv(t)
	report, err := Tidy("reddington-assets-fresh", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if report.ReclaimedBytes != 0 || len(report.Removed) != 0 {
		t.Fatalf("fresh tidy: %+v", report)
	}
}
