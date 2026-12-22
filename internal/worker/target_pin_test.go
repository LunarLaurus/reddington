package worker

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/config"
)

func writeTarget(t *testing.T, content string) (path, sum string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "WIDGET.EXE")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256([]byte(content))
	return path, hex.EncodeToString(s[:])
}

func cfgWithTargets(hashes ...string) *config.Config {
	return &config.Config{Target: &config.Target{Kind: "pe-exe", Name: "WIDGET.EXE", Hashes: hashes}}
}

func TestCheckTargetAcceptsAPinnedFile(t *testing.T) {
	path, sum := writeTarget(t, "the real exe")
	if err := checkTarget(cfgWithTargets(strings.Repeat("0", 64), sum), path); err != nil {
		t.Fatalf("a pinned target was refused: %v", err)
	}
	if err := checkTarget(cfgWithTargets(strings.ToUpper(sum)), path); err != nil {
		t.Fatalf("a pin in upper case was refused: %v", err)
	}
}

func TestCheckTargetRefusesAnyOtherFile(t *testing.T) {
	path, _ := writeTarget(t, "a different exe")
	_, sum := writeTarget(t, "the real exe")
	err := checkTarget(cfgWithTargets(sum), path)
	if err == nil || !strings.Contains(err.Error(), "SHA-256") || !strings.Contains(err.Error(), "[target]") {
		t.Fatalf("err = %v", err)
	}
	if err := checkTarget(cfgWithTargets(sum), filepath.Join(t.TempDir(), "missing.exe")); err == nil {
		t.Fatal("a missing target was accepted")
	}
}

func TestCheckTargetNeedsAPinToCompareWith(t *testing.T) {
	path, _ := writeTarget(t, "x")
	if err := checkTarget(&config.Config{}, path); err == nil {
		t.Fatal("a project with no [target] was accepted")
	}
	if err := checkTarget(cfgWithTargets(), path); err == nil {
		t.Fatal("a [target] with no hashes was accepted")
	}
}
