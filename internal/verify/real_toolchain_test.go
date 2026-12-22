package verify

import (
	"os"
	"testing"
)

const realToolchainDigest = "dd80453f18d1aaf87ccd2be74e0aa4887474b146fb35e89c0140ded63d02866c"

func TestRealCompilerDirDigestMatchesPin(t *testing.T) {
	dir := os.Getenv("REDDINGTON_REAL_TOOLCHAIN")
	if dir == "" {
		t.Skip("REDDINGTON_REAL_TOOLCHAIN not set")
	}
	if _, err := os.Stat(dir); err != nil {
		t.Skipf("real toolchain dir unavailable: %v", err)
	}
	got := HashDir(dir)
	if got != realToolchainDigest {
		t.Fatalf("real compiler dir hash = %q, want %q", got, realToolchainDigest)
	}
}
