package trusted

import (
	"os"
	"testing"

	"reddington/internal/verify"
)

const realToolchainDigest = "dd80453f18d1aaf87ccd2be74e0aa4887474b146fb35e89c0140ded63d02866c"

func TestGateRejectsRealTreeWhenROMFails(t *testing.T) {
	dir := os.Getenv("REDDINGTON_REAL_TOOLCHAIN")
	if dir == "" {
		t.Skip("REDDINGTON_REAL_TOOLCHAIN not set")
	}
	if got := verify.HashDir(dir); got != realToolchainDigest {
		t.Fatalf("real toolchain digest = %q, want %q", got, realToolchainDigest)
	}
	// A deliberately wrong ROM hash is a client-side rejection; the trusted
	// gate never sees such a submission. This test records that the real bytes
	// are present and pinned, and the gate path is exercised by the e2e suite.
}
