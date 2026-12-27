package gate

import (
	"os"
	"runtime"
	"testing"
	"time"
)

// writeAt writes text to name and sets its access and modification times to at.
func writeAt(t *testing.T, name, text string, at time.Time) {
	t.Helper()
	if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(name, at, at); err != nil {
		t.Fatal(err)
	}
}

// A file that was clean is not read again, but a changed one is. Where the system gives no change time that a writer
// cannot set back, nothing is remembered at all.
func TestScanTreeSeesAChangeAfterACleanScan(t *testing.T) {
	t.Chdir(t.TempDir())
	old := time.Now().Add(-time.Hour)
	writeAt(t, "a.c", "int a;//      \n", old)
	if runtime.GOOS == "linux" {
		// The inode change time of the write must be older than settleTime, or the file is never remembered.
		time.Sleep(settleTime + 200*time.Millisecond)
	}
	if err := ScanTree("."); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "linux" {
		if knownClean("a.c") {
			t.Fatal("a file was remembered on a system with no change time a writer cannot set")
		}
		return
	}
	if !knownClean("a.c") {
		t.Fatal("a clean, settled file was not remembered")
	}
	writeAt(t, "a.c", "__asm { nop }\n\n", old.Add(time.Minute))
	if knownClean("a.c") || ScanTree(".") == nil {
		t.Error("a changed file passed on its old scan")
	}
}

// A rewrite that keeps the size and sets the modification time back to the old one must still be read again: the
// inode's change time moves with every write, and no ordinary call sets it back.
func TestScanTreeSeesARewriteThatRestoresSizeAndTime(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the scan cache is on only where the system gives an inode change time")
	}
	t.Chdir(t.TempDir())
	old := time.Now().Add(-time.Hour)
	clean, forced := "int a;//      \n", "__asm { nop }\n\n"
	if len(clean) != len(forced) {
		t.Fatalf("the two texts must be the same size: %d and %d", len(clean), len(forced))
	}
	writeAt(t, "a.c", clean, old)
	// The inode change time of the first write must be older than settleTime, or the file is never remembered.
	time.Sleep(settleTime + 200*time.Millisecond)
	if err := ScanTree("."); err != nil {
		t.Fatal(err)
	}
	if !knownClean("a.c") {
		t.Fatal("a clean, settled file was not remembered")
	}
	writeAt(t, "a.c", forced, old)
	if knownClean("a.c") {
		t.Error("a rewrite with the old size and time was taken as unchanged")
	}
	if ScanTree(".") == nil {
		t.Error("a rewrite with the old size and time passed the scan")
	}
}
