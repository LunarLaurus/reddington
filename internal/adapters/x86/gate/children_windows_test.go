//go:build windows

package gate

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestMain-free helper: the test binary runs itself as a "driver" that starts a long pass and waits for it.
func TestWindowsDriverHelper(t *testing.T) {
	file := os.Getenv("GATE_DRIVER_PIDFILE")
	if file == "" {
		t.Skip("not a helper run")
	}
	pass := exec.Command("ping", "-n", "60", "127.0.0.1")
	if err := pass.Start(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(strconv.Itoa(pass.Process.Pid)), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = pass.Wait()
}

func processRuns(pid int) bool {
	out, err := exec.Command("tasklist", "/FI", "PID eq "+strconv.Itoa(pid), "/NH").Output()
	return err == nil && strings.Contains(string(out), " "+strconv.Itoa(pid)+" ")
}

func TestAStoppedCompilerTakesItsPassesAlongOnWindows(t *testing.T) {
	file := filepath.Join(t.TempDir(), "pid")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	began := time.Now()
	_, err := (ExecRunner{}).RunIn(ctx, "", os.Args[0], []string{"-test.run=^TestWindowsDriverHelper$"},
		[]string{"GATE_DRIVER_PIDFILE=" + file})
	if err == nil {
		t.Fatal("no error")
	}
	if took := time.Since(began); took > 15*time.Second {
		t.Fatalf("it waited %v", took)
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("the driver never started its pass: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	for range 50 {
		if !processRuns(pid) {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Error("the pass still runs")
}
