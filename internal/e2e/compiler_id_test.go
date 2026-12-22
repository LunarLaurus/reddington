package e2e

import (
	"context"
	"testing"

	"reddington/internal/worker"
)

func TestCompilerIDPropagatesEndToEnd(t *testing.T) {
	h := newHarness(t)
	f := newLoopFixture(t, h)
	want := f.decl.Config.Toolchain.CompilerID
	if want == "" {
		t.Fatal("loop fixture must declare a compiler_id")
	}

	res, err := worker.Run(context.Background(), f.workerOptions(nil))
	if err != nil {
		t.Fatalf("worker.Run: %v", err)
	}
	if len(res.Rows) == 0 {
		t.Fatal("worker produced no rows")
	}
	for _, row := range res.Rows {
		if row.CompilerID != want {
			t.Fatalf("result row compiler_id = %q, want %q", row.CompilerID, want)
		}
	}
}
