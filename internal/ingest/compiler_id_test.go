package ingest

import (
	"context"
	"testing"

	"reddington/internal/metrics"
)

func TestVectorPayloadCarriesCompilerID(t *testing.T) {
	priors := []metrics.Prior{{
		ProjectID: "bh", ConfigHash: "h1", InputHash: "i1",
		CompilerID: "ido5.3-recomp", Lesson: "lesson one",
	}}
	emb := &stubEmbedder{vector: []float32{0.1, 0.2, 0.3}}
	sink := &recordingSink{}
	n, err := Ingest(context.Background(), emb, sink, priors, "bh", "h1")
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 || len(sink.points) != 1 {
		t.Fatalf("accepted %d, points %d, want 1 each", n, len(sink.points))
	}
	if got := sink.points[0].Payload["compiler_id"]; got != "ido5.3-recomp" {
		t.Fatalf("payload compiler_id = %v, want ido5.3-recomp", got)
	}
}
