// Package ingest turns trusted, provenance-bound lessons from the public
// metrics layer into vector points for a Qdrant-compatible store. Contributor
// identity and credentials are never part of a point.
package ingest

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"

	"reddington/internal/metrics"
)

// Point is one vector upsert. ID is derived only from provenance, so a prior
// upserted twice overwrites itself instead of accumulating duplicates.
type Point struct {
	ID      string         `json:"id"`
	Vector  []float32      `json:"vector"`
	Payload map[string]any `json:"payload"`
}

// Sink accepts vector points. Implementations must not record contributor
// identity or credentials; Point has no fields for them.
type Sink interface {
	Upsert(ctx context.Context, points []Point) error
}

// Embedder turns lesson text into a vector. The local fallback needs no model
// server, API key or network access.
type Embedder interface {
	Embed(ctx context.Context, text string) ([]float32, error)
}

// PointID is a deterministic UUID derived from the exact project generation
// and input hash a prior describes. The lesson text is deliberately excluded
// so that re-ingesting a prior is an idempotent upsert.
func PointID(projectID, configHash, compilerID, inputHash string) string {
	h := sha256.New()
	var length [8]byte
	for _, part := range []string{"v1", projectID, configHash, compilerID, inputHash} {
		binary.BigEndian.PutUint64(length[:], uint64(len(part)))
		_, _ = h.Write(length[:])
		_, _ = io.WriteString(h, part)
	}
	sum := h.Sum(nil)
	sum[6] = (sum[6] & 0x0f) | 0x50 // RFC 4122 version 5
	sum[8] = (sum[8] & 0x3f) | 0x80 // RFC 4122 variant
	return fmt.Sprintf("%x-%x-%x-%x-%x", sum[0:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

// Ingest filters priors with the public boundary rule, embeds the survivors
// and upserts them in one call. It returns the number of accepted priors.
// Anything outside the requested project/config generation and any prior
// without an input hash is dropped before embedding, so it cannot reach the
// sink. Sink and embedder errors are returned and accept nothing.
func Ingest(ctx context.Context, embedder Embedder, sink Sink, priors []metrics.Prior, projectID, configHash string) (int, error) {
	if projectID == "" || configHash == "" {
		return 0, errors.New("ingest: project id and config hash required")
	}
	if embedder == nil || sink == nil {
		return 0, errors.New("ingest: embedder and sink required")
	}
	if err := ctx.Err(); err != nil {
		return 0, fmt.Errorf("ingest: %w", err)
	}

	accepted := metrics.FilterPriors(priors, projectID, configHash)
	if len(accepted) == 0 {
		return 0, nil
	}

	points := make([]Point, 0, len(accepted))
	for _, prior := range accepted {
		vector, err := embedder.Embed(ctx, prior.Lesson)
		if err != nil {
			return 0, fmt.Errorf("ingest: embed prior %q: %w", prior.InputHash, err)
		}
		if !validVector(vector) {
			return 0, fmt.Errorf("ingest: invalid vector for prior %q", prior.InputHash)
		}
		points = append(points, Point{
			ID:     PointID(prior.ProjectID, prior.ConfigHash, prior.CompilerID, prior.InputHash),
			Vector: vector,
			Payload: map[string]any{
				"project_id":  prior.ProjectID,
				"config_hash": prior.ConfigHash,
				"compiler_id": prior.CompilerID,
				"input_hash":  prior.InputHash,
				"lesson":      prior.Lesson,
			},
		})
	}

	if err := sink.Upsert(ctx, points); err != nil {
		return 0, fmt.Errorf("ingest: upsert: %w", err)
	}
	return len(points), nil
}

func validVector(vector []float32) bool {
	if len(vector) == 0 {
		return false
	}
	for _, v := range vector {
		if math.IsNaN(float64(v)) || math.IsInf(float64(v), 0) {
			return false
		}
	}
	return true
}
