package ingest

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
)

// LocalEmbedder is a deterministic, model-free fallback. Each vector is eight
// 32-bit words per SHA-256 block of length-prefixed text, mapped into [-1, 1].
// It performs no model call, reads no API key and opens no connection.
type LocalEmbedder struct {
	Dim int
}

// NewLocalEmbedder returns the MVP fallback embedder.
func NewLocalEmbedder() *LocalEmbedder {
	return &LocalEmbedder{Dim: 16}
}

// Embed returns the same vector for the same text on every machine.
func (e *LocalEmbedder) Embed(ctx context.Context, text string) ([]float32, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("ingest: local embedder: %w", err)
	}
	if e == nil || e.Dim <= 0 {
		return nil, errors.New("ingest: invalid embedder dimension")
	}

	out := make([]float32, 0, e.Dim)
	for block := 0; len(out) < e.Dim; block++ {
		h := sha256.New()
		_, _ = io.WriteString(h, "reddington-prior-embed/v1\x00")
		_, _ = io.WriteString(h, text)
		_, _ = h.Write([]byte{0})
		_ = binary.Write(h, binary.BigEndian, uint64(block))
		sum := h.Sum(nil)
		for i := 0; i < 8 && len(out) < e.Dim; i++ {
			u := binary.BigEndian.Uint32(sum[i*4 : i*4+4])
			out = append(out, float32(float64(u)/float64(math.MaxUint32)*2-1))
		}
	}
	return out, nil
}
