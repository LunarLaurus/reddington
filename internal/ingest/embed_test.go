package ingest

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net/http"
	"reflect"
	"sync/atomic"
	"testing"
)

// referenceVector is an independent statement of the documented fallback
// embedding algorithm: SHA-256 blocks of length-prefixed text, eight 32-bit
// words per block, mapped into [-1, 1].
func referenceVector(text string, dim int) []float32 {
	out := make([]float32, 0, dim)
	for block := 0; len(out) < dim; block++ {
		h := sha256.New()
		_, _ = io.WriteString(h, "reddington-prior-embed/v1\x00")
		_, _ = io.WriteString(h, text)
		_, _ = h.Write([]byte{0})
		_ = binary.Write(h, binary.BigEndian, uint64(block))
		sum := h.Sum(nil)
		for i := 0; i < 8 && len(out) < dim; i++ {
			u := binary.BigEndian.Uint32(sum[i*4 : i*4+4])
			out = append(out, float32(float64(u)/float64(math.MaxUint32)*2-1))
		}
	}
	return out
}

type countingTransport struct{ calls int32 }

func (c *countingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	atomic.AddInt32(&c.calls, 1)
	return nil, errors.New("network disabled in test")
}

func TestLocalEmbedderMatchesDeterministicReferenceVector(t *testing.T) {
	const text = "fix the rodata pool"
	got, err := NewLocalEmbedder().Embed(context.Background(), text)
	if err != nil {
		t.Fatal(err)
	}
	want := referenceVector(text, 16)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("vector = %v, want %v", got, want)
	}
	if len(got) != 16 {
		t.Fatalf("dimension = %d, want 16", len(got))
	}
}

func TestLocalEmbedderHasNoModelOrAPIDependency(t *testing.T) {
	old := http.DefaultTransport
	probe := &countingTransport{}
	http.DefaultTransport = probe
	defer func() { http.DefaultTransport = old }()
	t.Setenv("OPENAI_API_KEY", "should-not-be-used")
	t.Setenv("OLLAMA_HOST", "http://127.0.0.1:1")

	ctx := context.Background()
	first, err := NewLocalEmbedder().Embed(ctx, "lesson")
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewLocalEmbedder().Embed(ctx, "lesson")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("vectors differ between instances: %v vs %v", first, second)
	}
	other, err := NewLocalEmbedder().Embed(ctx, "different lesson")
	if err != nil {
		t.Fatal(err)
	}
	if reflect.DeepEqual(first, other) {
		t.Fatal("different texts produced the same vector")
	}
	if calls := atomic.LoadInt32(&probe.calls); calls != 0 {
		t.Fatalf("HTTP calls = %d, want 0 (no model/API dependency)", calls)
	}
}

func TestLocalEmbedderRejectsCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := NewLocalEmbedder().Embed(ctx, "lesson"); err == nil {
		t.Fatal("cancelled context accepted")
	}
}

func TestLocalEmbedderRejectsInvalidDimension(t *testing.T) {
	if _, err := (&LocalEmbedder{Dim: 0}).Embed(context.Background(), "lesson"); err == nil {
		t.Fatal("zero dimension accepted")
	}
}
