package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"reddington/internal/metrics"
)

type recordingSink struct {
	calls  int
	points []Point
	err    error
}

func (s *recordingSink) Upsert(_ context.Context, points []Point) error {
	s.calls++
	s.points = append(s.points, points...)
	return s.err
}

type stubEmbedder struct {
	vector []float32
	err    error
	texts  []string
}

func (e *stubEmbedder) Embed(_ context.Context, text string) ([]float32, error) {
	e.texts = append(e.texts, text)
	if e.err != nil {
		return nil, e.err
	}
	return e.vector, nil
}

func TestIngestFiltersAndUpsertsOnlyMatchingPriors(t *testing.T) {
	priors := []metrics.Prior{
		{ProjectID: "bh", ConfigHash: "h1", InputHash: "i1", Lesson: "lesson one"},
		{ProjectID: "other", ConfigHash: "h1", InputHash: "i2", Lesson: "cross-project leak"},
		{ProjectID: "bh", ConfigHash: "h2", InputHash: "i3", Lesson: "stale config"},
		{ProjectID: "bh", ConfigHash: "h1", InputHash: "", Lesson: "stale verdict"},
		{ProjectID: "bh", ConfigHash: "h1", InputHash: "i4", Lesson: "lesson two"},
	}
	vec := []float32{0.1, 0.2, 0.3}
	emb := &stubEmbedder{vector: vec}
	sink := &recordingSink{}

	got, err := Ingest(context.Background(), emb, sink, priors, "bh", "h1")
	if err != nil {
		t.Fatal(err)
	}
	if got != 2 {
		t.Fatalf("accepted = %d, want 2", got)
	}
	if sink.calls != 1 {
		t.Fatalf("sink calls = %d, want 1", sink.calls)
	}
	if len(sink.points) != 2 {
		t.Fatalf("points = %+v, want 2", sink.points)
	}
	wantTexts := []string{"lesson one", "lesson two"}
	if !reflect.DeepEqual(emb.texts, wantTexts) {
		t.Fatalf("embedded texts = %q, want %q", emb.texts, wantTexts)
	}
	wantIDs := []string{PointID("bh", "h1", "", "i1"), PointID("bh", "h1", "", "i4")}
	for i, p := range sink.points {
		if p.ID != wantIDs[i] {
			t.Fatalf("point %d ID = %q, want %q", i, p.ID, wantIDs[i])
		}
		if !reflect.DeepEqual(p.Vector, vec) {
			t.Fatalf("point %d vector = %v, want %v", i, p.Vector, vec)
		}
	}
	wantPayloads := []map[string]any{
		{"project_id": "bh", "config_hash": "h1", "compiler_id": "", "input_hash": "i1", "lesson": "lesson one"},
		{"project_id": "bh", "config_hash": "h1", "compiler_id": "", "input_hash": "i4", "lesson": "lesson two"},
	}
	for i, p := range sink.points {
		if !reflect.DeepEqual(p.Payload, wantPayloads[i]) {
			t.Fatalf("point %d payload = %+v, want %+v", i, p.Payload, wantPayloads[i])
		}
	}
}

func TestIngestRejectsStaleAndCrossProjectPriorsWithoutUpsert(t *testing.T) {
	priors := []metrics.Prior{
		{ProjectID: "other", ConfigHash: "h1", InputHash: "i1", Lesson: "leak"},
		{ProjectID: "bh", ConfigHash: "h2", InputHash: "i2", Lesson: "old config"},
		{ProjectID: "bh", ConfigHash: "h1", InputHash: "", Lesson: "stale verdict"},
	}
	sink := &recordingSink{}
	got, err := Ingest(context.Background(), &stubEmbedder{vector: []float32{1}}, sink, priors, "bh", "h1")
	if err != nil {
		t.Fatal(err)
	}
	if got != 0 {
		t.Fatalf("accepted = %d, want 0", got)
	}
	if sink.calls != 0 || len(sink.points) != 0 {
		t.Fatalf("sink used for rejected priors: %+v", sink)
	}
}

func TestIngestPropagatesSinkError(t *testing.T) {
	boom := errors.New("sink unavailable")
	sink := &recordingSink{err: boom}
	priors := []metrics.Prior{{ProjectID: "bh", ConfigHash: "h1", InputHash: "i1", Lesson: "lesson"}}
	got, err := Ingest(context.Background(), &stubEmbedder{vector: []float32{1}}, sink, priors, "bh", "h1")
	if !errors.Is(err, boom) {
		t.Fatalf("error = %v, want %v", err, boom)
	}
	if got != 0 {
		t.Fatalf("accepted = %d, want 0 on sink error", got)
	}
}

func TestIngestPropagatesEmbedError(t *testing.T) {
	boom := errors.New("embed failed")
	emb := &stubEmbedder{err: boom}
	sink := &recordingSink{}
	priors := []metrics.Prior{{ProjectID: "bh", ConfigHash: "h1", InputHash: "i1", Lesson: "lesson"}}
	got, err := Ingest(context.Background(), emb, sink, priors, "bh", "h1")
	if !errors.Is(err, boom) {
		t.Fatalf("error = %v, want %v", err, boom)
	}
	if got != 0 || sink.calls != 0 {
		t.Fatalf("accepted = %d, sink calls = %d; want 0/0", got, sink.calls)
	}
}

func TestIngestRejectsEmptyScopeAndMissingDependencies(t *testing.T) {
	priors := []metrics.Prior{
		{ProjectID: "", ConfigHash: "", InputHash: "i1", Lesson: "unscoped"},
	}
	cases := []struct {
		name      string
		projectID string
		config    string
		emb       Embedder
		sink      Sink
	}{
		{"empty project", "", "h1", &stubEmbedder{vector: []float32{1}}, &recordingSink{}},
		{"empty config", "bh", "", &stubEmbedder{vector: []float32{1}}, &recordingSink{}},
		{"no embedder", "bh", "h1", nil, &recordingSink{}},
		{"no sink", "bh", "h1", &stubEmbedder{vector: []float32{1}}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Ingest(context.Background(), tc.emb, tc.sink, priors, tc.projectID, tc.config)
			if err == nil {
				t.Fatal("accepted invalid scope or missing dependency")
			}
			if got != 0 {
				t.Fatalf("accepted = %d, want 0", got)
			}
		})
	}
}

func TestIngestRejectsEmptyVector(t *testing.T) {
	sink := &recordingSink{}
	priors := []metrics.Prior{{ProjectID: "bh", ConfigHash: "h1", InputHash: "i1", Lesson: "lesson"}}
	got, err := Ingest(context.Background(), &stubEmbedder{vector: nil}, sink, priors, "bh", "h1")
	if err == nil {
		t.Fatal("empty vector accepted")
	}
	if got != 0 || sink.calls != 0 {
		t.Fatalf("accepted = %d, sink calls = %d; want 0/0", got, sink.calls)
	}
}

func TestPointIDStableAndScoped(t *testing.T) {
	a := PointID("bh", "h1", "", "i1")
	if a != PointID("bh", "h1", "", "i1") {
		t.Fatal("point ID is not deterministic")
	}
	if a == PointID("other", "h1", "", "i1") || a == PointID("bh", "h2", "", "i1") || a == PointID("bh", "h1", "", "i2") {
		t.Fatal("point ID does not distinguish project, config or input hash")
	}
}

func TestPointIDIsQdrantCompatibleUUID(t *testing.T) {
	shape := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	if got := PointID("bh", "h1", "", "i1"); !shape.MatchString(got) {
		t.Fatalf("point ID %q is not a UUIDv5 Qdrant can accept", got)
	}
}

func TestPointIDDoesNotCollideOnNULInScopeFields(t *testing.T) {
	a := PointID("a", "\x00b", "", "i1")
	b := PointID("a\x00", "b", "", "i1")
	if a == b {
		t.Fatalf("distinct scopes collided on point ID %q", a)
	}
}

func TestPointJSONHasOnlyProvenancePayload(t *testing.T) {
	sink := &recordingSink{}
	priors := []metrics.Prior{{
		ProjectID: "bh", ConfigHash: "h1", InputHash: "i1",
		Lesson: "use the pinned compiler for this function",
	}}
	if _, err := Ingest(context.Background(), &stubEmbedder{vector: []float32{0.5}}, sink, priors, "bh", "h1"); err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(sink.points[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"contributor", "alice", "ghp_secret", "token", "pat"} {
		if contains(string(body), leak) {
			t.Fatalf("point leaked %q: %s", leak, body)
		}
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		t.Fatal(err)
	}
	if len(fields) != 3 || fields["id"] == nil || fields["vector"] == nil || fields["payload"] == nil {
		t.Fatalf("unexpected point fields: %s", body)
	}
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(fields["payload"], &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload) != 5 || payload["project_id"] == nil || payload["config_hash"] == nil ||
		payload["compiler_id"] == nil || payload["input_hash"] == nil || payload["lesson"] == nil {
		t.Fatalf("unexpected payload fields: %s", fields["payload"])
	}
}

func contains(haystack, needle string) bool {
	return strings.Contains(haystack, needle)
}
