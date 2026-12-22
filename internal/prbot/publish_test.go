package prbot

import (
	"context"
	"errors"
	"strings"
	"testing"

	"reddington/internal/attribution"
	"reddington/internal/verify"
)

type recordingCreator struct {
	calls int
	opts  []CreateOptions
	err   error
}

func (r *recordingCreator) Create(_ context.Context, opts CreateOptions) (CreateResult, error) {
	r.calls++
	r.opts = append(r.opts, opts)
	if r.err != nil {
		return CreateResult{}, r.err
	}
	return CreateResult{URL: "https://example.invalid/pull/1", Number: 1}, nil
}

func publishInput() verify.Input {
	return verify.Input{
		ProjectID:        "bh",
		ConfigHash:       "abcdef0123456789",
		JobKey:           "job-1",
		Patch:            map[string][]byte{"src.c": []byte("int x;\n")},
		VerifyCommand:    "make verify",
		ContributorMatch: true,
	}
}

func publishOptions() CreateOptions {
	return CreateOptions{
		Repo: "example/repo", Base: "master", Head: "reddington/job-1",
		Title: "Reddington: verified match for job-1", Contributor: "ada",
	}
}

func TestPublishCreatesAttributedPROnlyAfterVerification(t *testing.T) {
	creator := &recordingCreator{}
	p := New(&stubVerifier{verdict: verify.Verdict{Accepted: true, Reason: "real build verified"}})
	result, err := Publish(context.Background(), p, creator, publishInput(),
		attribution.Identity{Name: "Ada", Email: "ada@example.com"}, publishOptions())
	if err != nil {
		t.Fatal(err)
	}
	if result.Number != 1 {
		t.Fatalf("result = %+v", result)
	}
	if creator.calls != 1 {
		t.Fatalf("creator called %d times", creator.calls)
	}
	body := creator.opts[0].Body
	if !strings.Contains(body, "Co-authored-by: Ada <ada@example.com>") || !strings.Contains(body, "abcdef0123456789") {
		t.Fatalf("body missing attribution or provenance: %s", body)
	}
}

func TestPublishDoesNotCreatePRForUnverifiedWork(t *testing.T) {
	creator := &recordingCreator{}
	p := New(&stubVerifier{verdict: verify.Verdict{Accepted: false, Reason: "regression"}})
	if _, err := Publish(context.Background(), p, creator, publishInput(),
		attribution.Identity{Name: "Ada", Email: "ada@example.com"}, publishOptions()); err == nil {
		t.Fatal("unverified work published")
	}
	if creator.calls != 0 {
		t.Fatalf("creator called %d times for unverified work", creator.calls)
	}
}

func TestPublishDoesNotCreatePRForInvalidIdentity(t *testing.T) {
	creator := &recordingCreator{}
	p := New(&stubVerifier{verdict: verify.Verdict{Accepted: true}})
	_, err := Publish(context.Background(), p, creator, publishInput(),
		attribution.Identity{Name: "Ada\nBcc: evil@example.com", Email: "ada@example.com"}, publishOptions())
	if err == nil {
		t.Fatal("invalid identity published")
	}
	if creator.calls != 0 {
		t.Fatalf("creator called %d times for invalid identity", creator.calls)
	}
}

func TestPublishPropagatesCreatorError(t *testing.T) {
	want := errors.New("host rejected PR")
	creator := &recordingCreator{err: want}
	p := New(&stubVerifier{verdict: verify.Verdict{Accepted: true}})
	_, err := Publish(context.Background(), p, creator, publishInput(),
		attribution.Identity{Name: "Ada", Email: "ada@example.com"}, publishOptions())
	if !errors.Is(err, want) {
		t.Fatalf("err = %v", err)
	}
}
