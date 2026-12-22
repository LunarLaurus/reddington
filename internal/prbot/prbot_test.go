package prbot

import (
	"errors"
	"strings"
	"testing"

	"reddington/internal/attribution"
	"reddington/internal/verify"
)

type stubVerifier struct {
	verdict verify.Verdict
	err     error
	calls   int
}

func (s *stubVerifier) Verify(in verify.Input) (verify.Verdict, error) {
	s.calls++
	return s.verdict, s.err
}

func input() verify.Input {
	return verify.Input{
		ProjectID:        "bh",
		ConfigHash:       "abcdef0123456789",
		JobKey:           "job-1",
		RowKey:           "row-1",
		Patch:            map[string][]byte{"src.c": []byte("int x;\n")},
		VerifyCommand:    "make verify",
		ContributorMatch: true,
	}
}

func TestPrepareRequiresVerifiedMatch(t *testing.T) {
	v := &stubVerifier{verdict: verify.Verdict{Accepted: false, Reason: "regression"}}
	p := New(v)
	_, err := p.Prepare(input(), attribution.Identity{Name: "Ada", Email: "ada@example.com"})
	if err == nil || !strings.Contains(err.Error(), "not verified") {
		t.Fatalf("err = %v", err)
	}
}

func TestPrepareRefusesUnclaimedWork(t *testing.T) {
	v := &stubVerifier{verdict: verify.Verdict{Accepted: true}}
	in := input()
	in.ContributorMatch = false
	if _, err := New(v).Prepare(in, attribution.Identity{Name: "Ada", Email: "ada@example.com"}); err == nil {
		t.Fatal("unclaimed work accepted")
	}
}

func TestPrepareRendersAttributedBody(t *testing.T) {
	v := &stubVerifier{verdict: verify.Verdict{Accepted: true, Reason: "real build verified"}}
	body, err := New(v).Prepare(input(), attribution.Identity{Name: "Ada", Email: "ada@example.com", Login: "ada"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body, "Co-authored-by: Ada <ada@example.com>") {
		t.Fatalf("body missing attribution: %s", body)
	}
	if !strings.Contains(body, "abcdef0123456789") {
		t.Fatalf("body missing config provenance: %s", body)
	}
	if v.calls != 1 {
		t.Fatalf("verifier called %d times", v.calls)
	}
}

func TestPreparePropagatesVerifierError(t *testing.T) {
	v := &stubVerifier{err: errors.New("scratch unavailable")}
	if _, err := New(v).Prepare(input(), attribution.Identity{Name: "Ada", Email: "ada@example.com"}); err == nil {
		t.Fatal("verifier error swallowed")
	}
}

func TestPrepareRejectsInvalidIdentity(t *testing.T) {
	v := &stubVerifier{verdict: verify.Verdict{Accepted: true}}
	_, err := New(v).Prepare(input(), attribution.Identity{Name: "Ada\nBcc: evil@example.com", Email: "ada@example.com"})
	if err == nil {
		t.Fatal("invalid identity accepted")
	}
}
