package prbot

import (
	"context"
	"testing"
)

func validCreateOptions() CreateOptions {
	return CreateOptions{
		Repo:        "acme/widgets",
		Base:        "main",
		Head:        "ada:verified-fix",
		Title:       "Verified decomp fix",
		Body:        "Attributed body line 1\nline 2",
		Contributor: "ada",
	}
}

func TestDryRunCreatorIsDeterministic(t *testing.T) {
	c := DryRunCreator{}
	first, err := c.Create(context.Background(), validCreateOptions())
	if err != nil {
		t.Fatal(err)
	}
	second, err := c.Create(context.Background(), validCreateOptions())
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatalf("non-deterministic dry run: %+v then %+v", first, second)
	}
	if first.URL != "https://dry-run.invalid/repos/acme/widgets/pulls/1" {
		t.Fatalf("unexpected dry-run url %q", first.URL)
	}
	if first.Number != 1 {
		t.Fatalf("unexpected dry-run number %d", first.Number)
	}
}

func TestDryRunCreatorRejectsInvalidRepo(t *testing.T) {
	for _, repo := range []string{
		"", "widgets", "acme/", "/widgets", "acme/widgets/extra",
		"ac me/widgets", "acme/widgets?x=1", "../widgets", "acme/..",
	} {
		opts := validCreateOptions()
		opts.Repo = repo
		got, err := (DryRunCreator{}).Create(context.Background(), opts)
		if err == nil {
			t.Errorf("repo %q accepted", repo)
		}
		if got != (CreateResult{}) {
			t.Errorf("repo %q returned a result: %+v", repo, got)
		}
	}
}

func TestDryRunCreatorRejectsMissingRequiredFields(t *testing.T) {
	for _, change := range []func(*CreateOptions){
		func(o *CreateOptions) { o.Base = "" },
		func(o *CreateOptions) { o.Head = "" },
		func(o *CreateOptions) { o.Title = "" },
	} {
		opts := validCreateOptions()
		change(&opts)
		if _, err := (DryRunCreator{}).Create(context.Background(), opts); err == nil {
			t.Errorf("missing required field accepted: %+v", opts)
		}
	}
}

func TestDryRunCreatorRejectsNilContext(t *testing.T) {
	if _, err := (DryRunCreator{}).Create(nil, validCreateOptions()); err == nil { //nolint:staticcheck // SA1012: the test checks that a nil context is rejected
		t.Fatal("nil context accepted")
	}
}

func TestDryRunCreatorRejectsControlCharacters(t *testing.T) {
	opts := validCreateOptions()
	opts.Title = "fix\nBcc: evil@example.com"
	if _, err := (DryRunCreator{}).Create(context.Background(), opts); err == nil {
		t.Fatal("control character in title accepted")
	}
	opts = validCreateOptions()
	opts.Contributor = "ada\ninjected"
	if _, err := (DryRunCreator{}).Create(context.Background(), opts); err == nil {
		t.Fatal("control character in contributor accepted")
	}
}

func TestDryRunCreatorAcceptsSlashInBranchNames(t *testing.T) {
	opts := validCreateOptions()
	opts.Head = "ada/verified-fix"
	got, err := (DryRunCreator{}).Create(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if got.URL != "https://dry-run.invalid/repos/acme/widgets/pulls/1" {
		t.Fatalf("unexpected dry-run url %q", got.URL)
	}
}
