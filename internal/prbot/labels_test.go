package prbot

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGitHubLabelsAreAddedByNameAsTheRepositorySpellsThem(t *testing.T) {
	srv, rec := newHostServer(t, map[string]string{
		"GET /repos/o/r/labels":           `[{"id":1,"name":"Minor"},{"id":2,"name":"type/feature"},{"id":3,"name":"patch"}]`,
		"POST /repos/o/r/issues/7/labels": `[]`,
	})
	if err := newHost(t, ForgeGitHub, srv).AddLabels(context.Background(), "o/r", 7, []string{"minor", "type/feature"}); err != nil {
		t.Fatal(err)
	}
	last := rec.seen[len(rec.seen)-1]
	if last.method != http.MethodPost || last.body != `{"labels":["Minor","type/feature"]}` {
		t.Fatalf("last request = %+v", last)
	}
	if last.auth != "Bearer "+hostToken || !strings.Contains(rec.seen[0].query, "per_page=100") {
		t.Fatalf("auth %q, list query %q", last.auth, rec.seen[0].query)
	}
}

func TestGiteaLabelsAreAddedByIDFromTheRepositoryAndItsOrganization(t *testing.T) {
	srv, rec := newHostServer(t, map[string]string{
		"GET /repos/org/r/labels":           `[{"id":11,"name":"type/feature"},{"id":12,"name":"minor"}]`,
		"GET /orgs/org/labels":              `[{"id":21,"name":"minor"},{"id":22,"name":"patch"}]`,
		"POST /repos/org/r/issues/7/labels": `[]`,
	})
	if err := newHost(t, ForgeGitea, srv).AddLabels(context.Background(), "org/r", 7, []string{"patch", "minor", "type/feature"}); err != nil {
		t.Fatal(err)
	}
	// The organization's label is used when the repository has none of the name; the repository's wins on a clash.
	if got := rec.seen[len(rec.seen)-1].body; got != `{"labels":[22,12,11]}` {
		t.Fatalf("body = %s", got)
	}
}

func TestAMissingLabelIsNamedAndNothingIsApplied(t *testing.T) {
	for _, forge := range []string{ForgeGitHub, ForgeGitea} {
		srv, rec := newHostServer(t, map[string]string{
			"GET /repos/org/r/labels": `[{"id":1,"name":"minor"}]`,
			"GET /orgs/org/labels":    `[]`,
		})
		err := newHost(t, forge, srv).AddLabels(context.Background(), "org/r", 7, []string{"minor", "type/feature", "major"})
		var missing *MissingLabelsError
		if !errors.As(err, &missing) || strings.Join(missing.Names, ",") != "type/feature,major" {
			t.Fatalf("%s: error = %v", forge, err)
		}
		for _, req := range rec.seen {
			if req.method == http.MethodPost {
				t.Fatalf("%s: a label call was sent: %+v", forge, req)
			}
		}
		if strings.Contains(err.Error(), hostToken) {
			t.Fatalf("%s: the token is in %q", forge, err)
		}
	}
}

func TestCheckLabelsSendsNothingButReads(t *testing.T) {
	srv, rec := newHostServer(t, map[string]string{"GET /repos/o/r/labels": `[{"id":1,"name":"minor"}]`})
	if err := newHost(t, ForgeGitHub, srv).CheckLabels(context.Background(), "o/r", []string{"minor"}); err != nil {
		t.Fatal(err)
	}
	for _, req := range rec.seen {
		if req.method != http.MethodGet {
			t.Fatalf("request = %+v", req)
		}
	}
}

func TestGiteaOwnedByAUserHasNoOrganizationLabels(t *testing.T) {
	srv, rec := newHostServer(t, map[string]string{
		"GET /repos/u/r/labels":           `[{"id":1,"name":"minor"}]`,
		"POST /repos/u/r/issues/7/labels": `[]`,
	})
	rec.statuses["GET /orgs/u/labels"] = http.StatusNotFound
	if err := newHost(t, ForgeGitea, srv).AddLabels(context.Background(), "u/r", 7, []string{"minor"}); err != nil {
		t.Fatal(err)
	}
}

func TestAnErrorOfTheLabelListIsAStatusAndNotAMissingLabel(t *testing.T) {
	srv, rec := newHostServer(t, map[string]string{"GET /repos/o/r/labels": `{"message":"` + hostToken + `"}`})
	rec.statuses["GET /repos/o/r/labels"] = http.StatusForbidden
	err := newHost(t, ForgeGitHub, srv).CheckLabels(context.Background(), "o/r", []string{"minor"})
	var status *StatusError
	if !errors.As(err, &status) || status.Status != http.StatusForbidden || strings.Contains(err.Error(), hostToken) {
		t.Fatalf("error = %v", err)
	}
}

func TestLabelListsAreReadPageByPage(t *testing.T) {
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.RawQuery)
		switch r.URL.Query().Get("page") {
		case "1":
			parts := make([]string, 50)
			for i := range parts {
				parts[i] = fmt.Sprintf(`{"id":%d,"name":"filler%d"}`, i+100, i)
			}
			_, _ = fmt.Fprintf(w, "[%s]", strings.Join(parts, ","))
		case "2":
			_, _ = fmt.Fprint(w, `[{"id":7,"name":"minor"}]`)
		default:
			_, _ = fmt.Fprint(w, `[]`)
		}
	}))
	t.Cleanup(srv.Close)
	h := newHost(t, ForgeGitea, srv)
	values, err := h.resolveLabels(context.Background(), "o/r", []string{"minor"})
	if err != nil || len(values) != 1 || values[0] != int64(7) {
		t.Fatalf("values = %v, error = %v", values, err)
	}
	if len(asked) < 2 || !strings.Contains(asked[1], "page=2") {
		t.Fatalf("asked = %v", asked)
	}
}

func TestLabelInputIsValidated(t *testing.T) {
	srv, _ := newHostServer(t, nil)
	h := newHost(t, ForgeGitHub, srv)
	ctx := context.Background()
	if err := h.CheckLabels(ctx, "o/r", []string{" "}); err == nil {
		t.Fatal("a blank label was accepted")
	}
	if err := h.CheckLabels(ctx, "o/r", []string{"a\nb"}); err == nil {
		t.Fatal("a control character was accepted")
	}
	if err := h.AddLabels(ctx, "o/r", 0, []string{"minor"}); err == nil {
		t.Fatal("pull request number 0 was accepted")
	}
	if err := h.AddLabels(ctx, "o/r", 7, nil); err != nil {
		t.Fatalf("no labels is a no-op, got %v", err)
	}
}
