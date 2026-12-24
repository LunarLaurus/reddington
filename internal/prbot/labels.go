package prbot

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// maxLabelPages bounds the walk over a repository's or organization's labels.
const maxLabelPages = 100

// MissingLabelsError is a request for labels that the repository does not define. The check is made first so that a pull
// request carries exactly the labels the operator named, whatever the forge does with a name it does not know.
type MissingLabelsError struct {
	// Names are the labels that were asked for and not found, in the order asked.
	Names []string
}

func (e *MissingLabelsError) Error() string {
	return fmt.Sprintf("prbot: the repository does not define the label(s): %s", strings.Join(e.Names, ", "))
}

// labelRef is one label the forge knows: Gitea applies by id, GitHub by name.
type labelRef struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// CheckLabels fails with a *MissingLabelsError, and changes nothing, unless every name is a label of the repository. On
// Gitea the organization's labels count too, because an organization defines labels for all its repositories.
func (h *Host) CheckLabels(ctx context.Context, repo string, names []string) error {
	_, err := h.resolveLabels(ctx, repo, names)
	return err
}

// AddLabels adds the named labels to pull request number, after the same check as CheckLabels. Labels the pull request
// already carries stay. Nothing is sent when names is empty.
func (h *Host) AddLabels(ctx context.Context, repo string, number int, names []string) error {
	owner, name, err := splitRepo(repo)
	if err != nil {
		return err
	}
	if number <= 0 {
		return errors.New("prbot: pull request number required")
	}
	if len(names) == 0 {
		return nil
	}
	values, err := h.resolveLabels(ctx, repo, names)
	if err != nil {
		return err
	}
	endpoint := fmt.Sprintf("%s/repos/%s/%s/issues/%d/labels", h.baseURL, url.PathEscape(owner), url.PathEscape(name), number)
	return h.do(ctx, http.MethodPost, endpoint, map[string]any{"labels": values}, "add labels to pull request", nil)
}

// resolveLabels returns what the add call sends for names: the labels' ids on Gitea and their names, as the repository
// spells them, on GitHub.
func (h *Host) resolveLabels(ctx context.Context, repo string, names []string) ([]any, error) {
	owner, name, err := splitRepo(repo)
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		if strings.TrimSpace(n) == "" {
			return nil, errors.New("prbot: label name required")
		}
		if err := validateNoControl("label name", n); err != nil {
			return nil, err
		}
	}
	if len(names) == 0 {
		return nil, nil
	}
	known, err := h.knownLabels(ctx, owner, name)
	if err != nil {
		return nil, err
	}
	var values []any
	var missing []string
	for _, n := range names {
		ref, ok := findLabel(known, n, h.forge == ForgeGitHub)
		switch {
		case !ok:
			missing = append(missing, n)
		case h.forge == ForgeGitea:
			values = append(values, ref.ID)
		default:
			values = append(values, ref.Name)
		}
	}
	if len(missing) > 0 {
		return nil, &MissingLabelsError{Names: missing}
	}
	return values, nil
}

// findLabel looks a name up. The first match wins, so a repository label hides an organization label of the same name.
// GitHub does not tell labels apart by case; Gitea does.
func findLabel(known []labelRef, name string, foldCase bool) (labelRef, bool) {
	for _, ref := range known {
		if ref.Name == name || (foldCase && strings.EqualFold(ref.Name, name)) {
			return ref, true
		}
	}
	return labelRef{}, false
}

// knownLabels lists the repository's labels, then, on Gitea, those of the organization that owns it.
func (h *Host) knownLabels(ctx context.Context, owner, name string) ([]labelRef, error) {
	base := fmt.Sprintf("%s/repos/%s/%s/labels", h.baseURL, url.PathEscape(owner), url.PathEscape(name))
	known, err := h.labelPages(ctx, base, "list repository labels")
	if err != nil || h.forge != ForgeGitea {
		return known, err
	}
	orgLabels, err := h.labelPages(ctx, fmt.Sprintf("%s/orgs/%s/labels", h.baseURL, url.PathEscape(owner)), "list organization labels")
	var status *StatusError
	if errors.As(err, &status) && status.Status == http.StatusNotFound {
		// The owner is a user, not an organization: it has no labels of its own.
		return known, nil
	}
	if err != nil {
		return nil, err
	}
	return append(known, orgLabels...), nil
}

// labelPages reads every page of a label list. The walk ends at an empty page, or at a page that holds nothing new (a
// server that ignores the page number would otherwise be asked again and again). It does not end at a short page: a server
// may cap a page below the size asked for, and a label past the first page would then be reported as missing.
func (h *Host) labelPages(ctx context.Context, endpoint, op string) ([]labelRef, error) {
	size, sizeKey := 50, "limit"
	if h.forge == ForgeGitHub {
		size, sizeKey = 100, "per_page"
	}
	var all []labelRef
	seen := map[labelRef]bool{}
	for page := 1; page <= maxLabelPages; page++ {
		query := url.Values{"page": {fmt.Sprint(page)}, sizeKey: {fmt.Sprint(size)}}
		var got []labelRef
		if err := h.do(ctx, http.MethodGet, endpoint+"?"+query.Encode(), nil, op, &got); err != nil {
			return nil, err
		}
		fresh := 0
		for _, ref := range got {
			if !seen[ref] {
				seen[ref] = true
				all = append(all, ref)
				fresh++
			}
		}
		if fresh == 0 {
			return all, nil
		}
	}
	return nil, fmt.Errorf("prbot: %s: more than %d pages", op, maxLabelPages)
}
