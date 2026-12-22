package server

import (
	"net/http"
	"strings"
)

// KitSource supplies the agent kit for a project: the agents.md page and its version. The coordinator builds the kit
// from the project config and the work done, so it is never written by hand.
type KitSource interface {
	// Page returns the page and its version for a project, or false when the project is unknown.
	Page(project string) (page, version string, ok bool)
}

// WithKit enables GET /agents.md and GET /kit/version. Without it neither endpoint exists.
func WithKit(source KitSource) Option {
	return func(srv *Server) { srv.kit = source }
}

func (s *Server) kitFor(w http.ResponseWriter, r *http.Request) (page, version string, ok bool) {
	if s.kit == nil {
		http.NotFound(w, r)
		return "", "", false
	}
	project := r.URL.Query().Get("project")
	if project == "" {
		writeError(w, http.StatusBadRequest, "missing_parameters")
		return "", "", false
	}
	page, version, found := s.kit.Page(project)
	if !found {
		writeError(w, http.StatusNotFound, "unknown_project")
		return "", "", false
	}
	return page, version, true
}

func (s *Server) handleAgentsMD(w http.ResponseWriter, r *http.Request) {
	page, version, ok := s.kitFor(w, r)
	if !ok {
		return
	}
	etag := `"` + version + `"`
	w.Header().Set("ETag", etag)
	if strings.TrimSpace(r.Header.Get("If-None-Match")) == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// The page is built by the coordinator from its own config and served as text/markdown with nosniff, never as HTML.
	_, _ = w.Write([]byte(page)) //nolint:gosec // G705: server-built markdown, not HTML, nosniff set
}

func (s *Server) handleKitVersion(w http.ResponseWriter, r *http.Request) {
	_, version, ok := s.kitFor(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"version": version})
}
