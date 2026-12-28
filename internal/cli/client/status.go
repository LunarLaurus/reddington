package client

import (
	"html/template"
	"net"
	"net/http"
	"strconv"

	"reddington/internal/assets"
)

const statusHTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Reddington status</title></head><body>
<h1>Reddington status</h1>
<p>Project: {{.Project}}</p>
<p>Server: {{.Server}}</p>
<h2>Downloaded assets</h2>
{{if .Assets}}<ul>{{range .Assets}}<li>{{.Name}} - {{.Size}} bytes</li>{{end}}</ul>{{else}}<p>None yet.</p>{{end}}
<h2>Tidy up downloaded assets</h2>
<p>The tidy-up removes only downloaded assets. State, logs and identity are preserved.</p>
<form method="GET" action="/tidy"><button type="submit">Preview tidy-up</button></form>
</body></html>
`

const tidyHTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Reddington tidy-up</title></head><body>
<h1>Tidy-up {{if .DryRun}}preview{{else}}complete{{end}}</h1>
<p>Reclaimable: {{.Report.ReclaimedBytes}} bytes</p>
<ul>{{range .Report.Removed}}<li>{{.}}</li>{{end}}</ul>
{{if .DryRun}}<form method="POST" action="/tidy"><input type="hidden" name="confirm" value="1"><button type="submit">Confirm tidy-up</button></form>
{{else}}<p>Done. Only downloaded assets were removed.</p>{{end}}
<p><a href="/">Back to status</a></p>
</body></html>
`

// statusPage is the tiny local dashboard. All dynamic values go through
// html/template so a hostile config cannot inject markup.
type statusPage struct {
	App     string
	Project string
	Server  string
	Assets  []assets.InstalledAsset
	Tidy    func(dryRun bool) (assets.TidyReport, error)
}

type tidyView struct {
	DryRun bool
	Report assets.TidyReport
}

var statusTemplate = template.Must(template.New("status").Parse(statusHTML))
var tidyTemplate = template.Must(template.New("tidy").Parse(tidyHTML))

func (s *statusPage) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.root)
	mux.HandleFunc("/tidy", s.tidy)
	return mux
}

func (s *statusPage) root(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := statusTemplate.Execute(w, s); err != nil {
		http.Error(w, "status page error", http.StatusInternalServerError)
	}
}

func (s *statusPage) tidy(w http.ResponseWriter, r *http.Request) {
	if s.Tidy == nil {
		http.Error(w, "tidy-up unavailable", http.StatusServiceUnavailable)
		return
	}
	dryRun := r.Method != http.MethodPost || r.FormValue("confirm") != "1"
	report, err := s.Tidy(dryRun)
	if err != nil {
		http.Error(w, "tidy-up failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tidyTemplate.Execute(w, tidyView{DryRun: dryRun, Report: report}); err != nil {
		http.Error(w, "tidy page error", http.StatusInternalServerError)
	}
}

// listenStatus binds the loopback interface only: the status page is never
// exposed to the LAN or the internet.
func listenStatus(port int, handler http.Handler) (net.Listener, error) {
	return net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
}
