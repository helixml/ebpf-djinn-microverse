package microverse

import (
	"embed"
	"html/template"
	"net/http"
	"path"
	"strings"
)

// jupyter_templates.go — the REAL Notebook 6 pages, pre-rendered from the
// upstream Jinja templates (see /tmp render pipeline; outputs committed under
// jupytersite/) and served as Go templates with the handful of dynamic
// values Jupyter itself injects (paths, ws URLs, breadcrumbs, page titles).

//go:embed all:jupytersite
var jupyterSiteFS embed.FS

var jupyterTemplates = template.Must(template.ParseFS(jupyterSiteFS,
	"jupytersite/tree.tmpl",
	"jupytersite/terminal.tmpl",
	"jupytersite/notebook.tmpl",
	"jupytersite/edit.tmpl",
))

// jupyterPageData carries the per-request values injected into the templates.
type jupyterPageData struct {
	PageTitle    string
	NotebookPath string
	NotebookName string
	FilePath     string
	WSURL        template.URL
	TermName     string
	Breadcrumbs  template.HTML
}

// wsBaseURL computes the data-ws-url value: ws(s)://host/ like the real
// server derives from the request.
func wsBaseURL(r *http.Request) string {
	scheme := "ws"
	if r.TLS != nil {
		scheme = "wss"
	}
	if proto := r.Header.Get("X-Forwarded-Proto"); proto == "https" {
		scheme = "wss"
	}
	host := r.Host
	if host == "" {
		host = "localhost:8888"
	}
	return scheme + "://" + host + "/" //nolint:gosec // rendered via template.URL
}

// treePageTitle mirrors notebook's tree/handlers.py generate_page_title.
func treePageTitle(p string) string {
	if p == "" {
		return "Home Page - Select or create a notebook"
	}
	comps := strings.Split(strings.Trim(p, "/"), "/")
	if len(comps) > 3 {
		for len(comps) > 2 {
			comps = comps[1:]
		}
	}
	return strings.Join(comps, "/") + "/"
}

// treeBreadcrumbs mirrors generate_breadcrumbs: a folder icon root link plus
// one crumb per path component.
func treeBreadcrumbs(p string) template.HTML {
	var b strings.Builder
	b.WriteString(`<li><a href="/tree"><i class="fa fa-folder" alt="folder icon"></i></a></li>`)
	parts := strings.Split(strings.Trim(p, "/"), "/")
	acc := ""
	for i, part := range parts {
		if part == "" {
			continue
		}
		if i > 0 {
			acc += "/"
		}
		acc += part
		b.WriteString(`<li><a href="/tree/` + template.HTMLEscapeString(urlPathEscape(acc)) + `">` + template.HTMLEscapeString(part) + `</a></li>`)
	}
	return template.HTML(b.String())
}

// urlPathEscape escapes a path segment the way tornado's url_escape does
// (slashes preserved).
func urlPathEscape(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '/' || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&0xf])
		}
	}
	return b.String()
}

// renderTreePage renders the real Notebook tree dashboard page.
func (j *JupyterServer) renderTreePage(w http.ResponseWriter, r *http.Request, notebookPath string) {
	data := jupyterPageData{
		PageTitle:    treePageTitle(notebookPath),
		NotebookPath: urlPathEscape(notebookPath),
		Breadcrumbs:  treeBreadcrumbs(notebookPath),
	}
	j.writeHTML(w, http.StatusOK, "jupytersite/tree.tmpl", data)
}

// renderTerminalPage renders the real Terminado terminal page.
func (j *JupyterServer) renderTerminalPage(w http.ResponseWriter, r *http.Request, name string) {
	data := jupyterPageData{
		WSURL:    template.URL(wsBaseURL(r)),
		TermName: name,
	}
	j.writeHTML(w, http.StatusOK, "jupytersite/terminal.tmpl", data)
}

// renderNotebookPage renders the real classic notebook editor page.
func (j *JupyterServer) renderNotebookPage(w http.ResponseWriter, r *http.Request, nbPath string) {
	name := path.Base(nbPath)
	if name == "." || name == "/" {
		name = "Untitled.ipynb"
	}
	data := jupyterPageData{
		NotebookName: name,
		NotebookPath: urlPathEscape(nbPath),
		WSURL:        template.URL(wsBaseURL(r)),
	}
	j.writeHTML(w, http.StatusOK, "jupytersite/notebook.tmpl", data)
}

// renderEditPage renders the real text-file editor page.
func (j *JupyterServer) renderEditPage(w http.ResponseWriter, _ *http.Request, filePath string) {
	name := path.Base(filePath)
	data := jupyterPageData{
		PageTitle: name + " (editing)",
		FilePath:  filePath,
	}
	j.writeHTML(w, http.StatusOK, "jupytersite/edit.tmpl", data)
}

// writeHTML renders a jupyter page template with notebook's default headers.
func (j *JupyterServer) writeHTML(w http.ResponseWriter, status int, tmpl string, data jupyterPageData) {
	w.Header().Set("Content-Type", "text/html; charset=UTF-8")
	w.WriteHeader(status)
	if err := jupyterTemplates.ExecuteTemplate(w, path.Base(tmpl), data); err != nil {
		j.Logger.Printf("[jupyter] template render %s: %v", tmpl, err)
	}
}
