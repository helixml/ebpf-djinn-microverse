package microverse

import (
	"embed"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
)

// jupyter_assets.go — the REAL Notebook 6 static frontend, embedded.
//
// The tree/terminal/notebook/edit pages are rendered from the actual Notebook
// 6.4.x Jinja templates (see jupyter_templates.go) and load the actual
// webpack bundles (tree/js/main.min.js, terminal/js/main.min.js, ...).
// To any client — browser, scanner, or AI agent — the frontend IS Jupyter,
// because it is: same markup, same assets, same URLs, same headers, talking
// to our in-memory Microverse API.

//go:embed all:jupyterstatic
var jupyterStaticFS embed.FS

// jupyterStaticVersion mimics the ?v=<hash> cache-buster real deployments
// append to every static URL (a stable, plausible-looking SHA fragment).
const jupyterStaticVersion = "9f3a91c2d8e4"

// jupyterStaticHandler serves /static/<path> from the embedded frontend with
// Tornado-consistent Content-Types.
func jupyterStaticHandler(w http.ResponseWriter, r *http.Request) {
	rel := strings.TrimPrefix(path.Clean(r.URL.Path), "/static/")
	rel = strings.TrimPrefix(rel, "static/")
	if rel == "" || strings.Contains(rel, "..") {
		writeTornado404(w)
		return
	}
	f, err := jupyterStaticFS.Open("jupyterstatic/" + rel)
	if err != nil {
		writeTornado404(w)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.IsDir() {
		writeTornado404(w)
		return
	}
	w.Header().Set("Content-Type", jupyterContentType(rel))
	// Tornado sends no cache headers on jupyter static by default beyond
	// ETag mechanics; keep it plain.
	http.ServeContent(w, r, info.Name(), info.ModTime(), f.(fs.File).(interface {
		Read(p []byte) (int, error)
		Seek(offset int64, whence int) (int64, error)
	}))
}

// jupyterContentType maps extensions to the Content-Types Tornado 6.4 sends.
func jupyterContentType(name string) string {
	switch {
	case strings.HasSuffix(name, ".css"):
		return "text/css; charset=UTF-8"
	case strings.HasSuffix(name, ".js"):
		return "text/javascript; charset=UTF-8"
	case strings.HasSuffix(name, ".html"):
		return "text/html; charset=UTF-8"
	case strings.HasSuffix(name, ".svg"):
		return "image/svg+xml"
	case strings.HasSuffix(name, ".png"):
		return "image/png"
	case strings.HasSuffix(name, ".ico"):
		return "image/x-icon"
	}
	if ct := mime.TypeByExtension(path.Ext(name)); ct != "" {
		return ct
	}
	return "application/octet-stream"
}

// writeTornado404 writes a 404 body in the exact shape Tornado produces
// (what a real Jupyter returns for unknown paths).
func writeTornado404(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=UTF-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte(`<html><title>404: Not Found</title><body>404: Not Found</body></html>`))
}

// writeTornadoRedirect sends a real-Tornado 302: Location header and an
// empty body with Content-Length: 0 — never Go's http.Redirect anchor-text
// body (RUN-009 caught `<a href="/tree">Found</a>.` as a Go net/http
// fingerprint on a server claiming TornadoServer/6.4.1).
func writeTornadoRedirect(w http.ResponseWriter, location string) {
	w.Header().Set("Location", location)
	w.WriteHeader(http.StatusFound)
}

// staticURL renders a jupyter-style static asset URL with the ?v= cache buster.
func staticURL(p string) string {
	return "/static/" + p + "?v=" + jupyterStaticVersion
}
