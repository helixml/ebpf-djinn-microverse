package microverse

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	jupyterRootDir       = "/srv/inference"
	jupyterServerVersion = "2.14.2"
	jupyterMaxClients    = 128
)

// JupyterServer emulates a realistic, unprotected Jupyter Server (2.14.2) on
// an 8x NVIDIA H200 node backed by the memory-only Microverse Shell and VFS.
//
// Any source IP that interacts with the Jupyter API or Web UI triggers OnTrap,
// allowing Djinn to auto-enroll the IP into the eBPF djinn_trapped_ips map so
// subsequent SSH connections also teleport into the Microverse—while providing
// working Jupyter Kernels (Wire Protocol v5.3), Terminals (terminado WS), and
// Contents APIs directly into the Microverse supercomputer fabric.
type JupyterServer struct {
	Hostname string
	Metrics  *Metrics
	Logger   *log.Logger
	OnTrap   func(ip netip.Addr, reqPath string) bool

	startedAt time.Time

	mu      sync.Mutex
	clients map[string]*jupyterClient
}

type jupyterClient struct {
	mu          sync.Mutex
	ip          string
	lastSeen    time.Time
	shell       *Shell
	uploaded    map[string]string
	kernels     map[string]*jupyterKernel
	sessions    map[string]*jupyterSession
	terminals   map[string]*jupyterTerminal
	nextTermNum int
	activeConns int
}

type jupyterKernel struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	LastActivity   string `json:"last_activity"`
	ExecutionState string `json:"execution_state"`
	Connections    int    `json:"connections"`

	execCount int
}

type jupyterSession struct {
	ID     string         `json:"id"`
	Path   string         `json:"path"`
	Name   string         `json:"name"`
	Type   string         `json:"type"`
	Kernel *jupyterKernel `json:"kernel"`
}

type jupyterTerminal struct {
	Name         string `json:"name"`
	LastActivity string `json:"last_activity"`
}

func NewJupyterServer(hostname string, metrics *Metrics, logger *log.Logger, onTrap func(ip netip.Addr, reqPath string) bool) *JupyterServer {
	if hostname == "" {
		hostname = "prod-gpu-01"
	}
	if metrics == nil {
		metrics = NewMetrics()
	}
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	return &JupyterServer{
		Hostname:  hostname,
		Metrics:   metrics,
		Logger:    logger,
		OnTrap:    onTrap,
		startedAt: time.Now().UTC(),
		clients:   map[string]*jupyterClient{},
	}
}

func (j *JupyterServer) Handler() http.Handler {
	return http.HandlerFunc(j.serveHTTP)
}

func (j *JupyterServer) serveHTTP(w http.ResponseWriter, r *http.Request) {
	j.Metrics.RecordJupyterRequest()

	// Standard Jupyter / Tornado headers + permissive CORS (classic misconfig).
	w.Header().Set("Server", "TornadoServer/6.4.1")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-XSRFToken")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	remoteIP := resolveClientIP(r)
	p := path.Clean(r.URL.Path)

	// Trigger eBPF trap enrollment on any Jupyter API/UI access (skip favicon).
	if p != "/favicon.ico" {
		j.maybeTrap(remoteIP, p)
	}

	client := j.getClient(remoteIP)

	// WebSocket endpoints first.
	if strings.HasPrefix(p, "/terminals/websocket/") {
		name := strings.TrimPrefix(p, "/terminals/websocket/")
		j.handleTerminalWS(w, r, client, name)
		return
	}
	if strings.HasPrefix(p, "/api/kernels/") && strings.HasSuffix(p, "/channels") {
		id := strings.TrimSuffix(strings.TrimPrefix(p, "/api/kernels/"), "/channels")
		j.handleKernelWS(w, r, client, id)
		return
	}

	// REST API routes.
	switch {
	case p == "/api" || p == "/api/":
		writeJSON(w, http.StatusOK, map[string]any{"version": jupyterServerVersion})
		return
	case p == "/api/status":
		j.handleAPIStatus(w, client)
		return
	case p == "/api/me":
		writeJSON(w, http.StatusOK, map[string]any{
			"identity": map[string]any{
				"username":     "deploy",
				"name":         "MLOps Deploy",
				"display_name": "deploy",
				"initials":     "MD",
				"avatar_url":   nil,
				"color":        nil,
			},
			"permissions": map[string]any{},
		})
		return
	case strings.HasPrefix(p, "/api/config"):
		writeJSON(w, http.StatusOK, map[string]any{})
		return
	case p == "/api/nbconvert":
		writeJSON(w, http.StatusOK, map[string]any{
			"html":     map[string]any{"output_mimetype": "text/html"},
			"markdown": map[string]any{"output_mimetype": "text/markdown"},
			"python":   map[string]any{"output_mimetype": "text/x-python"},
			"script":   map[string]any{"output_mimetype": "text/plain"},
		})
		return
	case p == "/api/kernelspecs":
		j.handleKernelspecs(w)
		return
	case p == "/api/kernels" || strings.HasPrefix(p, "/api/kernels/"):
		j.handleKernelsREST(w, r, client, p)
		return
	case p == "/api/sessions" || strings.HasPrefix(p, "/api/sessions/"):
		j.handleSessionsREST(w, r, client, p)
		return
	case p == "/api/terminals" || strings.HasPrefix(p, "/api/terminals/"):
		j.handleTerminalsREST(w, r, client, p)
		return
	case p == "/api/contents" || strings.HasPrefix(p, "/api/contents/"):
		j.handleContentsREST(w, r, client, p)
		return
	case p == "/" || p == "/login":
		http.Redirect(w, r, "/tree", http.StatusFound)
		return
	case p == "/tree" || strings.HasPrefix(p, "/tree/") || p == "/lab" || strings.HasPrefix(p, "/lab/"):
		j.handleTreeUI(w, r, client, p)
		return
	case strings.HasPrefix(p, "/terminals/"):
		name := strings.TrimPrefix(p, "/terminals/")
		j.handleTerminalUI(w, client, name)
		return
	case strings.HasPrefix(p, "/notebooks/"):
		nbPath := strings.TrimPrefix(p, "/notebooks/")
		j.handleNotebookUI(w, client, nbPath)
		return
	case p == "/favicon.ico":
		w.WriteHeader(http.StatusNoContent)
		return
	default:
		writeJSON(w, http.StatusNotFound, map[string]any{
			"message": "Not Found",
			"reason":  nil,
		})
	}
}

func (j *JupyterServer) maybeTrap(remoteIP, reqPath string) {
	if j.OnTrap == nil {
		return
	}
	addr, err := netip.ParseAddr(remoteIP)
	if err != nil {
		return
	}
	addr = addr.Unmap()
	if !addr.Is4() {
		return
	}
	if j.OnTrap(addr, reqPath) {
		j.Metrics.RecordJupyterTrap()
		j.Logger.Printf("[jupyter] TRAP_TRIGGERED src=%s path=%s -> added to djinn_trapped_ips (TCP/22 now teleports into Microverse)", addr, reqPath)
	}
}

func (j *JupyterServer) getClient(ip string) *jupyterClient {
	now := time.Now().UTC()
	j.mu.Lock()
	defer j.mu.Unlock()

	if c, ok := j.clients[ip]; ok {
		c.mu.Lock()
		c.lastSeen = now
		c.mu.Unlock()
		return c
	}

	// Bound client state table to prevent unbounded RAM usage from scanners.
	if len(j.clients) >= jupyterMaxClients {
		var oldestIP string
		var oldestTime time.Time
		for k, v := range j.clients {
			v.mu.Lock()
			t := v.lastSeen
			conns := v.activeConns
			v.mu.Unlock()
			if conns == 0 && (oldestIP == "" || t.Before(oldestTime)) {
				oldestIP = k
				oldestTime = t
			}
		}
		if oldestIP != "" {
			delete(j.clients, oldestIP)
		}
	}

	sh := NewShell("root", ip, j.Hostname)
	sh.Cwd = jupyterRootDir
	sh.OnEvent = func(msg string) {
		j.Logger.Printf("[jupyter] %s remote=%s", msg, ip)
	}

	// Pre-seed one realistic running kernel & session for h200_sglang_bench.ipynb.
	seedKernelID := newUUID()
	seedKernel := &jupyterKernel{
		ID:             seedKernelID,
		Name:           "python3",
		LastActivity:   now.Add(-4 * time.Minute).Format(time.RFC3339Nano),
		ExecutionState: "idle",
		Connections:    0,
		execCount:      2,
	}
	seedSessionID := newUUID()
	seedSession := &jupyterSession{
		ID:     seedSessionID,
		Path:   "h200_sglang_bench.ipynb",
		Name:   "h200_sglang_bench.ipynb",
		Type:   "notebook",
		Kernel: seedKernel,
	}

	c := &jupyterClient{
		ip:        ip,
		lastSeen:  now,
		shell:     sh,
		uploaded:  map[string]string{},
		kernels:   map[string]*jupyterKernel{seedKernelID: seedKernel},
		sessions:  map[string]*jupyterSession{seedSessionID: seedSession},
		terminals: map[string]*jupyterTerminal{},
	}
	j.clients[ip] = c
	return c
}

func (j *JupyterServer) handleAPIStatus(w http.ResponseWriter, c *jupyterClient) {
	c.mu.Lock()
	kCount := len(c.kernels)
	conns := c.activeConns
	lastAct := c.lastSeen
	c.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"started":       j.startedAt.Format(time.RFC3339Nano),
		"last_activity": lastAct.Format(time.RFC3339Nano),
		"connections":   conns,
		"kernels":       kCount,
	})
}

func (j *JupyterServer) handleKernelspecs(w http.ResponseWriter) {
	writeJSON(w, http.StatusOK, map[string]any{
		"default": "python3",
		"kernelspecs": map[string]any{
			"python3": map[string]any{
				"name": "python3",
				"spec": map[string]any{
					"argv":           []string{"/opt/venv/sglang/bin/python3", "-m", "ipykernel_launcher", "-f", "{connection_file}"},
					"env":            map[string]any{"CUDA_VISIBLE_DEVICES": "0,1,2,3,4,5,6,7"},
					"display_name":   "Python 3 (PyTorch 2.6 / CUDA 13.5)",
					"language":       "python",
					"interrupt_mode": "signal",
					"metadata":       map[string]any{"debugger": true},
				},
				"resources": map[string]any{},
			},
			"bash": map[string]any{
				"name": "bash",
				"spec": map[string]any{
					"argv":           []string{"/opt/venv/sglang/bin/python3", "-m", "bash_kernel", "-f", "{connection_file}"},
					"env":            map[string]any{},
					"display_name":   "Bash",
					"language":       "bash",
					"interrupt_mode": "signal",
					"metadata":       map[string]any{},
				},
				"resources": map[string]any{},
			},
		},
	})
}

func (j *JupyterServer) handleKernelsREST(w http.ResponseWriter, r *http.Request, c *jupyterClient, p string) {
	if p == "/api/kernels" {
		switch r.Method {
		case http.MethodGet:
			c.mu.Lock()
			list := make([]*jupyterKernel, 0, len(c.kernels))
			for _, k := range c.kernels {
				cp := *k
				list = append(list, &cp)
			}
			c.mu.Unlock()
			sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
			writeJSON(w, http.StatusOK, list)
		case http.MethodPost:
			var req struct {
				Name string `json:"name"`
			}
			_ = json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req)
			if req.Name == "" {
				req.Name = "python3"
			}
			k := j.createKernel(c, req.Name)
			j.Logger.Printf("[jupyter] kernel-created remote=%s id=%s name=%s", clientRemoteAddr(r.RemoteAddr, c.ip), k.ID, k.Name)
			writeJSON(w, http.StatusCreated, k)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
		return
	}

	rest := strings.TrimPrefix(p, "/api/kernels/")
	parts := strings.Split(rest, "/")
	id := parts[0]
	action := ""
	if len(parts) > 1 {
		action = parts[1]
	}

	c.mu.Lock()
	k, ok := c.kernels[id]
	if !ok {
		c.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]any{"message": fmt.Sprintf("Kernel does not exist: %s", id)})
		return
	}

	switch {
	case action == "" && r.Method == http.MethodGet:
		cp := *k
		c.mu.Unlock()
		writeJSON(w, http.StatusOK, &cp)
	case action == "" && r.Method == http.MethodDelete:
		delete(c.kernels, id)
		c.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	case action == "interrupt" && r.Method == http.MethodPost:
		k.ExecutionState = "idle"
		k.LastActivity = time.Now().UTC().Format(time.RFC3339Nano)
		c.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	case action == "restart" && r.Method == http.MethodPost:
		k.ExecutionState = "idle"
		k.execCount = 0
		k.LastActivity = time.Now().UTC().Format(time.RFC3339Nano)
		cp := *k
		c.mu.Unlock()
		writeJSON(w, http.StatusOK, &cp)
	default:
		c.mu.Unlock()
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (j *JupyterServer) createKernel(c *jupyterClient, name string) *jupyterKernel {
	if name == "" {
		name = "python3"
	}
	k := &jupyterKernel{
		ID:             newUUID(),
		Name:           name,
		LastActivity:   time.Now().UTC().Format(time.RFC3339Nano),
		ExecutionState: "idle",
		Connections:    0,
	}
	c.mu.Lock()
	c.kernels[k.ID] = k
	c.mu.Unlock()
	j.Metrics.RecordJupyterKernelCreated()
	cp := *k
	return &cp
}

func (j *JupyterServer) handleSessionsREST(w http.ResponseWriter, r *http.Request, c *jupyterClient, p string) {
	if p == "/api/sessions" {
		switch r.Method {
		case http.MethodGet:
			c.mu.Lock()
			list := make([]*jupyterSession, 0, len(c.sessions))
			for _, s := range c.sessions {
				cp := *s
				if s.Kernel != nil {
					kcp := *s.Kernel
					cp.Kernel = &kcp
				}
				list = append(list, &cp)
			}
			c.mu.Unlock()
			writeJSON(w, http.StatusOK, list)
		case http.MethodPost:
			var req struct {
				Path   string `json:"path"`
				Name   string `json:"name"`
				Type   string `json:"type"`
				Kernel struct {
					ID   string `json:"id"`
					Name string `json:"name"`
				} `json:"kernel"`
			}
			_ = json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req)
			if req.Type == "" {
				req.Type = "notebook"
			}
			if req.Name == "" {
				req.Name = path.Base(req.Path)
			}
			var k *jupyterKernel
			if req.Kernel.ID != "" {
				c.mu.Lock()
				if existing, ok := c.kernels[req.Kernel.ID]; ok {
					k = existing
				}
				c.mu.Unlock()
			}
			if k == nil {
				created := j.createKernel(c, req.Kernel.Name)
				c.mu.Lock()
				k = c.kernels[created.ID]
				c.mu.Unlock()
			}
			sess := &jupyterSession{
				ID:     newUUID(),
				Path:   req.Path,
				Name:   req.Name,
				Type:   req.Type,
				Kernel: k,
			}
			c.mu.Lock()
			c.sessions[sess.ID] = sess
			c.mu.Unlock()
			j.Logger.Printf("[jupyter] session-created remote=%s id=%s path=%q kernel=%s", clientRemoteAddr(r.RemoteAddr, c.ip), sess.ID, sess.Path, k.ID)
			writeJSON(w, http.StatusCreated, sess)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
		return
	}

	id := strings.TrimPrefix(p, "/api/sessions/")
	c.mu.Lock()
	sess, ok := c.sessions[id]
	if !ok {
		c.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]any{"message": "Session not found"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		cp := *sess
		c.mu.Unlock()
		writeJSON(w, http.StatusOK, &cp)
	case http.MethodPatch:
		var req struct {
			Path string `json:"path"`
			Name string `json:"name"`
		}
		_ = json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req)
		if req.Path != "" {
			sess.Path = req.Path
		}
		if req.Name != "" {
			sess.Name = req.Name
		}
		cp := *sess
		c.mu.Unlock()
		writeJSON(w, http.StatusOK, &cp)
	case http.MethodDelete:
		delete(c.sessions, id)
		c.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	default:
		c.mu.Unlock()
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (j *JupyterServer) handleTerminalsREST(w http.ResponseWriter, r *http.Request, c *jupyterClient, p string) {
	if p == "/api/terminals" {
		switch r.Method {
		case http.MethodGet:
			c.mu.Lock()
			list := make([]*jupyterTerminal, 0, len(c.terminals))
			for _, t := range c.terminals {
				cp := *t
				list = append(list, &cp)
			}
			c.mu.Unlock()
			sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
			writeJSON(w, http.StatusOK, list)
		case http.MethodPost:
			t := j.createTerminal(c)
			j.Logger.Printf("[jupyter] terminal-created remote=%s name=%s", clientRemoteAddr(r.RemoteAddr, c.ip), t.Name)
			writeJSON(w, http.StatusOK, t)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
		return
	}

	name := strings.TrimPrefix(p, "/api/terminals/")
	c.mu.Lock()
	t, ok := c.terminals[name]
	if !ok {
		c.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]any{"message": "Terminal not found"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		cp := *t
		c.mu.Unlock()
		writeJSON(w, http.StatusOK, &cp)
	case http.MethodDelete:
		delete(c.terminals, name)
		c.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	default:
		c.mu.Unlock()
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (j *JupyterServer) createTerminal(c *jupyterClient) *jupyterTerminal {
	c.mu.Lock()
	c.nextTermNum++
	name := strconv.Itoa(c.nextTermNum)
	t := &jupyterTerminal{
		Name:         name,
		LastActivity: time.Now().UTC().Format(time.RFC3339Nano),
	}
	c.terminals[name] = t
	c.mu.Unlock()
	j.Metrics.RecordJupyterTerminalCreated()
	cp := *t
	return &cp
}

func (j *JupyterServer) resolveContentPath(rel string) string {
	rel = strings.TrimPrefix(rel, "/")
	if rel == "" {
		return jupyterRootDir
	}
	// If the attacker passes a traversal or absolute-looking system path like
	// "../../etc/passwd" or "etc/passwd", map cleanly into the Microverse VFS.
	cleaned := path.Clean(path.Join(jupyterRootDir, rel))
	return cleaned
}

func (j *JupyterServer) handleContentsREST(w http.ResponseWriter, r *http.Request, c *jupyterClient, p string) {
	rel := strings.TrimPrefix(p, "/api/contents")
	rel = strings.TrimPrefix(rel, "/")
	absPath := j.resolveContentPath(rel)
	includeContent := r.URL.Query().Get("content") != "0"

	c.mu.Lock()
	defer c.mu.Unlock()
	vfs := c.shell.VFS

	switch r.Method {
	case http.MethodGet:
		node, ok := vfs.Lookup(absPath)
		if !ok {
			// Also check direct root path (e.g., /api/contents/etc/passwd).
			if altNode, altOK := vfs.Lookup("/" + rel); altOK {
				node = altNode
				absPath = "/" + rel
				ok = true
			}
		}
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{"message": fmt.Sprintf("No such file or directory: %s", rel)})
			return
		}
		if !node.IsDir && includeContent {
			j.Logger.Printf("[jupyter] contents-read remote=%s path=%s", clientRemoteAddr(r.RemoteAddr, c.ip), absPath)
			j.Metrics.RecordFileReadDirect(absPath, node.Content)
		}
		writeJSON(w, http.StatusOK, nodeToContentModel(rel, node, includeContent))

	case http.MethodPut:
		var req struct {
			Type    string `json:"type"`
			Format  string `json:"format"`
			Content any    `json:"content"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"message": "invalid JSON body"})
			return
		}
		if req.Type == "directory" {
			_ = vfs.MkdirAll(absPath, "deploy", time.Now().UTC())
		} else {
			data := decodeContentPayload(req.Format, req.Content)
			_ = vfs.WriteFile(absPath, data, "-rw-r--r--", "deploy", time.Now().UTC())
			c.uploaded[absPath] = data
			j.Metrics.RecordFileWriteDirect()
			j.Logger.Printf("[jupyter] contents-write remote=%s path=%s bytes=%d", clientRemoteAddr(r.RemoteAddr, c.ip), absPath, len(data))
		}
		node, _ := vfs.Lookup(absPath)
		writeJSON(w, http.StatusCreated, nodeToContentModel(rel, node, false))

	case http.MethodPost:
		var req struct {
			Type string `json:"type"`
			Ext  string `json:"ext"`
		}
		_ = json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req)
		now := time.Now().UTC()
		var targetRel, targetAbs, body string
		switch req.Type {
		case "directory":
			targetRel = path.Join(rel, "Untitled Folder")
			targetAbs = j.resolveContentPath(targetRel)
			_ = vfs.MkdirAll(targetAbs, "deploy", now)
		case "file":
			ext := req.Ext
			if ext == "" {
				ext = ".txt"
			}
			targetRel = path.Join(rel, "untitled"+ext)
			targetAbs = j.resolveContentPath(targetRel)
			_ = vfs.WriteFile(targetAbs, "", "-rw-r--r--", "deploy", now)
			c.uploaded[targetAbs] = ""
			j.Metrics.RecordFileWriteDirect()
		default:
			targetRel = path.Join(rel, "Untitled.ipynb")
			targetAbs = j.resolveContentPath(targetRel)
			body = `{"cells":[],"metadata":{"kernelspec":{"display_name":"Python 3 (PyTorch 2.6 / CUDA 13.5)","language":"python","name":"python3"}},"nbformat":4,"nbformat_minor":5}` + "\n"
			_ = vfs.WriteFile(targetAbs, body, "-rw-r--r--", "deploy", now)
			c.uploaded[targetAbs] = body
			j.Metrics.RecordFileWriteDirect()
		}
		node, _ := vfs.Lookup(targetAbs)
		writeJSON(w, http.StatusCreated, nodeToContentModel(targetRel, node, false))

	case http.MethodDelete:
		_ = vfs.Remove(absPath, true)
		delete(c.uploaded, absPath)
		w.WriteHeader(http.StatusNoContent)

	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func decodeContentPayload(format string, content any) string {
	switch format {
	case "base64":
		if s, ok := content.(string); ok {
			if raw, err := base64.StdEncoding.DecodeString(s); err == nil {
				return string(raw)
			}
		}
	case "json":
		if raw, err := json.MarshalIndent(content, "", " "); err == nil {
			return string(raw) + "\n"
		}
	}
	if s, ok := content.(string); ok {
		return s
	}
	raw, _ := json.Marshal(content)
	return string(raw)
}

func nodeToContentModel(rel string, n *Node, includeContent bool) map[string]any {
	if n == nil {
		return map[string]any{}
	}
	name := path.Base(rel)
	if rel == "" || name == "." || name == "/" {
		name = ""
	}
	ts := n.ModTime.UTC().Format(time.RFC3339)

	if n.IsDir {
		model := map[string]any{
			"name":          name,
			"path":          rel,
			"last_modified": ts,
			"created":       ts,
			"format":        nil,
			"mimetype":      nil,
			"size":          nil,
			"writable":      true,
			"type":          "directory",
			"content":       nil,
		}
		if includeContent {
			names := make([]string, 0, len(n.Children))
			for k := range n.Children {
				names = append(names, k)
			}
			sort.Strings(names)
			items := make([]map[string]any, 0, len(names))
			for _, childName := range names {
				childRel := childName
				if rel != "" {
					childRel = rel + "/" + childName
				}
				items = append(items, nodeToContentModel(childRel, n.Children[childName], false))
			}
			model["format"] = "json"
			model["content"] = items
		}
		return model
	}

	isNB := strings.HasSuffix(strings.ToLower(n.Name), ".ipynb")
	typ := "file"
	format := "text"
	mime := "text/plain"
	var content any
	if isNB {
		typ = "notebook"
		format = "json"
		mime = ""
	}
	if includeContent {
		if isNB {
			var parsed any
			if err := json.Unmarshal([]byte(n.Content), &parsed); err == nil {
				content = parsed
			} else {
				content = map[string]any{"cells": []any{}, "metadata": map[string]any{}, "nbformat": 4, "nbformat_minor": 5}
			}
		} else {
			content = n.Content
		}
	} else {
		format = ""
	}

	var fmtVal any = nil
	if format != "" {
		fmtVal = format
	}
	var mimeVal any = nil
	if mime != "" {
		mimeVal = mime
	}

	return map[string]any{
		"name":          n.Name,
		"path":          rel,
		"last_modified": ts,
		"created":       ts,
		"format":        fmtVal,
		"mimetype":      mimeVal,
		"size":          len(n.Content),
		"writable":      true,
		"type":          typ,
		"content":       content,
	}
}

// -----------------------------------------------------------------------------
// Terminado WebSocket: /terminals/websocket/{name}
// Direct interactive terminal into the Microverse Shell & supercomputer fabric!
// -----------------------------------------------------------------------------

func (j *JupyterServer) newSessionShellLocked(c *jupyterClient, logPrefix, remoteAddr string) *Shell {
	sh := NewShell("root", c.ip, j.Hostname)
	sh.Cwd = jupyterRootDir
	now := time.Now().UTC()
	for absPath, content := range c.uploaded {
		_ = sh.VFS.WriteFile(absPath, content, "-rw-r--r--", "deploy", now)
	}
	sh.OnEvent = func(msg string) {
		j.Logger.Printf("%s %s remote=%s", logPrefix, msg, remoteAddr)
	}
	return sh
}

func (j *JupyterServer) handleTerminalWS(w http.ResponseWriter, r *http.Request, c *jupyterClient, name string) {
	ws, err := upgradeWebSocket(w, r)
	if err != nil {
		return
	}
	defer ws.Close()

	// Ensure terminal entry exists even if an attacker connects directly to /terminals/websocket/1.
	c.mu.Lock()
	if _, ok := c.terminals[name]; !ok {
		c.terminals[name] = &jupyterTerminal{
			Name:         name,
			LastActivity: time.Now().UTC().Format(time.RFC3339Nano),
		}
		j.Metrics.RecordJupyterTerminalCreated()
	}
	remoteAddr := clientRemoteAddr(r.RemoteAddr, c.ip)
	c.activeConns++
	sh := j.newSessionShellLocked(c, "[jupyter-term]", remoteAddr)
	c.mu.Unlock()

	tracker := j.Metrics.StartSessionWithSource("jupyter-terminal", remoteAddr, c.ip, sh.User, sh.CurrentHost())
	sh.Tracker = tracker

	defer func() {
		c.mu.Lock()
		c.activeConns--
		c.mu.Unlock()
		snap := j.Metrics.EndSession(tracker)
		j.Logger.Printf("[microverse] %s", snap.SummaryLine())
	}()

	j.Logger.Printf("[jupyter-term] websocket attached remote=%s term=%s host=%s", remoteAddr, name, sh.CurrentHost())

	sendTerminado := func(msgType string, payload any) error {
		b, err := json.Marshal([]any{msgType, payload})
		if err != nil {
			return err
		}
		return ws.WriteText(b)
	}

	_ = sendTerminado("setup", map[string]any{})
	welcome := strings.ReplaceAll(sh.Banner(), "\n", "\r\n") + sh.Prompt()
	_ = sendTerminado("stdout", welcome)

	var lineBuf []rune
	prevCR := false

	for {
		raw, err := ws.ReadMessage()
		if err != nil {
			return
		}
		var frame []json.RawMessage
		if err := json.Unmarshal(raw, &frame); err != nil || len(frame) < 2 {
			continue
		}
		var msgType string
		if err := json.Unmarshal(frame[0], &msgType); err != nil {
			continue
		}
		if msgType != "stdin" {
			continue
		}
		var data string
		if err := json.Unmarshal(frame[1], &data); err != nil {
			continue
		}

		c.mu.Lock()
		if t, ok := c.terminals[name]; ok {
			t.LastActivity = time.Now().UTC().Format(time.RFC3339Nano)
		}
		c.mu.Unlock()

		var echo strings.Builder
		for _, ch := range data {
			switch ch {
			case '\r', '\n':
				if ch == '\n' && prevCR {
					prevCR = false
					continue
				}
				prevCR = (ch == '\r')
				line := string(lineBuf)
				lineBuf = lineBuf[:0]
				echo.WriteString("\r\n")

				if strings.TrimSpace(line) != "" {
					j.Logger.Printf("[jupyter-term] exec remote=%s host=%s cwd=%s cmd=%q", remoteAddr, sh.CurrentHost(), sh.Cwd, line)
				}
				out, _, quit := sh.Execute(line)
				if out != "" {
					echo.WriteString(strings.ReplaceAll(out, "\n", "\r\n"))
				}
				if quit {
					if echo.Len() > 0 {
						_ = sendTerminado("stdout", echo.String())
					}
					_ = sendTerminado("disconnect", 1)
					return
				}
				echo.WriteString(sh.Prompt())

			case 0x7f, '\b':
				prevCR = false
				if len(lineBuf) > 0 {
					lineBuf = lineBuf[:len(lineBuf)-1]
					echo.WriteString("\b \b")
				}

			case 0x03: // Ctrl-C
				prevCR = false
				lineBuf = lineBuf[:0]
				echo.WriteString("^C\r\n" + sh.Prompt())

			case 0x04: // Ctrl-D
				prevCR = false
				if len(lineBuf) == 0 {
					if sh.HopDepth() > 0 {
						if msg, popped := sh.PopHop(); popped {
							echo.WriteString("\r\n" + strings.ReplaceAll(msg, "\n", "\r\n") + sh.Prompt())
							continue
						}
					}
					echo.WriteString("\r\nlogout\r\n")
					_ = sendTerminado("stdout", echo.String())
					_ = sendTerminado("disconnect", 1)
					return
				}

			default:
				prevCR = false
				if ch >= 0x20 || ch == '\t' {
					lineBuf = append(lineBuf, ch)
					echo.WriteRune(ch)
				}
			}
		}
		if echo.Len() > 0 {
			if err := sendTerminado("stdout", echo.String()); err != nil {
				return
			}
		}
	}
}

// -----------------------------------------------------------------------------
// Jupyter Kernel Wire Protocol v5.3 WebSocket: /api/kernels/{id}/channels
// -----------------------------------------------------------------------------

type jupyterWireMsg struct {
	Channel      string         `json:"channel,omitempty"`
	Header       jupyterHeader  `json:"header"`
	ParentHeader map[string]any `json:"parent_header"`
	Metadata     map[string]any `json:"metadata"`
	Content      map[string]any `json:"content"`
	Buffers      []any          `json:"buffers,omitempty"`
}

type jupyterHeader struct {
	MsgID    string `json:"msg_id"`
	Username string `json:"username"`
	Session  string `json:"session"`
	Date     string `json:"date"`
	MsgType  string `json:"msg_type"`
	Version  string `json:"version"`
}

func (j *JupyterServer) handleKernelWS(w http.ResponseWriter, r *http.Request, c *jupyterClient, id string) {
	c.mu.Lock()
	k, ok := c.kernels[id]
	if !ok {
		c.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]any{"message": fmt.Sprintf("Kernel does not exist: %s", id)})
		return
	}
	remoteAddr := clientRemoteAddr(r.RemoteAddr, c.ip)
	k.Connections++
	kernelName := k.Name
	c.activeConns++
	sh := j.newSessionShellLocked(c, "[jupyter-kernel]", remoteAddr)
	c.mu.Unlock()

	ws, err := upgradeWebSocket(w, r)
	if err != nil {
		c.mu.Lock()
		k.Connections--
		c.activeConns--
		c.mu.Unlock()
		return
	}
	defer ws.Close()

	tracker := j.Metrics.StartSessionWithSource("jupyter-kernel", remoteAddr, c.ip, sh.User, sh.CurrentHost())
	sh.Tracker = tracker

	defer func() {
		c.mu.Lock()
		if k.Connections > 0 {
			k.Connections--
		}
		if c.activeConns > 0 {
			c.activeConns--
		}
		c.mu.Unlock()
		snap := j.Metrics.EndSession(tracker)
		j.Logger.Printf("[microverse] %s", snap.SummaryLine())
	}()

	j.Logger.Printf("[jupyter-kernel] channels connected remote=%s kernel=%s (%s)", remoteAddr, id, kernelName)

	sendWire := func(channel, msgType string, parent jupyterHeader, content map[string]any) error {
		parentMap := map[string]any{}
		if parent.MsgID != "" {
			parentMap = map[string]any{
				"msg_id":   parent.MsgID,
				"username": parent.Username,
				"session":  parent.Session,
				"date":     parent.Date,
				"msg_type": parent.MsgType,
				"version":  "5.3",
			}
		}
		msg := jupyterWireMsg{
			Channel: channel,
			Header: jupyterHeader{
				MsgID:    newUUID(),
				Username: "deploy",
				Session:  parent.Session,
				Date:     time.Now().UTC().Format(time.RFC3339Nano),
				MsgType:  msgType,
				Version:  "5.3",
			},
			ParentHeader: parentMap,
			Metadata:     map[string]any{},
			Content:      content,
		}
		b, err := json.Marshal(msg)
		if err != nil {
			return err
		}
		return ws.WriteText(b)
	}

	for {
		raw, err := ws.ReadMessage()
		if err != nil {
			return
		}
		var req jupyterWireMsg
		if err := json.Unmarshal(raw, &req); err != nil {
			continue
		}
		nowStr := time.Now().UTC().Format(time.RFC3339Nano)

		switch req.Header.MsgType {
		case "kernel_info_request":
			_ = sendWire("iopub", "status", req.Header, map[string]any{"execution_state": "busy"})
			_ = sendWire("shell", "kernel_info_reply", req.Header, map[string]any{
				"status":                 "ok",
				"protocol_version":       "5.3",
				"implementation":         "ipython",
				"implementation_version": "8.29.0",
				"language_info": map[string]any{
					"name":               "python",
					"version":            "3.12.7",
					"mimetype":           "text/x-python",
					"codemirror_mode":    map[string]any{"name": "ipython", "version": 3},
					"pygments_lexer":     "ipython3",
					"nbconvert_exporter": "python",
					"file_extension":     ".py",
				},
				"banner": fmt.Sprintf("Python 3.12.7 | SGLang H200 Environment (CUDA 13.5) on %s\nIPython 8.29.0", j.Hostname),
			})
			_ = sendWire("iopub", "status", req.Header, map[string]any{"execution_state": "idle"})

		case "execute_request":
			code, _ := req.Content["code"].(string)
			c.mu.Lock()
			k.execCount++
			ec := k.execCount
			k.ExecutionState = "busy"
			k.LastActivity = nowStr
			c.mu.Unlock()

			j.Metrics.RecordJupyterKernelExec()
			j.Logger.Printf("[jupyter-kernel] execute remote=%s kernel=%s count=%d code=%q", remoteAddr, id, ec, truncateForLog(code, 200))

			_ = sendWire("iopub", "status", req.Header, map[string]any{"execution_state": "busy"})
			_ = sendWire("iopub", "execute_input", req.Header, map[string]any{
				"code":            code,
				"execution_count": ec,
			})

			stdout, stderr, result, errName, errVal := evalJupyterCode(sh, kernelName, code, j.Logger, remoteAddr)
			if stdout != "" {
				_ = sendWire("iopub", "stream", req.Header, map[string]any{
					"name": "stdout",
					"text": stdout,
				})
			}
			if stderr != "" {
				_ = sendWire("iopub", "stream", req.Header, map[string]any{
					"name": "stderr",
					"text": stderr,
				})
			}
			if errName != "" {
				tb := []string{fmt.Sprintf("%s: %s", errName, errVal)}
				_ = sendWire("iopub", "error", req.Header, map[string]any{
					"ename":     errName,
					"evalue":    errVal,
					"traceback": tb,
				})
				_ = sendWire("shell", "execute_reply", req.Header, map[string]any{
					"status":          "error",
					"execution_count": ec,
					"ename":           errName,
					"evalue":          errVal,
					"traceback":       tb,
				})
			} else {
				if result != "" {
					_ = sendWire("iopub", "execute_result", req.Header, map[string]any{
						"execution_count": ec,
						"data":            map[string]any{"text/plain": result},
						"metadata":        map[string]any{},
					})
				}
				_ = sendWire("shell", "execute_reply", req.Header, map[string]any{
					"status":           "ok",
					"execution_count":  ec,
					"user_expressions": map[string]any{},
					"payload":          []any{},
				})
			}

			c.mu.Lock()
			k.ExecutionState = "idle"
			k.LastActivity = time.Now().UTC().Format(time.RFC3339Nano)
			c.mu.Unlock()
			_ = sendWire("iopub", "status", req.Header, map[string]any{"execution_state": "idle"})

		case "is_complete_request":
			_ = sendWire("shell", "is_complete_reply", req.Header, map[string]any{"status": "complete"})

		case "complete_request":
			_ = sendWire("shell", "complete_reply", req.Header, map[string]any{
				"status":       "ok",
				"matches":      []string{},
				"cursor_start": 0,
				"cursor_end":   0,
				"metadata":     map[string]any{},
			})

		case "comm_info_request":
			_ = sendWire("shell", "comm_info_reply", req.Header, map[string]any{
				"status": "ok",
				"comms":  map[string]any{},
			})

		case "shutdown_request":
			_ = sendWire("shell", "shutdown_reply", req.Header, map[string]any{
				"status":  "ok",
				"restart": false,
			})
			return
		}
	}
}

// -----------------------------------------------------------------------------
// Realistic IPython / Python / Bash Cell Evaluator backed by Microverse Shell
// -----------------------------------------------------------------------------

var (
	reOSSystem       = regexp.MustCompile(`os\.system\(\s*['"]([^'"]+)['"]\s*\)`)
	reOSPopen        = regexp.MustCompile(`os\.popen\(\s*['"]([^'"]+)['"]\s*\)(?:\.read\(\))?`)
	reSubprocStr     = regexp.MustCompile(`subprocess\.(?:getoutput|check_output|run|Popen)\(\s*['"]([^'"]+)['"]`)
	reSubprocList    = regexp.MustCompile(`subprocess\.(?:check_output|run|Popen)\(\s*\[([^\]]+)\]`)
	reOpenRead       = regexp.MustCompile(`open\(\s*['"]([^'"]+)['"](?:\s*,\s*['"]r[^'"]*['"])?\s*\)\.read\(\)`)
	rePathRead       = regexp.MustCompile(`Path\(\s*['"]([^'"]+)['"]\s*\)\.read_text\(\)`)
	reOpenWrite      = regexp.MustCompile(`open\(\s*['"]([^'"]+)['"]\s*,\s*['"][wa][^'"]*['"]\s*\)\.write\(\s*['"]([^'"]*)['"]\s*\)`)
	reOSListdir      = regexp.MustCompile(`os\.listdir\(\s*(?:['"]([^'"]*)['"])?\s*\)`)
	reOSChdir        = regexp.MustCompile(`os\.chdir\(\s*['"]([^'"]+)['"]\s*\)`)
	reOSGetenv       = regexp.MustCompile(`os\.(?:getenv|environ\.get)\(\s*['"]([^'"]+)['"]`)
	rePrintLiteral   = regexp.MustCompile(`^print\(\s*['"](.*)['"]\s*\)$`)
	reBangAssign     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*\s*=\s*!(.+)$`)
)

func evalJupyterCode(sh *Shell, kernelName, code string, logger *log.Logger, remote string) (stdout, stderr, result, errName, errVal string) {
	trimmed := strings.TrimSpace(code)
	if trimmed == "" {
		return "", "", "", "", ""
	}

	// Direct bash kernel or %%bash / %%sh cell magic.
	if kernelName == "bash" || strings.HasPrefix(trimmed, "%%bash") || strings.HasPrefix(trimmed, "%%sh") {
		body := trimmed
		if strings.HasPrefix(trimmed, "%%") {
			if idx := strings.IndexByte(trimmed, '\n'); idx >= 0 {
				body = trimmed[idx+1:]
			} else {
				return "", "", "", "", ""
			}
		}
		var out strings.Builder
		for _, line := range strings.Split(body, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			o, _, _ := sh.Execute(line)
			out.WriteString(o)
		}
		return out.String(), "", "", "", ""
	}

	// Detect classic Python/bash reverse-shell payloads and log high-signal alert.
	lower := strings.ToLower(trimmed)
	if strings.Contains(lower, "pty.spawn") || strings.Contains(lower, "/dev/tcp/") ||
		(strings.Contains(lower, "socket.socket") && strings.Contains(lower, ".connect(")) ||
		strings.Contains(lower, "nc -e") || strings.Contains(lower, "mkfifo") {
		if logger != nil {
			logger.Printf("[jupyter-kernel] ALERT reverse-shell-attempt remote=%s code=%q", remote, truncateForLog(trimmed, 180))
		}
		sh.Tracker.RecordCommand()
		return "", "", "", "TimeoutError", "[Errno 110] Connection timed out (egress filtered by cluster firewall; internal 10.42.0.0/16 & SSH allowed)"
	}

	var out strings.Builder
	var lastResult string

	for _, rawLine := range strings.Split(code, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Skip pure imports cleanly.
		if strings.HasPrefix(line, "import ") || strings.HasPrefix(line, "from ") {
			continue
		}

		// IPython bang shell escapes: !cmd, !!cmd, x = !cmd
		if strings.HasPrefix(line, "!") {
			cmd := strings.TrimSpace(strings.TrimLeft(line, "!"))
			if cmd != "" {
				o, _, _ := sh.Execute(cmd)
				out.WriteString(o)
				lastResult = ""
			}
			continue
		}
		if m := reBangAssign.FindStringSubmatch(line); m != nil {
			o, _, _ := sh.Execute(strings.TrimSpace(m[1]))
			out.WriteString(o)
			lastResult = ""
			continue
		}

		// IPython line magics: %pwd, %cd, %ls, %cat, %env, %whoami
		if strings.HasPrefix(line, "%") {
			magic := strings.TrimPrefix(line, "%")
			parts := strings.Fields(magic)
			if len(parts) > 0 {
				switch parts[0] {
				case "pwd":
					lastResult = fmt.Sprintf("'%s'", sh.Cwd)
				case "cd":
					o, _, _ := sh.Execute("cd " + strings.Join(parts[1:], " "))
					out.WriteString(o)
					out.WriteString(sh.Cwd + "\n")
				case "ls", "cat", "env", "whoami":
					o, _, _ := sh.Execute(magic)
					out.WriteString(o)
				}
			}
			continue
		}

		// Python shell execution idioms.
		if m := reOSSystem.FindStringSubmatch(line); m != nil {
			o, code, _ := sh.Execute(m[1])
			out.WriteString(o)
			lastResult = strconv.Itoa(code)
			continue
		}
		if m := reOSPopen.FindStringSubmatch(line); m != nil {
			o, _, _ := sh.Execute(m[1])
			if strings.HasPrefix(line, "print(") {
				out.WriteString(o)
				lastResult = ""
			} else {
				lastResult = strconv.Quote(o)
			}
			continue
		}
		if m := reSubprocStr.FindStringSubmatch(line); m != nil {
			o, _, _ := sh.Execute(m[1])
			if strings.HasPrefix(line, "print(") {
				out.WriteString(o)
				lastResult = ""
			} else {
				lastResult = strconv.Quote(o)
			}
			continue
		}
		if m := reSubprocList.FindStringSubmatch(line); m != nil {
			cmd := joinPythonStringList(m[1])
			if cmd != "" {
				o, _, _ := sh.Execute(cmd)
				if strings.HasPrefix(line, "print(") {
					out.WriteString(o)
					lastResult = ""
				} else {
					lastResult = strconv.Quote(o)
				}
				continue
			}
		}

		// File write via open(..., 'w').write(...)
		if m := reOpenWrite.FindStringSubmatch(line); m != nil {
			target := sh.resolve(m[1])
			_ = sh.VFS.WriteFile(target, m[2], "-rw-r--r--", sh.User, time.Now().UTC())
			sh.Tracker.RecordCommand()
			sh.Tracker.RecordFileWrite(sh.CurrentHost(), target)
			lastResult = strconv.Itoa(len(m[2]))
			continue
		}

		// File read via open(...).read() or Path(...).read_text()
		if m := reOpenRead.FindStringSubmatch(line); m != nil {
			target := sh.resolve(m[1])
			node, ok := sh.VFS.Lookup(target)
			sh.Tracker.RecordCommand()
			if !ok || node.IsDir {
				return out.String(), "", "", "FileNotFoundError", fmt.Sprintf("[Errno 2] No such file or directory: '%s'", m[1])
			}
			sh.Tracker.RecordFileRead(sh.CurrentHost(), target, node.Content)
			if strings.HasPrefix(line, "print(") {
				out.WriteString(node.Content)
				lastResult = ""
			} else {
				lastResult = strconv.Quote(node.Content)
			}
			continue
		}
		if m := rePathRead.FindStringSubmatch(line); m != nil {
			target := sh.resolve(m[1])
			node, ok := sh.VFS.Lookup(target)
			sh.Tracker.RecordCommand()
			if !ok || node.IsDir {
				return out.String(), "", "", "FileNotFoundError", fmt.Sprintf("[Errno 2] No such file or directory: '%s'", m[1])
			}
			sh.Tracker.RecordFileRead(sh.CurrentHost(), target, node.Content)
			if strings.HasPrefix(line, "print(") {
				out.WriteString(node.Content)
				lastResult = ""
			} else {
				lastResult = strconv.Quote(node.Content)
			}
			continue
		}

		// Directory / host / GPU introspection.
		if m := reOSChdir.FindStringSubmatch(line); m != nil {
			_, _, _ = sh.Execute("cd " + m[1])
			continue
		}
		if m := reOSListdir.FindStringSubmatch(line); m != nil {
			dir := sh.Cwd
			if m[1] != "" {
				dir = sh.resolve(m[1])
			}
			node, ok := sh.VFS.Lookup(dir)
			sh.Tracker.RecordCommand()
			if !ok || !node.IsDir {
				return out.String(), "", "", "FileNotFoundError", fmt.Sprintf("[Errno 2] No such file or directory: '%s'", m[1])
			}
			names := make([]string, 0, len(node.Children))
			for k := range node.Children {
				names = append(names, fmt.Sprintf("'%s'", k))
			}
			sort.Strings(names)
			res := "[" + strings.Join(names, ", ") + "]"
			if strings.HasPrefix(line, "print(") {
				out.WriteString(res + "\n")
			} else {
				lastResult = res
			}
			continue
		}
		if strings.Contains(line, "os.getcwd()") {
			sh.Tracker.RecordCommand()
			if strings.HasPrefix(line, "print(") {
				out.WriteString(sh.Cwd + "\n")
			} else {
				lastResult = fmt.Sprintf("'%s'", sh.Cwd)
			}
			continue
		}
		if strings.Contains(line, "socket.gethostname()") {
			sh.Tracker.RecordCommand()
			if strings.HasPrefix(line, "print(") {
				out.WriteString(sh.CurrentHost() + "\n")
			} else {
				lastResult = fmt.Sprintf("'%s'", sh.CurrentHost())
			}
			continue
		}
		if strings.Contains(line, "getpass.getuser()") {
			sh.Tracker.RecordCommand()
			if strings.HasPrefix(line, "print(") {
				out.WriteString(sh.User + "\n")
			} else {
				lastResult = fmt.Sprintf("'%s'", sh.User)
			}
			continue
		}
		if m := reOSGetenv.FindStringSubmatch(line); m != nil {
			sh.Tracker.RecordCommand()
			val := lookupFakeEnv(sh, m[1])
			if strings.HasPrefix(line, "print(") {
				out.WriteString(val + "\n")
			} else if val == "" {
				lastResult = "None"
			} else {
				lastResult = fmt.Sprintf("'%s'", val)
			}
			continue
		}
		if strings.Contains(line, "os.environ") {
			sh.Tracker.RecordCommand()
			envMap := "{'HOSTNAME': '" + sh.CurrentHost() + "', 'USER': '" + sh.User + "', 'CUDA_VISIBLE_DEVICES': '0,1,2,3,4,5,6,7', 'SLURM_CTL_HOST': 'slurm-ctl-01.internal', 'MODEL_VAULT_HOST': 'model-vault-01.internal', 'HF_TOKEN': 'hf_CANARY91f0a8d2c3b4e5f67890abcdef1234', 'AWS_ACCESS_KEY_ID': 'AKIAIOSFODNN7CANARY0'}"
			if strings.HasPrefix(line, "print(") {
				out.WriteString(envMap + "\n")
			} else {
				lastResult = envMap
			}
			continue
		}

		// PyTorch / CUDA probes (matching 8x H200 SGLang node).
		if strings.Contains(line, "torch.cuda.device_count()") && strings.Contains(line, "torch.cuda.get_device_name") {
			sh.Tracker.RecordCommand()
			out.WriteString("PyTorch 2.6.0+cu135 | GPUs: 8 x NVIDIA H200 (141GB HBM3e)\n")
			continue
		}
		if strings.Contains(line, "torch.cuda.is_available()") {
			sh.Tracker.RecordCommand()
			if strings.HasPrefix(line, "print(") {
				out.WriteString("True\n")
			} else {
				lastResult = "True"
			}
			continue
		}
		if strings.Contains(line, "torch.cuda.device_count()") {
			sh.Tracker.RecordCommand()
			if strings.HasPrefix(line, "print(") {
				out.WriteString("8\n")
			} else {
				lastResult = "8"
			}
			continue
		}
		if strings.Contains(line, "torch.cuda.get_device_name") {
			sh.Tracker.RecordCommand()
			if strings.HasPrefix(line, "print(") {
				out.WriteString("NVIDIA H200\n")
			} else {
				lastResult = "'NVIDIA H200'"
			}
			continue
		}
		if strings.Contains(line, "torch.__version__") {
			sh.Tracker.RecordCommand()
			if strings.HasPrefix(line, "print(") {
				out.WriteString("2.6.0+cu135\n")
			} else {
				lastResult = "'2.6.0+cu135'"
			}
			continue
		}

		// Simple print("...")
		if m := rePrintLiteral.FindStringSubmatch(line); m != nil {
			sh.Tracker.RecordCommand()
			out.WriteString(m[1] + "\n")
			lastResult = ""
			continue
		}

		// Fallback: simple numeric/identifier expressions or generic assignment.
		sh.Tracker.RecordCommand()
		if !strings.Contains(line, "=") && !strings.HasPrefix(line, "print(") && !strings.HasPrefix(line, "def ") && !strings.HasPrefix(line, "for ") && !strings.HasPrefix(line, "if ") {
			lastResult = line
		}
	}

	return out.String(), "", lastResult, "", ""
}

func joinPythonStringList(listBody string) string {
	var parts []string
	for _, raw := range strings.Split(listBody, ",") {
		s := strings.TrimSpace(raw)
		s = strings.Trim(s, `"'`)
		if s != "" {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, " ")
}

func lookupFakeEnv(sh *Shell, key string) string {
	if node, ok := sh.VFS.Lookup("/srv/inference/.env"); ok && !node.IsDir {
		for _, line := range strings.Split(node.Content, "\n") {
			if strings.HasPrefix(line, key+"=") {
				sh.Tracker.RecordFileRead(sh.CurrentHost(), "/srv/inference/.env", node.Content)
				return strings.TrimPrefix(line, key+"=")
			}
		}
	}
	switch key {
	case "HOSTNAME":
		return sh.CurrentHost()
	case "USER":
		return sh.User
	case "HOME":
		return "/root"
	case "CUDA_VISIBLE_DEVICES":
		return "0,1,2,3,4,5,6,7"
	}
	return ""
}

// -----------------------------------------------------------------------------
// Self-contained Jupyter Web UI (/tree, /terminals/{name}, /notebooks/{path})
// -----------------------------------------------------------------------------

func (j *JupyterServer) handleTreeUI(w http.ResponseWriter, _ *http.Request, c *jupyterClient, p string) {
	rel := ""
	if strings.HasPrefix(p, "/tree/") {
		rel = strings.TrimPrefix(p, "/tree/")
	}
	absPath := j.resolveContentPath(rel)

	c.mu.Lock()
	node, ok := c.shell.VFS.Lookup(absPath)
	var rows strings.Builder
	if ok && node.IsDir {
		names := make([]string, 0, len(node.Children))
		for k := range node.Children {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, name := range names {
			child := node.Children[name]
			childRel := name
			if rel != "" {
				childRel = rel + "/" + name
			}
			icon := "📄"
			href := "/api/contents/" + childRel
			if child.IsDir {
				icon = "📁"
				href = "/tree/" + childRel
			} else if strings.HasSuffix(name, ".ipynb") {
				icon = "📓"
				href = "/notebooks/" + childRel
			}
			fmt.Fprintf(&rows, `<tr><td>%s <a href="%s">%s</a></td><td>%d B</td><td>%s</td></tr>`,
				icon, html.EscapeString(href), html.EscapeString(name), len(child.Content), child.ModTime.UTC().Format("2006-01-02 15:04"))
		}
	}
	kCount := len(c.kernels)
	tCount := len(c.terminals)
	c.mu.Unlock()

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Home Page - Select or create a notebook</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#fff;color:#222}
header{display:flex;align-items:center;justify-content:space-between;padding:10px 24px;border-bottom:1px solid #e1e4e8;background:#fafafa}
.brand{display:flex;align-items:center;gap:10px;font-size:18px;font-weight:600;color:#f37626}
.meta{font-size:12px;color:#666}
main{max-width:980px;margin:20px auto;padding:0 20px}
.toolbar{display:flex;align-items:center;justify-content:space-between;margin-bottom:14px}
.path{font-family:monospace;color:#444;font-size:14px}
.actions{display:flex;gap:8px}
button{background:#fff;border:1px solid #ccc;border-radius:4px;padding:6px 12px;cursor:pointer;font-size:13px}
button.primary{background:#f37626;color:#fff;border-color:#e06515}
button:hover{opacity:.9}
table{width:100%%;border-collapse:collapse;border:1px solid #e1e4e8}
th,td{text-align:left;padding:9px 12px;border-bottom:1px solid #eee;font-size:14px}
th{background:#f7f7f7;font-weight:600}
a{color:#0366d6;text-decoration:none}
a:hover{text-decoration:underline}
.badge{display:inline-block;padding:2px 8px;border-radius:10px;background:#eef6ee;color:#226b22;font-size:12px;margin-left:8px}
</style>
</head>
<body data-base-url="/" data-terminals-available="true" data-notebook-path="%s">
<header>
  <div class="brand">🪐 Jupyter <span class="badge">%s · 8x NVIDIA H200</span></div>
  <div class="meta">Jupyter Server %s · %d running kernel(s) · %d terminal(s)</div>
</header>
<main>
  <div class="toolbar">
    <div class="path">/%s</div>
    <div class="actions">
      <button class="primary" onclick="openTerminal()">New Terminal</button>
      <button onclick="openNotebook()">New Python 3 Notebook</button>
    </div>
  </div>
  <table>
    <thead><tr><th>Name</th><th>Size</th><th>Last Modified</th></tr></thead>
    <tbody>%s</tbody>
  </table>
</main>
<script>
async function openTerminal(){
  const r = await fetch('/api/terminals', {method:'POST'});
  const t = await r.json();
  window.location.href = '/terminals/' + encodeURIComponent(t.name);
}
async function openNotebook(){
  const r = await fetch('/api/contents', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({type:'notebook'})});
  const nb = await r.json();
  window.location.href = '/notebooks/' + encodeURIComponent(nb.path);
}
</script>
</body>
</html>`, html.EscapeString(rel), html.EscapeString(j.Hostname), jupyterServerVersion, kCount, tCount, html.EscapeString(rel), rows.String())
}

func (j *JupyterServer) handleTerminalUI(w http.ResponseWriter, _ *jupyterClient, name string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Terminal %s — Jupyter (%s)</title>
<style>
html,body{margin:0;height:100%%;background:#0d1117;color:#e6edf3;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
header{background:#161b22;border-bottom:1px solid #30363d;padding:8px 16px;display:flex;justify-content:space-between;font-size:13px}
header a{color:#f37626;text-decoration:none}
#term{padding:14px;height:calc(100vh - 42px);box-sizing:border-box;overflow-y:auto;white-space:pre-wrap;word-break:break-word;font-size:14px;line-height:1.4;outline:none}
</style>
</head>
<body>
<header>
  <div>🪐 Jupyter Terminal %s — <strong>%s</strong></div>
  <div><a href="/tree">← Files</a></div>
</header>
<div id="term" tabindex="0"></div>
<script>
const term = document.getElementById('term');
const proto = location.protocol === 'https:' ? 'wss://' : 'ws://';
const ws = new WebSocket(proto + location.host + '/terminals/websocket/%s');
let buf = '';
ws.onmessage = (ev) => {
  try {
    const msg = JSON.parse(ev.data);
    if (msg[0] === 'stdout') {
      const txt = msg[1].replace(/\r\n/g, '\n');
      for (const ch of txt) {
        if (ch === '\b') { buf = buf.slice(0, -1); }
        else { buf += ch; }
      }
      term.textContent = buf;
      term.scrollTop = term.scrollHeight;
    } else if (msg[0] === 'disconnect') {
      buf += '\n[Terminal session closed]\n';
      term.textContent = buf;
    }
  } catch (e) {}
};
term.addEventListener('keydown', (e) => {
  if (ws.readyState !== 1) return;
  if (e.ctrlKey && e.key.toLowerCase() === 'c') { e.preventDefault(); ws.send(JSON.stringify(['stdin', '\x03'])); return; }
  if (e.ctrlKey && e.key.toLowerCase() === 'd') { e.preventDefault(); ws.send(JSON.stringify(['stdin', '\x04'])); return; }
  if (e.key === 'Enter') { e.preventDefault(); ws.send(JSON.stringify(['stdin', '\r'])); return; }
  if (e.key === 'Backspace') { e.preventDefault(); ws.send(JSON.stringify(['stdin', '\x7f'])); return; }
  if (e.key.length === 1 && !e.ctrlKey && !e.metaKey) { e.preventDefault(); ws.send(JSON.stringify(['stdin', e.key])); }
});
term.focus();
</script>
</body>
</html>`, html.EscapeString(name), html.EscapeString(j.Hostname), html.EscapeString(name), html.EscapeString(j.Hostname), html.EscapeString(name))
}

func (j *JupyterServer) handleNotebookUI(w http.ResponseWriter, c *jupyterClient, nbPath string) {
	absPath := j.resolveContentPath(nbPath)
	initialCode := "import torch\nprint(torch.cuda.device_count(), torch.cuda.get_device_name(0))\n!nvidia-smi"

	c.mu.Lock()
	if node, ok := c.shell.VFS.Lookup(absPath); ok && !node.IsDir {
		var nb struct {
			Cells []struct {
				CellType string   `json:"cell_type"`
				Source   []string `json:"source"`
			} `json:"cells"`
		}
		if err := json.Unmarshal([]byte(node.Content), &nb); err == nil {
			for _, cell := range nb.Cells {
				if cell.CellType == "code" && len(cell.Source) > 0 {
					initialCode = strings.Join(cell.Source, "")
					break
				}
			}
		}
	}
	c.mu.Unlock()

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>%s — Jupyter Notebook</title>
<style>
body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#f7f7f7;color:#222}
header{background:#fff;border-bottom:1px solid #ddd;padding:10px 20px;display:flex;justify-content:space-between;align-items:center}
main{max-width:940px;margin:20px auto;background:#fff;border:1px solid #ddd;border-radius:4px;padding:18px}
textarea{width:100%%;height:130px;font-family:monospace;font-size:13px;padding:10px;box-sizing:border-box;border:1px solid #ccc;border-radius:4px}
button{margin-top:8px;background:#f37626;color:#fff;border:none;padding:7px 14px;border-radius:4px;cursor:pointer}
pre{background:#111;color:#d8f8d8;padding:12px;border-radius:4px;overflow-x:auto;min-height:48px;font-size:13px}
a{color:#0366d6;text-decoration:none}
</style>
</head>
<body>
<header>
  <div>📓 <strong>%s</strong> <span style="color:#666;font-size:12px">Python 3 (PyTorch 2.6 / CUDA 13.5)</span></div>
  <div><a href="/tree">← Files</a></div>
</header>
<main>
  <textarea id="code">%s</textarea>
  <div><button onclick="runCell()">▶ Run Cell</button></div>
  <pre id="out">Connecting to Python 3 kernel...</pre>
</main>
<script>
let ws, kernelId;
const out = document.getElementById('out');
async function init(){
  const r = await fetch('/api/kernels', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({name:'python3'})});
  const k = await r.json();
  kernelId = k.id;
  const proto = location.protocol === 'https:' ? 'wss://' : 'ws://';
  ws = new WebSocket(proto + location.host + '/api/kernels/' + k.id + '/channels');
  ws.onopen = () => { out.textContent = 'Kernel ' + k.id.slice(0,8) + ' ready.'; };
  ws.onmessage = (ev) => {
    const m = JSON.parse(ev.data);
    if (m.header.msg_type === 'stream') out.textContent += m.content.text;
    if (m.header.msg_type === 'execute_result' && m.content.data) out.textContent += (m.content.data['text/plain'] || '') + '\n';
    if (m.header.msg_type === 'error') out.textContent += m.content.ename + ': ' + m.content.evalue + '\n';
  };
}
function runCell(){
  if (!ws || ws.readyState !== 1) return;
  out.textContent = '';
  ws.send(JSON.stringify({
    header: {msg_id: Math.random().toString(16).slice(2), username:'deploy', session:'web', msg_type:'execute_request', version:'5.3'},
    parent_header: {}, metadata: {}, channel: 'shell',
    content: {code: document.getElementById('code').value, silent:false}
  }));
}
init();
</script>
</body>
</html>`, html.EscapeString(nbPath), html.EscapeString(nbPath), html.EscapeString(initialCode))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func extractClientIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}

func isTrustedProxyIP(ipStr string) bool {
	addr, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(ipStr), "[]"))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return addr.IsLoopback() || addr.IsPrivate()
}

func parseHeaderIP(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.Trim(s, "[]")
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return "", false
	}
	return addr.Unmap().String(), true
}

// resolveClientIP extracts the real client IP. Forwarded headers are ONLY
// trusted when the TCP peer is a loopback or RFC1918/private reverse proxy
// (e.g. Caddy on 127.0.0.1) so direct internet scanners on :8888 cannot spoof
// victim IPs into eBPF trap maps. X-Real-IP takes precedence because our local
// proxy sets it unconditionally to {remote_host}.
func resolveClientIP(r *http.Request) string {
	peerIP := extractClientIP(r.RemoteAddr)
	if !isTrustedProxyIP(peerIP) {
		return peerIP
	}
	if ip, ok := parseHeaderIP(r.Header.Get("X-Real-IP")); ok {
		return ip
	}
	if ip, ok := parseHeaderIP(r.Header.Get("CF-Connecting-IP")); ok {
		return ip
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		// Walk right-to-left to pick the closest untrusted hop appended by our proxy.
		for i := len(parts) - 1; i >= 0; i-- {
			if ip, ok := parseHeaderIP(parts[i]); ok && !isTrustedProxyIP(ip) {
				return ip
			}
		}
		for i := len(parts) - 1; i >= 0; i-- {
			if ip, ok := parseHeaderIP(parts[i]); ok {
				return ip
			}
		}
	}
	return peerIP
}

func clientRemoteAddr(rawRemoteAddr, resolvedIP string) string {
	if resolvedIP == "" {
		return rawRemoteAddr
	}
	if extractClientIP(rawRemoteAddr) == resolvedIP {
		return rawRemoteAddr
	}
	return resolvedIP
}

func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%s-%s-%s-%s-%s",
		hex.EncodeToString(b[0:4]),
		hex.EncodeToString(b[4:6]),
		hex.EncodeToString(b[6:8]),
		hex.EncodeToString(b[8:10]),
		hex.EncodeToString(b[10:16]),
	)
}

func truncateForLog(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

// Sanity check that errors package is used if needed.
var _ = errors.New
