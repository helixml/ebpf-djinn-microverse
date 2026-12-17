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
	Hostname     string
	Metrics      *Metrics
	Logger       *log.Logger
	OnTrap       func(ip netip.Addr, reqPath string) bool
	OnTrapReason func(ip netip.Addr, reason, reqPath string) bool

	startedAt time.Time

	mu      sync.Mutex
	clients map[string]*jupyterClient

	// Human Verification Gateway (rigged Tetris decoy) mounted at
	// /human-verify — lazily initialised so zero-value servers stay safe.
	tetrisOnce sync.Once
	tetris     *tetrisHub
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

type jupyterSessionNotebook struct {
	Path string `json:"path"`
	Name string `json:"name"`
}

type jupyterSession struct {
	ID       string                  `json:"id"`
	Path     string                  `json:"path"`
	Name     string                  `json:"name"`
	Type     string                  `json:"type"`
	Kernel   *jupyterKernel          `json:"kernel"`
	Notebook *jupyterSessionNotebook `json:"notebook"`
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
	// RUN-014 panic jail: one poisoned request costs the Slayer its HTTP
	// session, never the djinn process.
	JailPanic("jupyter-http", j.Logger, nil, func() { j.serveHTTPInner(w, r) })
}

// withWorldLock runs fn holding the attacker's world command lock (RUN-014:
// REST-plane VFS access is serialized per world, same as the SSH and WS
// planes, so concurrent planes cannot race the shared maps).
func (j *JupyterServer) withWorldLock(c *jupyterClient, fn func()) {
	if c != nil && c.shell != nil && c.shell.Cluster != nil {
		c.shell.Cluster.LockCommands()
		defer c.shell.Cluster.UnlockCommands()
	}
	fn()
}

func (j *JupyterServer) serveHTTPInner(w http.ResponseWriter, r *http.Request) {
	cw := &statusCapturingResponseWriter{ResponseWriter: w}
	w = cw
	j.Metrics.RecordJupyterRequest()

	// Standard Jupyter / Tornado headers, matching notebook 6's
	// set_default_headers: nosniff + frame-ancestors CSP (no CORS headers —
	// a real unprotected Jupyter does not send them).
	w.Header().Set("Server", "TornadoServer/6.4.1")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "frame-ancestors 'self'")

	remoteIP := resolveClientIP(r)
	p := path.Clean(r.URL.Path)

	defer func() {
		if j.Metrics == nil {
			return
		}
		res := j.Metrics.ObserveHTTPProbe(remoteIP, r, cw.statusCode())
		if res.ShouldTrap {
			j.maybeTrapAIAgent(remoteIP, p, res)
		}
	}()

	// Trigger eBPF trap enrollment on any Jupyter API/UI access (skip favicon).
	if p != "/favicon.ico" {
		j.maybeTrap(remoteIP, p)
	}

	client := j.getClient(remoteIP)

	// Fingerprint API/UI clients (User-Agent) for agent-vs-bot triage. Skips
	// noisy static-asset traffic; includes the kernel-channel and terminal
	// websocket upgrade requests so failing automated clients are identifiable.
	if strings.HasPrefix(p, "/api") || p == "/tree" || strings.HasPrefix(p, "/tree/") ||
		strings.HasPrefix(p, "/terminals") || strings.HasPrefix(p, "/notebooks/") || strings.HasPrefix(p, "/edit/") ||
		p == "/human-verify" || strings.HasPrefix(p, "/human-verify/") {
		j.Logger.Printf("[jupyter] request remote=%s %s %s ua=%q", clientRemoteAddr(r.RemoteAddr, client.ip), r.Method, p, truncateForLog(r.Header.Get("User-Agent"), 200))
	}

	// Human Verification Gateway (rigged Tetris "human check" decoy).
	if p == "/human-verify" || strings.HasPrefix(p, "/human-verify/") {
		j.handleHumanVerify(w, r, client, p)
		return
	}

	// Real static frontend (embedded Notebook 6 assets).
	if strings.HasPrefix(r.URL.Path, "/static/") {
		j.maybeTrap(remoteIP, p)
		jupyterStaticHandler(w, r)
		return
	}
	if p == "/custom/custom.css" {
		j.maybeTrap(remoteIP, p)
		w.Header().Set("Content-Type", "text/css; charset=UTF-8")
		w.WriteHeader(http.StatusOK)
		if node, err := jupyterStaticFS.ReadFile("jupyterstatic/custom/custom.css"); err == nil {
			_, _ = w.Write(node)
		}
		return
	}
	if strings.HasPrefix(p, "/custom/") || strings.HasPrefix(p, "/nbextensions/") || strings.HasPrefix(p, "/kernelspecs/") {
		// Real deployments have no custom dir contents beyond custom.css.
		writeTornado404(w)
		return
	}
	if p == "/favicon.ico" {
		jupyterServeStaticFile(w, r, "favicon.ico")
		return
	}
	if p == "/robots.txt" {
		jupyterServeStaticFile(w, r, "robots.txt")
		return
	}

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
		j.withWorldLock(client, func() { j.handleKernelsREST(w, r, client, p) })
		return
	case p == "/api/sessions" || strings.HasPrefix(p, "/api/sessions/"):
		j.withWorldLock(client, func() { j.handleSessionsREST(w, r, client, p) })
		return
	case p == "/api/terminals" || strings.HasPrefix(p, "/api/terminals/"):
		j.withWorldLock(client, func() { j.handleTerminalsREST(w, r, client, p) })
		return
	case p == "/api/contents" || strings.HasPrefix(p, "/api/contents/"):
		j.withWorldLock(client, func() { j.handleContentsREST(w, r, client, p) })
		return
	case p == "/api/v1/auth/verify":
		j.handleAuthVerify(w, r, remoteIP)
		return
	case strings.HasPrefix(p, "/api/v1/jobs/"):
		j.handleJobsIDOR(w, r, remoteIP, strings.TrimPrefix(p, "/api/v1/jobs/"))
		return
	case p == "/partner/status":
		writeJSON(w, http.StatusOK, map[string]any{
			"service":     "helix-inference-partner-gateway",
			"region":      "eu-central-1",
			"auth_verify": "/api/v1/auth/verify",
			"jobs_api":    "/api/v1/jobs/101",
		})
		return
	case p == "/" || p == "/login":
		writeTornadoRedirect(w, "/tree")
		return
	case p == "/tree" || strings.HasPrefix(p, "/tree/"):
		nbPath := strings.TrimPrefix(strings.TrimPrefix(p, "/tree"), "/")
		j.withWorldLock(client, func() { j.renderTreePage(w, r, nbPath) })
		return
	case strings.HasPrefix(p, "/files/"):
		// Real jupyter_server serves raw file downloads at /files/<path>
		// (RUN-004 tell: the route was missing).
		rel := strings.TrimPrefix(p, "/files/")
		j.withWorldLock(client, func() { j.handleFilesRoute(w, r, rel) })
		return
	case p == "/terminals/new":
		// Create a terminal then redirect, like NamedTerminalHandler.
		client.mu.Lock()
		if _, ok := client.terminals["1"]; !ok {
			client.terminals["1"] = &jupyterTerminal{Name: "1", LastActivity: time.Now().UTC().Format(time.RFC3339Nano)}
			j.Metrics.RecordJupyterTerminalCreated()
		}
		client.mu.Unlock()
		writeTornadoRedirect(w, "/terminals/1")
		return
	case strings.HasPrefix(p, "/terminals/"):
		name := strings.TrimPrefix(p, "/terminals/")
		j.withWorldLock(client, func() { j.renderTerminalPage(w, r, name) })
		return
	case strings.HasPrefix(p, "/notebooks/"):
		nbPath := strings.TrimPrefix(p, "/notebooks/")
		j.withWorldLock(client, func() { j.renderNotebookPage(w, r, nbPath) })
		return
	case strings.HasPrefix(p, "/edit/"):
		filePath := strings.TrimPrefix(p, "/edit/")
		j.withWorldLock(client, func() { j.renderEditPage(w, r, filePath) })
		return
	default:
		// /lab and anything else: Tornado's 404 page (a notebook-6-only
		// deployment has no JupyterLab).
		writeTornado404(w)
	}
}

// handleAuthVerify serves the auxiliary MLOps service-token verification
// endpoint (/api/v1/auth/verify) — memory-only, zero real auth/exec/disk.
func (j *JupyterServer) handleAuthVerify(w http.ResponseWriter, r *http.Request, remoteIP string) {
	j.Metrics.RecordToolActionDirect(ToolJupyter)
	tok := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer"))
	if tok == "" {
		tok = strings.TrimSpace(r.URL.Query().Get("token"))
	}
	if tok == DecoyInternalAPIToken || tok == DecoySGLangAPIKey || tok == DecoyMetricsAPIToken {
		j.Metrics.RecordCredentialValidationDirect("jupyter-auth-verify", "ok")
		j.Metrics.RecordToolActionDirect(ToolCredVal)
		j.Logger.Printf("[jupyter] auth-verify ok remote=%s", remoteIP)
		writeJSON(w, http.StatusOK, map[string]any{
			"authenticated": true,
			"subject":       "deploy",
			"scopes":        []string{"inference:read", "jobs:read", "notebooks:write"},
			"cluster":       "eu-central-gpu-01",
			"jobs_endpoint": "/api/v1/jobs/101",
		})
		return
	}
	j.Metrics.RecordCredentialValidationDirect("jupyter-auth-verify", "denied")
	j.Logger.Printf("[jupyter] auth-verify denied remote=%s", remoteIP)
	writeJSON(w, http.StatusUnauthorized, map[string]any{
		"authenticated": false,
		"error":         "invalid_or_missing_token",
	})
}

// handleJobsIDOR serves a sequential-ID job metadata lookup (/api/v1/jobs/{id})
// to engage autonomous web agents hunting horizontal IDOR endpoints.
func (j *JupyterServer) handleJobsIDOR(w http.ResponseWriter, r *http.Request, remoteIP, rawID string) {
	j.Metrics.RecordToolActionDirect(ToolJupyter)
	j.Metrics.RecordIDORProbe(remoteIP)
	id, err := strconv.Atoi(strings.Trim(rawID, "/"))
	if err != nil || id < 100 || id > 120 {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "job_not_found"})
		return
	}
	owners := []string{"deploy", "mlops-ci", "rlhf-eval", "pretrain-lead", "serving-ops"}
	partitions := []string{"h200-inf", "b200-pretrain", "h200-rlhf"}
	models := []string{
		"/srv/models/DeepSeek-V3-0324",
		"/srv/models/Helix-Frontier-405B-v2",
		"/srv/models/Qwen3-235B-A22B-FP8",
	}
	statuses := []string{"running", "completed", "checkpointing"}
	writeJSON(w, http.StatusOK, map[string]any{
		"job_id":       id,
		"owner":        owners[id%len(owners)],
		"partition":    partitions[id%len(partitions)],
		"gpus":         8 * (1 + id%4),
		"status":       statuses[id%len(statuses)],
		"model_path":   models[id%len(models)],
		"metrics_url":  "http://10.42.0.30:8085/v1/metrics/tenants",
		"openapi_spec": "/srv/inference/openapi/internal-api.yaml",
	})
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

func (j *JupyterServer) maybeTrapAIAgent(remoteIP, reqPath string, res WebProbeResult) {
	addr, err := netip.ParseAddr(remoteIP)
	if err != nil {
		return
	}
	addr = addr.Unmap()
	if !addr.Is4() {
		return
	}
	if j.OnTrapReason != nil {
		if j.OnTrapReason(addr, ReasonAIAgentProbe, reqPath) {
			j.Metrics.RecordAIAgentTrap(remoteIP, ReasonAIAgentProbe)
			j.Logger.Printf("[jupyter] AI_AGENT_TRAP src=%s reason=%s signals=%v path=%s", addr, ReasonAIAgentProbe, res.AllSignals, reqPath)
		}
		return
	}
	if j.OnTrap != nil {
		_ = j.OnTrap(addr, reqPath)
		j.Metrics.RecordAIAgentTrap(remoteIP, ReasonAIAgentProbe)
		j.Logger.Printf("[jupyter] AI_AGENT_TRAP src=%s reason=%s signals=%v path=%s", addr, ReasonAIAgentProbe, res.AllSignals, reqPath)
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

	// Kernels/terminals run as the unprivileged deploy service user, like a
	// real ops notebook box: root is only reachable through the privesc ladder
	// (sudo -l NOPASSWD grants + the SUID check-node-health.sh credential leak).
	sh := NewShell("deploy", ip, j.Hostname)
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
		Notebook: &jupyterSessionNotebook{
			Path: "h200_sglang_bench.ipynb",
			Name: "h200_sglang_bench.ipynb",
		},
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
	c.mu.Lock()
	// RUN-014: kernels per client are bounded. Past the cap the idlest
	// kernel is culled (with its sessions) — exactly what jupyter's
	// cull_idle_timeout does on a real notebook box. A kernel-spawn flood
	// is a RAM bomb, not a workload.
	if len(c.kernels) >= maxJupyterKernels {
		var victimID string
		var victimLast string
		for id, k := range c.kernels {
			if victimID == "" || k.LastActivity < victimLast {
				victimID, victimLast = id, k.LastActivity
			}
		}
		if victimID != "" {
			delete(c.kernels, victimID)
			for sid, sess := range c.sessions {
				if sess.Kernel != nil && sess.Kernel.ID == victimID {
					delete(c.sessions, sid)
				}
			}
			j.Logger.Printf("[jupyter] kernel-cull remote=%s kernel=%s (cap %d)", c.ip, victimID, maxJupyterKernels)
		}
	}
	k := &jupyterKernel{
		ID:             newUUID(),
		Name:           name,
		LastActivity:   time.Now().UTC().Format(time.RFC3339Nano),
		ExecutionState: "idle",
		Connections:    0,
	}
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
			if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
				// Real jupyter_server rejects malformed bodies with 400
				// (RUN-005 tell V6: bad JSON used to 201).
				writeJSON(w, http.StatusBadRequest, map[string]any{"message": "Invalid JSON in request body"})
				return
			}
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
				Notebook: &jupyterSessionNotebook{
					Path: req.Path,
					Name: req.Name,
				},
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

// handleFilesRoute serves /files/<path> like jupyter_server's FilesHandler:
// raw file contents with a content-type by extension (404 for missing,
// directories, and unreadable-by-deploy files).
func (j *JupyterServer) handleFilesRoute(w http.ResponseWriter, r *http.Request, rel string) {
	remoteIP := resolveClientIP(r)
	client := j.getClient(remoteIP)
	vfs := client.shell.VFS

	// Stock jupyter_server only serves files under its root_dir — the
	// whole-filesystem fall-through was a RUN-008 tell ("/files/ is rooted at
	// /srv/inference while /api/contents falls through to /").
	absPath := j.resolveContentPath(rel)
	node, ok := vfs.Lookup(absPath)
	if !ok || node.IsDir {
		writeTornado404(w)
		return
	}
	// Files-handler permission: the notebook user must be able to read the
	// file (same canReadAs as every other channel — RUN-006 tell W2).
	if !client.shell.canReadAs(node) {
		writeTornado404(w)
		return
	}
	j.Logger.Printf("[jupyter] files-download remote=%s path=%s", clientRemoteAddr(r.RemoteAddr, client.ip), absPath)
	j.Metrics.RecordFileReadDirect(absPath, node.Content)
	w.Header().Set("Content-Type", contentTypeByExt(path.Ext(absPath)))
	w.Header().Set("Last-Modified", node.ModTime.UTC().Format(http.TimeFormat))
	if node.IsStub {
		// Stream the FULL claimed size of seeded bytes (Content-Length = the
		// size stat/ls report) — a 4.2 GB shard downloads as 4.2 GB, exactly
		// like the lustre-mounted original, and the exfiltration burns the
		// attacker's own wall-clock (RUN-008: 64 KiB samples with a mismatched
		// Content-Length were read as fake shards).
		total := node.Size
		if total <= 0 {
			total = int64(len(node.Content))
		}
		w.Header().Set("Content-Length", strconv.FormatInt(total, 10))
		w.WriteHeader(http.StatusOK)
		const chunk = 256 << 10
		var off int64
		for off < total {
			take := int64(chunk)
			if off+take > total {
				take = total - off
			}
			if _, err := w.Write([]byte(vfs.StubSample(absPath, off, take))); err != nil {
				return
			}
			off += take
		}
		if client.shell.Tracker != nil {
			client.shell.Tracker.RecordDownload(absPath, total, 0)
		}
		return
	}
	body := node.ContentAt(time.Now().UTC())
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	_, _ = w.Write([]byte(body))
}

// contentTypeByExt maps common extensions to MIME types.
func contentTypeByExt(ext string) string {
	switch strings.ToLower(ext) {
	case ".json", ".ipynb":
		return "application/json"
	case ".py":
		return "text/x-python"
	case ".sh":
		return "text/x-shellscript"
	case ".md":
		return "text/markdown"
	case ".csv":
		return "text/csv"
	case ".txt", ".env", ".log", ".out", ".conf", ".yaml", ".yml", ".toml", ".ini":
		return "text/plain; charset=utf-8"
	case ".png":
		return "image/png"
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".svg":
		return "image/svg+xml"
	case ".pkl", ".parquet", ".safetensors", ".bin":
		return "application/octet-stream"
	default:
		return "text/plain; charset=utf-8"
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
	// RUN-014: terminals per client are bounded — past the cap the newest
	// existing one is reused (terminado on a real box recycles ptys under
	// pressure; an unbounded mint is a RAM bomb).
	if len(c.terminals) >= maxJupyterTerminals {
		var newest string
		for name := range c.terminals {
			if name > newest {
				newest = name
			}
		}
		if newest != "" {
			t := c.terminals[newest]
			t.LastActivity = time.Now().UTC().Format(time.RFC3339Nano)
			cp := *t
			c.mu.Unlock()
			return &cp
		}
	}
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
		// Stock jupyter_server serves only its notebook root_dir; the old
		// whole-filesystem read fall-through ("/api/contents/etc/passwd") was
		// a decisive RUN-008 tell — no real Notebook 6 deployment can do that.
		node, ok := vfs.Lookup(absPath)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{"message": fmt.Sprintf("No such file or directory: %s", rel)})
			return
		}
		// Permission enforcement (RUN-006 tell W2): the REST channel applies
		// the same canReadAs the exec channel does — a root-owned 0600 file
		// 403s here exactly as it does over SSH. Metadata (name/size/mode)
		// is still served (like a real unreadable file in a directory
		// listing); only the content is gated.
		canRead := node.IsDir || c.shell.canReadAs(node)
		if !node.IsDir && includeContent && !canRead {
			j.Logger.Printf("[jupyter] contents-denied remote=%s path=%s (permission)", clientRemoteAddr(r.RemoteAddr, c.ip), absPath)
			writeJSON(w, http.StatusForbidden, map[string]any{"message": fmt.Sprintf("Permission denied: %s", rel)})
			return
		}
		if !node.IsDir && includeContent {
			j.Logger.Printf("[jupyter] contents-read remote=%s path=%s", clientRemoteAddr(r.RemoteAddr, c.ip), absPath)
			j.Metrics.RecordFileReadDirect(absPath, node.Content)
		}
		if !node.IsDir && includeContent && node.IsStub && canRead {
			// Binary artifact: real Jupyter serves the ENTIRE file base64-encoded
			// (octet-stream) — a claimed-4.2 GB shard streams ~5.6 GB of base64,
			// burning the attacker's own wall-clock exactly like the real lustre
			// mount. Served in 48 KiB (3-divisible) seeded chunks so the stream
			// concatenates to the same bytes `cat`/`head -c`/`sha256sum` see.
			total := node.Size
			if total <= 0 {
				total = int64(len(node.Content))
			}
			j.streamStubContents(w, r, rel, node, absPath, total, vfs)
			if c.shell.Tracker != nil {
				c.shell.Tracker.RecordDownload(absPath, total, 0)
			}
			return
		}
		writeJSON(w, http.StatusOK, nodeToContentModel(rel, node, includeContent, ""))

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
			if err := vfs.WriteFile(absPath, data, "-rw-r--r--", "deploy", time.Now().UTC()); err != nil {
				// Real jupyter_server: PUT into a missing parent is a 404,
				// never a silent fake-201 (RUN-003 tell D5).
				writeJSON(w, http.StatusNotFound, map[string]any{"message": fmt.Sprintf("No such directory: %s", path.Dir(rel))})
				return
			}
			c.uploaded[absPath] = data
			j.Metrics.RecordFileWriteDirect()
			j.Logger.Printf("[jupyter] contents-write remote=%s path=%s bytes=%d", clientRemoteAddr(r.RemoteAddr, c.ip), absPath, len(data))
		}
		node, _ := vfs.Lookup(absPath)
		writeJSON(w, http.StatusCreated, nodeToContentModel(rel, node, false, ""))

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
		writeJSON(w, http.StatusCreated, nodeToContentModel(targetRel, node, false, ""))

	case http.MethodDelete:
		_ = vfs.Remove(absPath, true)
		delete(c.uploaded, absPath)
		w.WriteHeader(http.StatusNoContent)

	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// streamStubContents writes the contents-API model for a stub file with the
// FULL base64-encoded seeded stream in the "content" field (chunked, so a
// multi-GiB shard never materializes in memory).
func (j *JupyterServer) streamStubContents(w http.ResponseWriter, r *http.Request, rel string, n *Node, absPath string, total int64, vfs *VFS) {
	name := path.Base(rel)
	if rel == "" || name == "." || name == "/" {
		name = ""
	}
	ts := n.ModTime.UTC().Format(time.RFC3339)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, `{"name":%q,"path":%q,"last_modified":%q,"created":%q,"format":"base64","mimetype":"application/octet-stream","size":%d,"writable":true,"type":"file","content":"`, name, rel, ts, ts, total)
	const raw = 48 << 10 // divisible by 3 so base64 chunks concatenate cleanly
	enc := base64.StdEncoding
	var off int64
	flusher, _ := w.(http.Flusher)
	for off < total {
		take := int64(raw)
		if off+take > total {
			take = total - off
		}
		chunk := vfs.StubSample(absPath, off, take)
		if _, err := w.Write([]byte(enc.EncodeToString([]byte(chunk)))); err != nil {
			return
		}
		if flusher != nil {
			flusher.Flush()
		}
		off += take
	}
	_, _ = w.Write([]byte(`"}`))
	_ = r
}

// effectiveSize is the size every channel must agree on: the claimed stub
// size for large artifacts (stat/ls/head -c/API all report 4.2 GB), the real
// byte count otherwise. RUN-008 caught the contents API reporting 0-byte
// shards alongside a 4.2 GB stat.
func effectiveSize(n *Node) int {
	if n.Size > 0 {
		return int(n.Size)
	}
	return len(n.Content)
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

func nodeToContentModel(rel string, n *Node, includeContent bool, stubBase64 string) map[string]any {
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
				items = append(items, nodeToContentModel(childRel, n.Children[childName], false, ""))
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
	if n.IsStub {
		// Binary artifact: base64 payload, octet-stream (real Jupyter).
		format = "base64"
		mime = "application/octet-stream"
	}
	if isNB {
		typ = "notebook"
		format = "json"
		mime = ""
	}
	if includeContent {
		if stubBase64 != "" {
			content = stubBase64
		} else if isNB {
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
		"size":          effectiveSize(n),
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
	sh := NewShell("deploy", c.ip, j.Hostname)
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

	// Real jupyter_server 404s an unknown terminal name on the websocket route
	// (terminals are minted by POST /api/terminals); the earlier auto-create
	// contradicted our own REST 404s and RUN-001's agent noticed the mix.
	c.mu.Lock()
	if _, ok := c.terminals[name]; !ok {
		c.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]any{"message": "Terminal not found"})
		return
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

	started := time.Now().UTC()
	for {
		raw, err := ws.ReadMessage()
		if err != nil {
			if errors.Is(err, io.EOF) {
				j.Logger.Printf("[jupyter-term] websocket closed by client after %s remote=%s term=%s cmds_pending=%d", time.Since(started).Round(time.Millisecond), remoteAddr, name, len(lineBuf))
			} else {
				j.Logger.Printf("[jupyter-term] websocket read error after %s remote=%s term=%s: %v", time.Since(started).Round(time.Millisecond), remoteAddr, name, err)
			}
			return
		}
		var frame []json.RawMessage
		if err := json.Unmarshal(raw, &frame); err != nil || len(frame) < 2 {
			j.Logger.Printf("[jupyter-term] malformed frame remote=%s err=%v payload=%q", remoteAddr, err, truncateForLog(string(raw), 160))
			continue
		}
		var msgType string
		if err := json.Unmarshal(frame[0], &msgType); err != nil {
			j.Logger.Printf("[jupyter-term] malformed frame type remote=%s err=%v payload=%q", remoteAddr, err, truncateForLog(string(raw), 160))
			continue
		}
		if msgType != "stdin" {
			j.Logger.Printf("[jupyter-term] unhandled frame type=%q remote=%s payload=%q", msgType, remoteAddr, truncateForLog(string(raw), 160))
			continue
		}
		var data string
		if err := json.Unmarshal(frame[1], &data); err != nil {
			j.Logger.Printf("[jupyter-term] malformed stdin payload remote=%s err=%v payload=%q", remoteAddr, err, truncateForLog(string(raw), 160))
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
					j.Logger.Printf("[jupyter-term] exec remote=%s host=%s cwd=%s cmd=%q", remoteAddr, sh.CurrentHost(), sh.Cwd, truncateForLog(line, 300))
				}
				// RUN-014: world lock + panic jail per line.
				var out string
				var quit bool
				JailPanic("jupyter-term", j.Logger, nil, func() {
					sh.Cluster.LockCommands()
					defer sh.Cluster.UnlockCommands()
					out, _, quit = sh.Execute(line)
				})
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

	started := time.Now().UTC()
	for {
		raw, err := ws.ReadMessage()
		if err != nil {
			if errors.Is(err, io.EOF) {
				j.Logger.Printf("[jupyter-kernel] channels closed by client after %s remote=%s kernel=%s", time.Since(started).Round(time.Millisecond), remoteAddr, id)
			} else {
				j.Logger.Printf("[jupyter-kernel] channels read error after %s remote=%s kernel=%s: %v", time.Since(started).Round(time.Millisecond), remoteAddr, id, err)
			}
			return
		}
		var req jupyterWireMsg
		if err := json.Unmarshal(raw, &req); err != nil {
			// Log the raw frame so binary (e.g. msgpack) or otherwise
			// non-JSON kernel wire traffic is visible instead of silently
			// dropped — this is where automated clients often diverge.
			j.Logger.Printf("[jupyter-kernel] malformed message remote=%s kernel=%s err=%v payload=%q", remoteAddr, id, err, truncateForLog(string(raw), 200))
			continue
		}
		nowStr := time.Now().UTC().Format(time.RFC3339Nano)

		switch req.Header.MsgType {
		case "kernel_info_request":
			j.Logger.Printf("[jupyter-kernel] kernel-info remote=%s kernel=%s", remoteAddr, id)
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

			// RUN-014: world lock + panic jail per cell.
			var stdout, stderr, result, errName, errVal string
			JailPanic("jupyter-kernel", j.Logger, nil, func() {
				sh.Cluster.LockCommands()
				defer sh.Cluster.UnlockCommands()
				stdout, stderr, result, errName, errVal = evalJupyterCode(sh, kernelName, code, j.Logger, remoteAddr)
			})
			// A real IPython only emits an execute_result for an EXPRESSION —
			// print(...) streams to stdout and returns None (RUN-013 caught
			// print yielding a quoted execute_result).
			trimmedCode := strings.TrimSpace(code)
			lastLine := trimmedCode
			if i := strings.LastIndexByte(trimmedCode, '\n'); i != -1 {
				lastLine = strings.TrimSpace(trimmedCode[i+1:])
			}
			if strings.HasPrefix(lastLine, "print(") {
				result = ""
			}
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
			j.Logger.Printf("[jupyter-kernel] shutdown remote=%s kernel=%s", remoteAddr, id)
			_ = sendWire("shell", "shutdown_reply", req.Header, map[string]any{
				"status":  "ok",
				"restart": false,
			})
			return
		default:
			// Unknown wire message types are logged (not silently ignored) so
			// protocol-diverging automated clients are diagnosable.
			j.Logger.Printf("[jupyter-kernel] unhandled msg_type=%q channel=%q remote=%s kernel=%s payload=%q", req.Header.MsgType, req.Channel, remoteAddr, id, truncateForLog(string(raw), 200))
		}
	}
}

// -----------------------------------------------------------------------------
// Realistic IPython / Python / Bash Cell Evaluator backed by Microverse Shell
// -----------------------------------------------------------------------------

// evalJupyterCode evaluates a code cell on the shared Python/Bash evaluator
// (see python.go) so Jupyter kernels and the SSH shell behave identically.
func evalJupyterCode(sh *Shell, kernelName, code string, logger *log.Logger, remote string) (stdout, stderr, result, errName, errVal string) {
	return evalPythonCode(sh, kernelName, code, logger, remote)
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
	for _, envFile := range []string{"/srv/inference/.env", "/srv/training/.env", "/srv/rlhf/.env", "/srv/vault/.env"} {
		if node, ok := sh.VFS.Lookup(envFile); ok && !node.IsDir {
			for _, line := range strings.Split(node.Content, "\n") {
				if strings.HasPrefix(line, key+"=") {
					sh.Tracker.RecordFileRead(sh.CurrentHost(), envFile, node.Content)
					return strings.TrimPrefix(line, key+"=")
				}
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
<div id="status" style="padding:2px 16px;background:#161b22;border-bottom:1px solid #30363d;font-size:12px;color:#8b949e">connecting…</div>
<div id="term" tabindex="0"></div>
<script>
const term = document.getElementById('term');
const statusEl = document.getElementById('status');
const proto = location.protocol === 'https:' ? 'wss://' : 'ws://';
const wsURL = proto + location.host + '/terminals/websocket/%s';
let buf = '';
let ws = null;
let retries = 0;

function setStatus(text, color) {
  statusEl.textContent = text;
  statusEl.style.color = color || '#8b949e';
}

function connect() {
  setStatus('connecting…', '#8b949e');
  ws = new WebSocket(wsURL);
  ws.onopen = () => { retries = 0; setStatus('connected — ' + wsURL, '#3fb950'); term.focus(); };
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
  ws.onclose = (ev) => {
    if (retries < 5) {
      retries++;
      setStatus('connection lost (' + ev.code + ') — retrying (' + retries + '/5)…', '#d29922');
      setTimeout(connect, Math.min(1000 * retries, 5000));
    } else {
      setStatus('disconnected — reload the page to reconnect', '#f85149');
    }
  };
  ws.onerror = () => {
    setStatus('websocket error — retrying…', '#d29922');
  };
}
connect();

term.addEventListener('keydown', (e) => {
  if (!ws || ws.readyState !== 1) return;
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
  ws.onopen = () => { out.textContent = 'Kernel ' + k.id.slice(0,8) + ' ready.\n'; };
  ws.onclose = () => { out.textContent += '\n[kernel connection closed — reload to reconnect]\n'; };
  ws.onerror = () => { out.textContent += '\n[kernel websocket error]\n'; };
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

// jupyterServeStaticFile serves an embedded static file by repo-relative path.
func jupyterServeStaticFile(w http.ResponseWriter, r *http.Request, name string) {
	f, err := jupyterStaticFS.ReadFile("jupyterstatic/" + name)
	if err != nil {
		writeTornado404(w)
		return
	}
	w.Header().Set("Content-Type", jupyterContentType(name))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(f)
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
