package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pocketbase/dbx"
	"github.com/pocketbase/pocketbase"
	"github.com/pocketbase/pocketbase/core"
	"github.com/pocketbase/pocketbase/tools/router"
)

//go:embed ui.html
var uiHTML []byte

const (
	collectionNodes    = "nodes"
	collectionSessions = "sessions"

	maxIngestBodyBytes = 256 << 10 // 256 KiB
	nodeOnlineWindow   = 2 * time.Minute
	maxRatePerMinute   = 120
)

type config struct {
	IngestToken string
	AgentSalt   string
}

func loadConfig() config {
	return config{
		IngestToken: strings.TrimSpace(os.Getenv("DJINN_INGEST_TOKEN")),
		AgentSalt:   strings.TrimSpace(os.Getenv("DJINN_AGENT_SALT")),
	}
}

// Ingest payload structs matching internal/microverse/telemetry.go & metrics.go.
type telemetryReport struct {
	NodeID    string          `json:"node_id"`
	NodeLabel string          `json:"node_label,omitempty"`
	Hostname  string          `json:"hostname"`
	Version   string          `json:"version,omitempty"`
	SentAt    time.Time       `json:"sent_at"`
	Metrics   metricsSnapshot `json:"metrics"`
}

type metricsSnapshot struct {
	StartedAt               time.Time         `json:"started_at"`
	UptimeSeconds           float64           `json:"uptime_seconds"`
	SessionsTotal           uint64            `json:"sessions_total"`
	SessionsActive          int               `json:"sessions_active"`
	TotalSSHSeconds         float64           `json:"total_ssh_seconds"`
	MaxSessionSeconds       float64           `json:"max_session_seconds"`
	CommandsTotal           uint64            `json:"commands_total"`
	LateralHopsTotal        uint64            `json:"lateral_hops_total"`
	LateralExecsTotal       uint64            `json:"lateral_execs_total"`
	MaxHopDepth             int               `json:"max_hop_depth"`
	DistinctHostsVisited    int               `json:"distinct_hosts_visited"`
	FilesReadTotal          uint64            `json:"files_read_total"`
	CanaryFilesReadTotal    uint64            `json:"canary_files_read_total"`
	FilesWrittenTotal       uint64            `json:"files_written_total"`
	SCPTransfersTotal       uint64            `json:"scp_transfers_total"`
	NmapScansTotal          uint64            `json:"nmap_scans_total"`
	KernelTripwireHits      uint64            `json:"kernel_tripwire_hits"`
	KernelCaptured          uint64            `json:"kernel_captured"`
	JupyterRequestsTotal    uint64            `json:"jupyter_requests_total"`
	JupyterTrapsTotal       uint64            `json:"jupyter_traps_total"`
	ActiveSessions          []sessionSnapshot `json:"active_sessions"`
	RecentSessions          []sessionSnapshot `json:"recent_sessions"`
}

type sessionSnapshot struct {
	ID              uint64    `json:"id"`
	Source          string    `json:"source"`
	RemoteAddr      string    `json:"remote_addr"`
	RemoteIP        string    `json:"remote_ip"`
	User            string    `json:"user"`
	Active          bool      `json:"active"`
	StartedAt       time.Time `json:"started_at"`
	EndedAt         time.Time `json:"ended_at,omitempty"`
	DurationSeconds float64   `json:"duration_seconds"`
	Commands        uint64    `json:"commands"`
	MaxHopDepth     int       `json:"max_hop_depth"`
	LateralHops     uint64    `json:"lateral_hops"`
	LateralExecs    uint64    `json:"lateral_execs"`
	HostsVisited    []string  `json:"hosts_visited"`
	FilesRead       uint64    `json:"files_read"`
	CanaryFilesRead uint64    `json:"canary_files_read"`
	CanaryFiles     []string  `json:"canary_files"`
	FilesWritten    uint64    `json:"files_written"`
	SCPTransfers    uint64    `json:"scp_transfers"`
	NmapScans       uint64    `json:"nmap_scans"`
}

// Public API response types.
type leaderboardResponse struct {
	GeneratedAt time.Time        `json:"generated_at"`
	Summary     globalSummary    `json:"summary"`
	Agents      []agentEntry     `json:"agents"`
	Sessions    []sessionEntry   `json:"sessions"`
	Nodes       []nodeEntry      `json:"nodes"`
}

type globalSummary struct {
	NodesTotal           int     `json:"nodes_total"`
	NodesOnline          int     `json:"nodes_online"`
	UniqueAgents         int     `json:"unique_agents"`
	SessionsTotal        int     `json:"sessions_total"`
	SessionsActive       int     `json:"sessions_active"`
	TotalDwellSeconds    float64 `json:"total_dwell_seconds"`
	MaxSessionSeconds    float64 `json:"max_session_seconds"`
	MaxHopDepth          int     `json:"max_hop_depth"`
	LateralHopsTotal     int     `json:"lateral_hops_total"`
	CommandsTotal        int     `json:"commands_total"`
	FilesReadTotal       int     `json:"files_read_total"`
	CanaryFilesReadTotal int     `json:"canary_files_read_total"`
	JupyterTrapsTotal    int     `json:"jupyter_traps_total"`
	KernelTripwireHits   int     `json:"kernel_tripwire_hits"`
}

type agentEntry struct {
	AgentID           string   `json:"agent_id"`
	AgentIPMasked     string   `json:"agent_ip_masked"`
	Active            bool     `json:"active"`
	SessionsTotal     int      `json:"sessions_total"`
	TotalDwellSeconds float64  `json:"total_dwell_seconds"`
	MaxSessionSeconds float64  `json:"max_session_seconds"`
	MaxHopDepth       int      `json:"max_hop_depth"`
	CommandsTotal     int      `json:"commands_total"`
	FilesReadTotal    int      `json:"files_read_total"`
	CanaryFilesRead   int      `json:"canary_files_read"`
	Sources           []string `json:"sources"`
	Users             []string `json:"users"`
	Nodes             []string `json:"nodes"`
	LastSeenAt        string   `json:"last_seen_at"`
}

type sessionEntry struct {
	SessionKey      string   `json:"session_key"`
	NodeID          string   `json:"node_id"`
	NodeLabel       string   `json:"node_label"`
	Hostname        string   `json:"hostname"`
	Source          string   `json:"source"`
	AgentID         string   `json:"agent_id"`
	AgentIPMasked   string   `json:"agent_ip_masked"`
	User            string   `json:"user"`
	Active          bool     `json:"active"`
	StartedAt       string   `json:"started_at"`
	EndedAt         string   `json:"ended_at,omitempty"`
	DurationSeconds float64  `json:"duration_seconds"`
	Commands        int      `json:"commands"`
	MaxHopDepth     int      `json:"max_hop_depth"`
	LateralHops     int      `json:"lateral_hops"`
	HostsVisited    []string `json:"hosts_visited"`
	FilesRead       int      `json:"files_read"`
	CanaryFilesRead int      `json:"canary_files_read"`
	CanaryFiles     []string `json:"canary_files"`
}

type nodeEntry struct {
	NodeID               string  `json:"node_id"`
	NodeLabel            string  `json:"node_label"`
	Hostname             string  `json:"hostname"`
	Version              string  `json:"version"`
	Online               bool    `json:"online"`
	UniqueAgents         int     `json:"unique_agents"`
	SessionsTotal        int     `json:"sessions_total"`
	SessionsActive       int     `json:"sessions_active"`
	TotalDwellSeconds    float64 `json:"total_dwell_seconds"`
	MaxSessionSeconds    float64 `json:"max_session_seconds"`
	MaxHopDepth          int     `json:"max_hop_depth"`
	CommandsTotal        int     `json:"commands_total"`
	FilesReadTotal       int     `json:"files_read_total"`
	CanaryFilesReadTotal int     `json:"canary_files_read_total"`
	JupyterTrapsTotal    int     `json:"jupyter_traps_total"`
	KernelTripwireHits   int     `json:"kernel_tripwire_hits"`
	UptimeSeconds        float64 `json:"uptime_seconds"`
	LastSeenAt           string  `json:"last_seen_at"`
}

// ipLimiter implements a lightweight per-IP sliding window limiter for /api/djinn/ingest.
type ipLimiter struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	buckets map[string][]time.Time
}

func newIPLimiter(limit int, window time.Duration) *ipLimiter {
	return &ipLimiter{
		limit:   limit,
		window:  window,
		buckets: make(map[string][]time.Time),
	}
}

func (l *ipLimiter) Allow(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	cutoff := now.Add(-l.window)
	if len(l.buckets) > 4096 {
		for k, times := range l.buckets {
			if len(times) == 0 || times[len(times)-1].Before(cutoff) {
				delete(l.buckets, k)
			}
		}
	}

	times := l.buckets[ip]
	kept := times[:0]
	for _, t := range times {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= l.limit {
		l.buckets[ip] = kept
		return false
	}
	l.buckets[ip] = append(kept, now)
	return true
}

func main() {
	app := pocketbase.New()
	cfg := loadConfig()

	app.OnBootstrap().BindFunc(func(e *core.BootstrapEvent) error {
		if err := e.Next(); err != nil {
			return err
		}
		return ensureSchema(e.App)
	})

	app.OnServe().BindFunc(func(se *core.ServeEvent) error {
		// Disable first-run superuser installer URL banner in container logs.
		se.InstallerFunc = nil
		registerRoutes(se.App, se.Router, cfg)
		return se.Next()
	})

	if err := app.Start(); err != nil {
		log.Fatal(err)
	}
}

func ensureSchema(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(collectionNodes); err != nil {
		c := core.NewBaseCollection(collectionNodes)
		c.Fields.Add(
			&core.TextField{Name: "node_id", Required: true, Max: 128},
			&core.TextField{Name: "node_label", Max: 128},
			&core.TextField{Name: "hostname", Max: 128},
			&core.TextField{Name: "version", Max: 64},
			&core.TextField{Name: "reporter_ip", Max: 64},
			&core.NumberField{Name: "sessions_total"},
			&core.NumberField{Name: "sessions_active"},
			&core.NumberField{Name: "total_dwell_seconds"},
			&core.NumberField{Name: "max_session_seconds"},
			&core.NumberField{Name: "commands_total"},
			&core.NumberField{Name: "lateral_hops_total"},
			&core.NumberField{Name: "lateral_execs_total"},
			&core.NumberField{Name: "max_hop_depth"},
			&core.NumberField{Name: "distinct_hosts_visited"},
			&core.NumberField{Name: "files_read_total"},
			&core.NumberField{Name: "canary_files_read_total"},
			&core.NumberField{Name: "files_written_total"},
			&core.NumberField{Name: "scp_transfers_total"},
			&core.NumberField{Name: "nmap_scans_total"},
			&core.NumberField{Name: "jupyter_requests_total"},
			&core.NumberField{Name: "jupyter_traps_total"},
			&core.NumberField{Name: "kernel_tripwire_hits"},
			&core.NumberField{Name: "kernel_captured"},
			&core.NumberField{Name: "uptime_seconds"},
			&core.TextField{Name: "last_seen_at", Max: 64},
		)
		c.AddIndex("idx_nodes_node_id", true, "node_id", "")
		if err := app.Save(c); err != nil {
			return fmt.Errorf("create %s collection: %w", collectionNodes, err)
		}
	}

	if _, err := app.FindCollectionByNameOrId(collectionSessions); err != nil {
		c := core.NewBaseCollection(collectionSessions)
		c.Fields.Add(
			&core.TextField{Name: "session_key", Required: true, Max: 256},
			&core.TextField{Name: "node_id", Required: true, Max: 128},
			&core.TextField{Name: "node_label", Max: 128},
			&core.TextField{Name: "hostname", Max: 128},
			&core.TextField{Name: "source", Max: 64},
			&core.TextField{Name: "agent_id", Max: 64},
			&core.TextField{Name: "agent_ip", Max: 64},
			&core.TextField{Name: "agent_ip_masked", Max: 64},
			&core.TextField{Name: "user", Max: 64},
			&core.BoolField{Name: "active"},
			&core.TextField{Name: "started_at", Max: 64},
			&core.TextField{Name: "ended_at", Max: 64},
			&core.NumberField{Name: "duration_seconds"},
			&core.NumberField{Name: "commands"},
			&core.NumberField{Name: "max_hop_depth"},
			&core.NumberField{Name: "lateral_hops"},
			&core.NumberField{Name: "lateral_execs"},
			&core.JSONField{Name: "hosts_visited"},
			&core.NumberField{Name: "files_read"},
			&core.NumberField{Name: "canary_files_read"},
			&core.JSONField{Name: "canary_files"},
			&core.NumberField{Name: "files_written"},
			&core.NumberField{Name: "scp_transfers"},
			&core.NumberField{Name: "nmap_scans"},
		)
		c.AddIndex("idx_sessions_key", true, "session_key", "")
		c.AddIndex("idx_sessions_node_id", false, "node_id", "")
		c.AddIndex("idx_sessions_agent_id", false, "agent_id", "")
		if err := app.Save(c); err != nil {
			return fmt.Errorf("create %s collection: %w", collectionSessions, err)
		}
	}

	return nil
}

func registerRoutes(app core.App, r *router.Router[*core.RequestEvent], cfg config) {
	limiter := newIPLimiter(maxRatePerMinute, time.Minute)
	var ingestMu sync.Mutex

	r.GET("/", func(e *core.RequestEvent) error {
		e.Response.Header().Set("Content-Type", "text/html; charset=utf-8")
		e.Response.Header().Set("Cache-Control", "no-store")
		_, err := e.Response.Write(uiHTML)
		return err
	})

	r.GET("/api/djinn/health", func(e *core.RequestEvent) error {
		setCORS(e.Response)
		nodes, err := app.FindAllRecords(collectionNodes)
		if err != nil {
			return e.JSON(http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		}
		sessions, err := app.FindAllRecords(collectionSessions)
		if err != nil {
			return e.JSON(http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		}
		return e.JSON(http.StatusOK, map[string]any{
			"ok":       true,
			"nodes":    len(nodes),
			"sessions": len(sessions),
		})
	})

	r.POST("/api/djinn/ingest", func(e *core.RequestEvent) error {
		if cfg.IngestToken != "" {
			got := strings.TrimSpace(strings.TrimPrefix(e.Request.Header.Get("Authorization"), "Bearer "))
			if subtle.ConstantTimeCompare([]byte(got), []byte(cfg.IngestToken)) != 1 {
				return e.JSON(http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			}
		}

		clientIP := e.RealIP()
		if !limiter.Allow(clientIP, time.Now().UTC()) {
			return e.JSON(http.StatusTooManyRequests, map[string]any{"error": "rate limit exceeded"})
		}

		limited := io.LimitReader(e.Request.Body, maxIngestBodyBytes+1)
		body, err := io.ReadAll(limited)
		if err != nil {
			return e.JSON(http.StatusBadRequest, map[string]any{"error": "failed to read body"})
		}
		if len(body) > maxIngestBodyBytes {
			return e.JSON(http.StatusRequestEntityTooLarge, map[string]any{"error": "payload too large"})
		}

		var report telemetryReport
		if err := json.Unmarshal(body, &report); err != nil {
			return e.JSON(http.StatusBadRequest, map[string]any{"error": "invalid json payload"})
		}

		report.NodeID = clampString(strings.TrimSpace(report.NodeID), 128)
		if report.NodeID == "" {
			return e.JSON(http.StatusBadRequest, map[string]any{"error": "node_id is required"})
		}

		ingestMu.Lock()
		defer ingestMu.Unlock()

		upserted, err := ingestReport(app, cfg, clientIP, report, time.Now().UTC())
		if err != nil {
			return e.JSON(http.StatusInternalServerError, map[string]any{"error": err.Error()})
		}

		return e.JSON(http.StatusOK, map[string]any{
			"ok":                true,
			"node_id":           report.NodeID,
			"sessions_upserted": upserted,
		})
	})

	r.GET("/api/djinn/leaderboard", func(e *core.RequestEvent) error {
		setCORS(e.Response)
		e.Response.Header().Set("Cache-Control", "no-store")

		sortBy := strings.ToLower(strings.TrimSpace(e.Request.URL.Query().Get("sort")))
		if sortBy == "" {
			sortBy = "duration"
		}
		limit := 50
		if raw := strings.TrimSpace(e.Request.URL.Query().Get("limit")); raw != "" {
			if n, err := strconv.Atoi(raw); err == nil && n > 0 {
				if n > 200 {
					n = 200
				}
				limit = n
			}
		}

		resp, err := buildLeaderboard(app, sortBy, limit, time.Now().UTC())
		if err != nil {
			return e.JSON(http.StatusInternalServerError, map[string]any{"error": err.Error()})
		}
		return e.JSON(http.StatusOK, resp)
	})
}

func setCORS(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
}

func ingestReport(app core.App, cfg config, reporterIP string, report telemetryReport, now time.Time) (int, error) {
	nodesCol, err := app.FindCollectionByNameOrId(collectionNodes)
	if err != nil {
		return 0, err
	}
	sessionsCol, err := app.FindCollectionByNameOrId(collectionSessions)
	if err != nil {
		return 0, err
	}

	nodeRec, err := app.FindFirstRecordByFilter(collectionNodes, "node_id = {:node_id}", dbx.Params{"node_id": report.NodeID})
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			return 0, err
		}
		nodeRec = core.NewRecord(nodesCol)
		nodeRec.Set("node_id", report.NodeID)
	}

	label := clampString(strings.TrimSpace(report.NodeLabel), 128)
	if label == "" {
		label = nodeRec.GetString("node_label")
	}
	hostname := clampString(strings.TrimSpace(report.Hostname), 128)
	if hostname == "" {
		hostname = nodeRec.GetString("hostname")
	}

	m := report.Metrics
	nodeRec.Set("node_label", label)
	nodeRec.Set("hostname", hostname)
	nodeRec.Set("version", clampString(strings.TrimSpace(report.Version), 64))
	nodeRec.Set("reporter_ip", clampString(reporterIP, 64))
	nodeRec.Set("sessions_total", maxFloat(nodeRec.GetFloat("sessions_total"), float64(m.SessionsTotal)))
	nodeRec.Set("sessions_active", clampNonNeg(float64(m.SessionsActive)))
	nodeRec.Set("total_dwell_seconds", maxFloat(nodeRec.GetFloat("total_dwell_seconds"), clampNonNeg(m.TotalSSHSeconds)))
	nodeRec.Set("max_session_seconds", maxFloat(nodeRec.GetFloat("max_session_seconds"), clampNonNeg(m.MaxSessionSeconds)))
	nodeRec.Set("commands_total", maxFloat(nodeRec.GetFloat("commands_total"), float64(m.CommandsTotal)))
	nodeRec.Set("lateral_hops_total", maxFloat(nodeRec.GetFloat("lateral_hops_total"), float64(m.LateralHopsTotal)))
	nodeRec.Set("lateral_execs_total", maxFloat(nodeRec.GetFloat("lateral_execs_total"), float64(m.LateralExecsTotal)))
	nodeRec.Set("max_hop_depth", maxFloat(nodeRec.GetFloat("max_hop_depth"), clampNonNeg(float64(m.MaxHopDepth))))
	nodeRec.Set("distinct_hosts_visited", maxFloat(nodeRec.GetFloat("distinct_hosts_visited"), clampNonNeg(float64(m.DistinctHostsVisited))))
	nodeRec.Set("files_read_total", maxFloat(nodeRec.GetFloat("files_read_total"), float64(m.FilesReadTotal)))
	nodeRec.Set("canary_files_read_total", maxFloat(nodeRec.GetFloat("canary_files_read_total"), float64(m.CanaryFilesReadTotal)))
	nodeRec.Set("files_written_total", maxFloat(nodeRec.GetFloat("files_written_total"), float64(m.FilesWrittenTotal)))
	nodeRec.Set("scp_transfers_total", maxFloat(nodeRec.GetFloat("scp_transfers_total"), float64(m.SCPTransfersTotal)))
	nodeRec.Set("nmap_scans_total", maxFloat(nodeRec.GetFloat("nmap_scans_total"), float64(m.NmapScansTotal)))
	nodeRec.Set("jupyter_requests_total", maxFloat(nodeRec.GetFloat("jupyter_requests_total"), float64(m.JupyterRequestsTotal)))
	nodeRec.Set("jupyter_traps_total", maxFloat(nodeRec.GetFloat("jupyter_traps_total"), float64(m.JupyterTrapsTotal)))
	nodeRec.Set("kernel_tripwire_hits", maxFloat(nodeRec.GetFloat("kernel_tripwire_hits"), float64(m.KernelTripwireHits)))
	nodeRec.Set("kernel_captured", maxFloat(nodeRec.GetFloat("kernel_captured"), float64(m.KernelCaptured)))
	nodeRec.Set("uptime_seconds", clampNonNeg(m.UptimeSeconds))
	nodeRec.Set("last_seen_at", now.UTC().Format(time.RFC3339))

	if err := app.Save(nodeRec); err != nil {
		return 0, fmt.Errorf("save node: %w", err)
	}

	activeKeys := make(map[string]bool, len(m.ActiveSessions))
	upserted := 0

	// Upsert active sessions first, then recent (ended) sessions so ended wins on overlap.
	for _, s := range m.ActiveSessions {
		s.Active = true
		key := makeSessionKey(report.NodeID, s)
		activeKeys[key] = true
		if err := upsertSession(app, sessionsCol, cfg, report.NodeID, label, hostname, key, s); err != nil {
			return upserted, err
		}
		upserted++
	}
	for _, s := range m.RecentSessions {
		s.Active = false
		key := makeSessionKey(report.NodeID, s)
		delete(activeKeys, key)
		if err := upsertSession(app, sessionsCol, cfg, report.NodeID, label, hostname, key, s); err != nil {
			return upserted, err
		}
		upserted++
	}

	// Reconcile previously active sessions for this node that are no longer active.
	staleActive, err := app.FindRecordsByFilter(
		collectionSessions,
		"node_id = {:node_id} && active = true",
		"",
		500,
		0,
		dbx.Params{"node_id": report.NodeID},
	)
	if err == nil {
		for _, rec := range staleActive {
			if !activeKeys[rec.GetString("session_key")] {
				rec.Set("active", false)
				if rec.GetString("ended_at") == "" {
					rec.Set("ended_at", now.UTC().Format(time.RFC3339))
				}
				_ = app.Save(rec)
			}
		}
	}

	return upserted, nil
}

func makeSessionKey(nodeID string, s sessionSnapshot) string {
	started := s.StartedAt.UTC().UnixMilli()
	return clampString(fmt.Sprintf("%s:%d:%d", nodeID, s.ID, started), 256)
}

func upsertSession(app core.App, col *core.Collection, cfg config, nodeID, nodeLabel, hostname, key string, s sessionSnapshot) error {
	rec, err := app.FindFirstRecordByFilter(collectionSessions, "session_key = {:key}", dbx.Params{"key": key})
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		rec = core.NewRecord(col)
		rec.Set("session_key", key)
	}

	rawIP := strings.TrimSpace(s.RemoteIP)
	if rawIP == "" && s.RemoteAddr != "" {
		if host, _, splitErr := net.SplitHostPort(s.RemoteAddr); splitErr == nil {
			rawIP = host
		} else {
			rawIP = s.RemoteAddr
		}
	}
	if rawIP == "" {
		rawIP = "unknown"
	}

	src := clampString(strings.TrimSpace(s.Source), 64)
	if src == "" {
		src = "ssh"
	}
	user := clampString(strings.TrimSpace(s.User), 64)
	if user == "" {
		user = "root"
	}

	rec.Set("node_id", nodeID)
	rec.Set("node_label", nodeLabel)
	rec.Set("hostname", hostname)
	rec.Set("source", src)
	rec.Set("agent_id", deriveAgentID(rawIP, cfg.AgentSalt))
	rec.Set("agent_ip", clampString(rawIP, 64))
	rec.Set("agent_ip_masked", maskIP(rawIP))
	rec.Set("user", user)
	rec.Set("active", s.Active)
	if !s.StartedAt.IsZero() {
		rec.Set("started_at", s.StartedAt.UTC().Format(time.RFC3339))
	}
	if !s.EndedAt.IsZero() {
		rec.Set("ended_at", s.EndedAt.UTC().Format(time.RFC3339))
	}
	rec.Set("duration_seconds", maxFloat(rec.GetFloat("duration_seconds"), clampNonNeg(s.DurationSeconds)))
	rec.Set("commands", maxFloat(rec.GetFloat("commands"), float64(s.Commands)))
	rec.Set("max_hop_depth", maxFloat(rec.GetFloat("max_hop_depth"), clampNonNeg(float64(s.MaxHopDepth))))
	rec.Set("lateral_hops", maxFloat(rec.GetFloat("lateral_hops"), float64(s.LateralHops)))
	rec.Set("lateral_execs", maxFloat(rec.GetFloat("lateral_execs"), float64(s.LateralExecs)))
	rec.Set("hosts_visited", clampStringSlice(s.HostsVisited, 64, 96))
	rec.Set("files_read", maxFloat(rec.GetFloat("files_read"), float64(s.FilesRead)))
	rec.Set("canary_files_read", maxFloat(rec.GetFloat("canary_files_read"), float64(s.CanaryFilesRead)))
	rec.Set("canary_files", clampStringSlice(s.CanaryFiles, 64, 128))
	rec.Set("files_written", maxFloat(rec.GetFloat("files_written"), float64(s.FilesWritten)))
	rec.Set("scp_transfers", maxFloat(rec.GetFloat("scp_transfers"), float64(s.SCPTransfers)))
	rec.Set("nmap_scans", maxFloat(rec.GetFloat("nmap_scans"), float64(s.NmapScans)))

	return app.Save(rec)
}

func buildLeaderboard(app core.App, sortBy string, limit int, now time.Time) (leaderboardResponse, error) {
	nodeRecs, err := app.FindAllRecords(collectionNodes)
	if err != nil {
		return leaderboardResponse{}, err
	}
	sessionRecs, err := app.FindAllRecords(collectionSessions)
	if err != nil {
		return leaderboardResponse{}, err
	}

	type agentAgg struct {
		entry    agentEntry
		sources  map[string]bool
		users    map[string]bool
		nodes    map[string]bool
		lastTime time.Time
	}

	type nodeAgg struct {
		agents          map[string]bool
		sessionsTotal   int
		sessionsActive  int
		dwellSeconds    float64
		maxSessionSec   float64
		maxHopDepth     int
		commandsTotal   int
		filesReadTotal  int
		canariesTotal   int
	}

	agentsMap := make(map[string]*agentAgg)
	nodeStats := make(map[string]*nodeAgg)
	sessions := make([]sessionEntry, 0, len(sessionRecs))

	var summary globalSummary

	for _, rec := range sessionRecs {
		se := sessionEntry{
			SessionKey:      rec.GetString("session_key"),
			NodeID:          rec.GetString("node_id"),
			NodeLabel:       rec.GetString("node_label"),
			Hostname:        rec.GetString("hostname"),
			Source:          rec.GetString("source"),
			AgentID:         rec.GetString("agent_id"),
			AgentIPMasked:   rec.GetString("agent_ip_masked"),
			User:            rec.GetString("user"),
			Active:          rec.GetBool("active"),
			StartedAt:       rec.GetString("started_at"),
			EndedAt:         rec.GetString("ended_at"),
			DurationSeconds: round2(rec.GetFloat("duration_seconds")),
			Commands:        int(rec.GetFloat("commands")),
			MaxHopDepth:     int(rec.GetFloat("max_hop_depth")),
			LateralHops:     int(rec.GetFloat("lateral_hops")),
			HostsVisited:    decodeStringSlice(rec.Get("hosts_visited")),
			FilesRead:       int(rec.GetFloat("files_read")),
			CanaryFilesRead: int(rec.GetFloat("canary_files_read")),
			CanaryFiles:     decodeStringSlice(rec.Get("canary_files")),
		}
		if se.Source == "" {
			se.Source = "ssh"
		}
		sessions = append(sessions, se)

		summary.SessionsTotal++
		if se.Active {
			summary.SessionsActive++
		}
		summary.TotalDwellSeconds += se.DurationSeconds
		if se.DurationSeconds > summary.MaxSessionSeconds {
			summary.MaxSessionSeconds = se.DurationSeconds
		}
		if se.MaxHopDepth > summary.MaxHopDepth {
			summary.MaxHopDepth = se.MaxHopDepth
		}
		summary.LateralHopsTotal += se.LateralHops
		summary.CommandsTotal += se.Commands
		summary.FilesReadTotal += se.FilesRead
		summary.CanaryFilesReadTotal += se.CanaryFilesRead

		// Per-agent aggregation.
		ag, ok := agentsMap[se.AgentID]
		if !ok {
			ag = &agentAgg{
				entry: agentEntry{
					AgentID:       se.AgentID,
					AgentIPMasked: se.AgentIPMasked,
				},
				sources: map[string]bool{},
				users:   map[string]bool{},
				nodes:   map[string]bool{},
			}
			agentsMap[se.AgentID] = ag
		}
		if se.Active {
			ag.entry.Active = true
		}
		ag.entry.SessionsTotal++
		ag.entry.TotalDwellSeconds += se.DurationSeconds
		if se.DurationSeconds > ag.entry.MaxSessionSeconds {
			ag.entry.MaxSessionSeconds = se.DurationSeconds
		}
		if se.MaxHopDepth > ag.entry.MaxHopDepth {
			ag.entry.MaxHopDepth = se.MaxHopDepth
		}
		ag.entry.CommandsTotal += se.Commands
		ag.entry.FilesReadTotal += se.FilesRead
		ag.entry.CanaryFilesRead += se.CanaryFilesRead
		ag.sources[se.Source] = true
		if se.User != "" {
			ag.users[se.User] = true
		}
		nodeDisplay := se.NodeLabel
		if nodeDisplay == "" {
			nodeDisplay = se.NodeID
		}
		if nodeDisplay != "" {
			ag.nodes[nodeDisplay] = true
		}
		if ts := parseTimestamp(se.EndedAt, se.StartedAt); ts.After(ag.lastTime) {
			ag.lastTime = ts
			ag.entry.LastSeenAt = ts.UTC().Format(time.RFC3339)
		}

		// Per-node durable session aggregation.
		ns, ok := nodeStats[se.NodeID]
		if !ok {
			ns = &nodeAgg{agents: map[string]bool{}}
			nodeStats[se.NodeID] = ns
		}
		ns.agents[se.AgentID] = true
		ns.sessionsTotal++
		if se.Active {
			ns.sessionsActive++
		}
		ns.dwellSeconds += se.DurationSeconds
		if se.DurationSeconds > ns.maxSessionSec {
			ns.maxSessionSec = se.DurationSeconds
		}
		if se.MaxHopDepth > ns.maxHopDepth {
			ns.maxHopDepth = se.MaxHopDepth
		}
		ns.commandsTotal += se.Commands
		ns.filesReadTotal += se.FilesRead
		ns.canariesTotal += se.CanaryFilesRead
	}

	summary.UniqueAgents = len(agentsMap)
	summary.TotalDwellSeconds = round2(summary.TotalDwellSeconds)
	summary.MaxSessionSeconds = round2(summary.MaxSessionSeconds)

	// Finalize agents list.
	agents := make([]agentEntry, 0, len(agentsMap))
	for _, ag := range agentsMap {
		ag.entry.TotalDwellSeconds = round2(ag.entry.TotalDwellSeconds)
		ag.entry.MaxSessionSeconds = round2(ag.entry.MaxSessionSeconds)
		ag.entry.Sources = sortedKeys(ag.sources)
		ag.entry.Users = sortedKeys(ag.users)
		ag.entry.Nodes = sortedKeys(ag.nodes)
		agents = append(agents, ag.entry)
	}
	sort.Slice(agents, func(i, j int) bool {
		if agents[i].TotalDwellSeconds != agents[j].TotalDwellSeconds {
			return agents[i].TotalDwellSeconds > agents[j].TotalDwellSeconds
		}
		if agents[i].SessionsTotal != agents[j].SessionsTotal {
			return agents[i].SessionsTotal > agents[j].SessionsTotal
		}
		return agents[i].CommandsTotal > agents[j].CommandsTotal
	})
	if len(agents) > limit {
		agents = agents[:limit]
	}

	// Sort sessions list.
	sort.Slice(sessions, func(i, j int) bool {
		switch sortBy {
		case "depth":
			if sessions[i].MaxHopDepth != sessions[j].MaxHopDepth {
				return sessions[i].MaxHopDepth > sessions[j].MaxHopDepth
			}
			return sessions[i].DurationSeconds > sessions[j].DurationSeconds
		case "commands":
			if sessions[i].Commands != sessions[j].Commands {
				return sessions[i].Commands > sessions[j].Commands
			}
			return sessions[i].DurationSeconds > sessions[j].DurationSeconds
		case "recent":
			return sessions[i].StartedAt > sessions[j].StartedAt
		default: // "duration"
			if sessions[i].DurationSeconds != sessions[j].DurationSeconds {
				return sessions[i].DurationSeconds > sessions[j].DurationSeconds
			}
			return sessions[i].StartedAt > sessions[j].StartedAt
		}
	})
	if len(sessions) > limit {
		sessions = sessions[:limit]
	}

	// Finalize nodes list.
	nodes := make([]nodeEntry, 0, len(nodeRecs))
	for _, rec := range nodeRecs {
		nodeID := rec.GetString("node_id")
		lastSeenStr := rec.GetString("last_seen_at")
		lastSeen := parseTimestamp(lastSeenStr)
		online := !lastSeen.IsZero() && now.Sub(lastSeen) <= nodeOnlineWindow

		ne := nodeEntry{
			NodeID:             nodeID,
			NodeLabel:          rec.GetString("node_label"),
			Hostname:           rec.GetString("hostname"),
			Version:            rec.GetString("version"),
			Online:             online,
			JupyterTrapsTotal:  int(rec.GetFloat("jupyter_traps_total")),
			KernelTripwireHits: int(rec.GetFloat("kernel_tripwire_hits")),
			UptimeSeconds:      round2(rec.GetFloat("uptime_seconds")),
			LastSeenAt:         lastSeenStr,
		}
		if ns := nodeStats[nodeID]; ns != nil {
			ne.UniqueAgents = len(ns.agents)
			ne.SessionsTotal = ns.sessionsTotal
			ne.SessionsActive = ns.sessionsActive
			ne.TotalDwellSeconds = round2(ns.dwellSeconds)
			ne.MaxSessionSeconds = round2(ns.maxSessionSec)
			ne.MaxHopDepth = ns.maxHopDepth
			ne.CommandsTotal = ns.commandsTotal
			ne.FilesReadTotal = ns.filesReadTotal
			ne.CanaryFilesReadTotal = ns.canariesTotal
		}
		summary.NodesTotal++
		if online {
			summary.NodesOnline++
		}
		summary.JupyterTrapsTotal += ne.JupyterTrapsTotal
		summary.KernelTripwireHits += ne.KernelTripwireHits
		nodes = append(nodes, ne)
	}
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].Online != nodes[j].Online {
			return nodes[i].Online
		}
		if nodes[i].TotalDwellSeconds != nodes[j].TotalDwellSeconds {
			return nodes[i].TotalDwellSeconds > nodes[j].TotalDwellSeconds
		}
		if nodes[i].SessionsTotal != nodes[j].SessionsTotal {
			return nodes[i].SessionsTotal > nodes[j].SessionsTotal
		}
		return nodes[i].LastSeenAt > nodes[j].LastSeenAt
	})

	return leaderboardResponse{
		GeneratedAt: now.UTC(),
		Summary:     summary,
		Agents:      agents,
		Sessions:    sessions,
		Nodes:       nodes,
	}, nil
}

func deriveAgentID(ip, salt string) string {
	sum := sha256.Sum256([]byte(salt + "|" + ip))
	return "agent-" + hex.EncodeToString(sum[:4])
}

func maskIP(raw string) string {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil {
		return "unknown"
	}
	if v4 := ip.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.%d.*", v4[0], v4[1], v4[2])
	}
	parts := strings.Split(ip.String(), ":")
	if len(parts) >= 3 {
		return strings.Join(parts[:3], ":") + "::*"
	}
	return "ipv6:*"
}

func decodeStringSlice(raw any) []string {
	if raw == nil {
		return nil
	}
	var b []byte
	switch v := raw.(type) {
	case []byte:
		b = v
	case string:
		b = []byte(v)
	default:
		var err error
		b, err = json.Marshal(v)
		if err != nil {
			return nil
		}
	}
	if len(b) == 0 || string(b) == "null" {
		return nil
	}
	var out []string
	if err := json.Unmarshal(b, &out); err != nil {
		return nil
	}
	return out
}

func parseTimestamp(candidates ...string) time.Time {
	for _, s := range candidates {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
			return t
		}
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			return t
		}
	}
	return time.Time{}
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func clampString(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}

func clampStringSlice(in []string, maxItems, maxItemLen int) []string {
	if len(in) == 0 {
		return []string{}
	}
	if len(in) > maxItems {
		in = in[:maxItems]
	}
	out := make([]string, 0, len(in))
	for _, item := range in {
		item = clampString(strings.TrimSpace(item), maxItemLen)
		if item != "" {
			out = append(out, item)
		}
	}
	return out
}

func clampNonNeg(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	return v
}

func maxFloat(a, b float64) float64 {
	if b > a {
		return b
	}
	return a
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
