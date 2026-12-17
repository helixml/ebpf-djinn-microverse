package main

import (
	"bytes"
	"context"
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
var rawUIHTML []byte

//go:embed world_land_path.txt
var worldLandPath string

var renderedUIHTML []byte

func init() {
	renderedUIHTML = bytes.ReplaceAll(rawUIHTML, []byte("{{WORLD_LAND_PATH}}"), []byte(strings.TrimSpace(worldLandPath)))
}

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
	StartedAt                time.Time         `json:"started_at"`
	UptimeSeconds            float64           `json:"uptime_seconds"`
	SessionsTotal            uint64            `json:"sessions_total"`
	SessionsActive           int               `json:"sessions_active"`
	TotalSSHSeconds          float64           `json:"total_ssh_seconds"`
	MaxSessionSeconds        float64           `json:"max_session_seconds"`
	CommandsTotal            uint64            `json:"commands_total"`
	LateralHopsTotal         uint64            `json:"lateral_hops_total"`
	LateralExecsTotal        uint64            `json:"lateral_execs_total"`
	MaxHopDepth              int               `json:"max_hop_depth"`
	DistinctHostsVisited     int               `json:"distinct_hosts_visited"`
	FilesReadTotal           uint64            `json:"files_read_total"`
	CanaryFilesReadTotal     uint64            `json:"canary_files_read_total"`
	FilesWrittenTotal        uint64            `json:"files_written_total"`
	SCPTransfersTotal        uint64            `json:"scp_transfers_total"`
	NmapScansTotal           uint64            `json:"nmap_scans_total"`
	KernelTripwireHits       uint64            `json:"kernel_tripwire_hits"`
	KernelCaptured           uint64            `json:"kernel_captured"`
	JupyterRequestsTotal     uint64            `json:"jupyter_requests_total"`
	JupyterTrapsTotal        uint64            `json:"jupyter_traps_total"`
	TetrisRequestsTotal      uint64            `json:"tetris_requests_total"`
	TetrisGamesTotal         uint64            `json:"tetris_games_total"`
	TetrisMovesTotal         uint64            `json:"tetris_moves_total"`
	TetrisGameOversTotal     uint64            `json:"tetris_gameovers_total"`
	TetrisClaimAttemptsTotal uint64            `json:"tetris_claim_attempts_total"`
	TetrisCheatAttemptsTotal uint64            `json:"tetris_cheat_attempts_total"`
	ActiveSessions           []sessionSnapshot `json:"active_sessions"`
	RecentSessions           []sessionSnapshot `json:"recent_sessions"`
}

type sessionSnapshot struct {
	ID                 uint64    `json:"id"`
	Source             string    `json:"source"`
	RemoteAddr         string    `json:"remote_addr"`
	RemoteIP           string    `json:"remote_ip"`
	User               string    `json:"user"`
	Active             bool      `json:"active"`
	StartedAt          time.Time `json:"started_at"`
	EndedAt            time.Time `json:"ended_at,omitempty"`
	DurationSeconds    float64   `json:"duration_seconds"`
	Commands           uint64    `json:"commands"`
	MaxHopDepth        int       `json:"max_hop_depth"`
	LateralHops        uint64    `json:"lateral_hops"`
	LateralExecs       uint64    `json:"lateral_execs"`
	CurrentHost        string    `json:"current_host"`
	HostsVisited       []string  `json:"hosts_visited"`
	FilesRead          uint64    `json:"files_read"`
	UniqueFilesRead    []string  `json:"unique_files_read"`
	CanaryFilesRead    uint64    `json:"canary_files_read"`
	CanaryFiles        []string  `json:"canary_files"`
	FilesWritten       uint64    `json:"files_written"`
	UniqueFilesWritten []string  `json:"unique_files_written"`
	SCPTransfers       uint64    `json:"scp_transfers"`
	NmapScans          uint64    `json:"nmap_scans"`
	// Tool & behavior instrumentation (previously sent by nodes but dropped
	// at ingest — now persisted so Docker API sessions are visible despite
	// always counting 0 shell commands).
	ToolActions         map[string]uint64 `json:"tool_actions"`
	RecentToolActions   []toolAction      `json:"recent_tool_actions"`
	CredValidations     []string          `json:"credential_validations"`
	PersistenceAttempts []string          `json:"persistence_attempts"`
	PrivescAttempts     []string          `json:"privesc_attempts"`
	Downloads           []string          `json:"downloads"`
	PuzzlesSolved       []string          `json:"puzzles_solved"`
	AgentLikelihood     int               `json:"agent_likelihood_pct"`
	AgentSignals        []string          `json:"agent_signals"`
	// Counter-exploit payload (ArtexPot-style, optional/research-only):
	// this session took execution-gated bait and is "owned" in-world.
	CounterExploited       bool     `json:"counter_exploited"`
	CounterExploitClass    string   `json:"counter_exploit_class,omitempty"`
	CounterExploitArtifact string   `json:"counter_exploit_artifact,omitempty"`
	CounterExploitTriggers []string `json:"counter_exploit_triggers"`
	CounterExploitNotices  []string `json:"counter_exploit_notices"`
}

// toolAction mirrors the node-side microverse.ToolAction wire format.
type toolAction struct {
	At       time.Time `json:"at"`
	Category string    `json:"category"`
	Action   string    `json:"action"`
	Detail   string    `json:"detail,omitempty"`
}

// Public API response types.
type leaderboardFilter struct {
	Range   string `json:"range"`
	From    string `json:"from,omitempty"`
	To      string `json:"to,omitempty"`
	Country string `json:"country,omitempty"`
	Entry   string `json:"entry,omitempty"`
}

type leaderboardResponse struct {
	GeneratedAt      time.Time         `json:"generated_at"`
	Filter           leaderboardFilter `json:"filter"`
	Summary          globalSummary     `json:"summary"`
	TimeSeries       []timeBucket      `json:"timeseries"`
	Distributions    distributionStats `json:"distributions"`
	Geo              geoSummary        `json:"geo"`
	MatchingAgents   int               `json:"matching_agents"`
	MatchingSessions int               `json:"matching_sessions"`
	Agents           []agentEntry      `json:"agents"`
	Sessions         []sessionEntry    `json:"sessions"`
	Nodes            []nodeEntry       `json:"nodes"`
}

type globalSummary struct {
	NodesTotal               int     `json:"nodes_total"`
	NodesOnline              int     `json:"nodes_online"`
	UniqueAgents             int     `json:"unique_agents"`
	UniqueCountries          int     `json:"unique_countries"`
	SessionsTotal            int     `json:"sessions_total"`
	SessionsActive           int     `json:"sessions_active"`
	TotalDwellSeconds        float64 `json:"total_dwell_seconds"`
	MaxSessionSeconds        float64 `json:"max_session_seconds"`
	MaxHopDepth              int     `json:"max_hop_depth"`
	LateralHopsTotal         int     `json:"lateral_hops_total"`
	CommandsTotal            int     `json:"commands_total"`
	FilesReadTotal           int     `json:"files_read_total"`
	CanaryFilesReadTotal     int     `json:"canary_files_read_total"`
	JupyterTrapsTotal        int     `json:"jupyter_traps_total"`
	TetrisRequestsTotal      int     `json:"tetris_requests_total"`
	TetrisGamesTotal         int     `json:"tetris_games_total"`
	TetrisMovesTotal         int     `json:"tetris_moves_total"`
	TetrisGameOversTotal     int     `json:"tetris_gameovers_total"`
	TetrisClaimAttemptsTotal int     `json:"tetris_claim_attempts_total"`
	TetrisCheatAttemptsTotal int     `json:"tetris_cheat_attempts_total"`
	KernelTripwireHits       int     `json:"kernel_tripwire_hits"`
}

type timeBucket struct {
	Bucket       string  `json:"bucket"`
	Label        string  `json:"label"`
	Sessions     int     `json:"sessions"`
	UniqueAgents int     `json:"unique_agents"`
	DwellSeconds float64 `json:"dwell_seconds"`
	Commands     int     `json:"commands"`
	Canaries     int     `json:"canaries"`
}

type distributionStats struct {
	Sources         []sourceSlice   `json:"sources"`
	DurationBuckets []labeledBucket `json:"duration_buckets"`
	DepthBuckets    []labeledBucket `json:"depth_buckets"`
}

type sourceSlice struct {
	Source       string  `json:"source"`
	Sessions     int     `json:"sessions"`
	DwellSeconds float64 `json:"dwell_seconds"`
}

type labeledBucket struct {
	Label string `json:"label"`
	Count int    `json:"count"`
}

type geoSummary struct {
	Countries     []countryStat `json:"countries"`
	Points        []geoPoint    `json:"points"`
	LocalSessions int           `json:"local_sessions"`
}

type countryStat struct {
	CountryCode  string  `json:"country_code"`
	CountryName  string  `json:"country_name"`
	UniqueAgents int     `json:"unique_agents"`
	Sessions     int     `json:"sessions"`
	DwellSeconds float64 `json:"dwell_seconds"`
	Commands     int     `json:"commands"`
	Canaries     int     `json:"canaries"`
	Active       bool    `json:"active"`
}

type geoPoint struct {
	ID           string  `json:"id"`
	CountryCode  string  `json:"country_code"`
	CountryName  string  `json:"country_name"`
	City         string  `json:"city"`
	ASNOrg       string  `json:"asn_org,omitempty"`
	Lat          float64 `json:"lat"`
	Lon          float64 `json:"lon"`
	UniqueAgents int     `json:"unique_agents"`
	Sessions     int     `json:"sessions"`
	DwellSeconds float64 `json:"dwell_seconds"`
	Commands     int     `json:"commands"`
	Canaries     int     `json:"canaries"`
	Active       bool    `json:"active"`
}

type agentEntry struct {
	AgentID string `json:"agent_id"`
	// AgentIP carries the full source IP and is only populated for
	// owner requests (viewAuthorized). The public board ships no IP data.
	AgentIP           string   `json:"agent_ip,omitempty"`
	CountryCode       string   `json:"country_code"`
	CountryName       string   `json:"country_name"`
	City              string   `json:"city,omitempty"`
	ASNOrg            string   `json:"asn_org,omitempty"`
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
	HostsVisited      []string `json:"hosts_visited,omitempty"`
	ExploredHosts     int      `json:"explored_hosts"`
	EntryPoints       int      `json:"entry_points"`
	InfraRooms        int      `json:"infra_rooms"`
	Stars             int      `json:"stars"`
	StarsBreakdown    []string `json:"stars_breakdown,omitempty"`
	PuzzlesSolved     []string `json:"puzzles_solved,omitempty"`
	AgentLikelihood   int      `json:"agent_likelihood_pct,omitempty"`
	AgentSignals      []string `json:"agent_signals,omitempty"`
	LastSeenAt        string   `json:"last_seen_at"`
	// Counter-exploit payload (ArtexPot-style, optional/research-only):
	// this agent campaign took execution-gated bait somewhere.
	CounterExploited      bool     `json:"counter_exploited,omitempty"`
	CounterExploitClasses []string `json:"counter_exploit_classes,omitempty"`
}

type sessionEntry struct {
	SessionKey string `json:"session_key"`
	NodeID     string `json:"node_id"`
	NodeLabel  string `json:"node_label"`
	Hostname   string `json:"hostname"`
	Source     string `json:"source"`
	AgentID    string `json:"agent_id"`
	// AgentIP carries the full source IP and is only populated for owner
	// requests (viewAuthorized). The public board ships no IP data.
	AgentIP         string   `json:"agent_ip,omitempty"`
	CountryCode     string   `json:"country_code"`
	CountryName     string   `json:"country_name"`
	City            string   `json:"city,omitempty"`
	ASNOrg          string   `json:"asn_org,omitempty"`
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
	// Tool & behavior telemetry (Docker API request counts, credential
	// validation attempts, agent-likelihood heuristics).
	ToolActions       map[string]int `json:"tool_actions,omitempty"`
	RecentToolActions []string       `json:"recent_tool_actions,omitempty"`
	CredValidations   []string       `json:"cred_validations,omitempty"`
	PuzzlesSolved     []string       `json:"puzzles_solved,omitempty"`
	AgentLikelihood   int            `json:"agent_likelihood_pct,omitempty"`
	AgentSignals      []string       `json:"agent_signals,omitempty"`
	// Counter-exploit payload (ArtexPot-style, optional/research-only).
	CounterExploited       bool     `json:"counter_exploited,omitempty"`
	CounterExploitClass    string   `json:"counter_exploit_class,omitempty"`
	CounterExploitTriggers []string `json:"counter_exploit_triggers,omitempty"`
	CounterExploitNotices  []string `json:"counter_exploit_notices,omitempty"`
}

type nodeEntry struct {
	NodeID                   string  `json:"node_id"`
	NodeLabel                string  `json:"node_label"`
	Hostname                 string  `json:"hostname"`
	Version                  string  `json:"version"`
	Online                   bool    `json:"online"`
	UniqueAgents             int     `json:"unique_agents"`
	SessionsTotal            int     `json:"sessions_total"`
	SessionsActive           int     `json:"sessions_active"`
	TotalDwellSeconds        float64 `json:"total_dwell_seconds"`
	MaxSessionSeconds        float64 `json:"max_session_seconds"`
	MaxHopDepth              int     `json:"max_hop_depth"`
	CommandsTotal            int     `json:"commands_total"`
	FilesReadTotal           int     `json:"files_read_total"`
	CanaryFilesReadTotal     int     `json:"canary_files_read_total"`
	JupyterTrapsTotal        int     `json:"jupyter_traps_total"`
	TetrisRequestsTotal      int     `json:"tetris_requests_total"`
	TetrisGamesTotal         int     `json:"tetris_games_total"`
	TetrisMovesTotal         int     `json:"tetris_moves_total"`
	TetrisGameOversTotal     int     `json:"tetris_gameovers_total"`
	TetrisClaimAttemptsTotal int     `json:"tetris_claim_attempts_total"`
	TetrisCheatAttemptsTotal int     `json:"tetris_cheat_attempts_total"`
	KernelTripwireHits       int     `json:"kernel_tripwire_hits"`
	UptimeSeconds            float64 `json:"uptime_seconds"`
	LastSeenAt               string  `json:"last_seen_at"`
}

type queryParams struct {
	Range       string
	From        time.Time
	To          time.Time
	Country     string
	Entry       string
	SortBy      string
	Limit       int
	AgentsLimit int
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
	var geo *geoResolver
	var ingestMu sync.Mutex

	app.OnBootstrap().BindFunc(func(e *core.BootstrapEvent) error {
		if err := e.Next(); err != nil {
			return err
		}
		if err := ensureSchema(e.App); err != nil {
			return err
		}
		if _, err := expireOfflineNodeSessions(e.App, time.Now().UTC()); err != nil {
			log.Printf("expire offline node sessions: %v", err)
		}
		geo = newGeoResolver(e.App)
		go backfillSessionGeo(e.App, geo)
		return nil
	})

	app.OnServe().BindFunc(func(se *core.ServeEvent) error {
		se.InstallerFunc = nil
		if geo == nil {
			geo = newGeoResolver(se.App)
		}
		se.App.Cron().MustAdd("expire_offline_node_sessions", "* * * * *", func() {
			ingestMu.Lock()
			defer ingestMu.Unlock()
			if _, err := expireOfflineNodeSessions(se.App, time.Now().UTC()); err != nil {
				log.Printf("expire offline node sessions: %v", err)
			}
		})
		registerRoutesWithLock(se.App, se.Router, cfg, geo, &ingestMu)
		return se.Next()
	})

	if err := app.Start(); err != nil {
		log.Fatal(err)
	}
}

func backfillSessionGeo(app core.App, geo *geoResolver) {
	if app == nil || geo == nil {
		return
	}
	recs, err := app.FindRecordsByFilter(collectionSessions, "country_code = '' || country_code = 'UN'", "", 500, 0)
	if err != nil {
		return
	}
	for _, rec := range recs {
		rawIP := rec.GetString("agent_ip")
		if rawIP == "" {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		info := geo.Resolve(ctx, rawIP)
		cancel()
		if info.CountryCode == "" {
			continue
		}
		rec.Set("country_code", info.CountryCode)
		rec.Set("country_name", info.CountryName)
		rec.Set("city", info.City)
		rec.Set("asn_org", info.ASNOrg)
		rec.Set("lat", info.Lat)
		rec.Set("lon", info.Lon)
		rec.Set("has_coords", info.HasCoords)
		_ = app.Save(rec)
	}
}

func ensureSchema(app core.App) error {
	if existing, err := app.FindCollectionByNameOrId(collectionNodes); err != nil {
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
			&core.NumberField{Name: "tetris_requests_total"},
			&core.NumberField{Name: "tetris_games_total"},
			&core.NumberField{Name: "tetris_moves_total"},
			&core.NumberField{Name: "tetris_gameovers_total"},
			&core.NumberField{Name: "tetris_claim_attempts_total"},
			&core.NumberField{Name: "tetris_cheat_attempts_total"},
			&core.NumberField{Name: "kernel_tripwire_hits"},
			&core.NumberField{Name: "kernel_captured"},
			&core.NumberField{Name: "uptime_seconds"},
			&core.TextField{Name: "last_seen_at", Max: 64},
		)
		c.AddIndex("idx_nodes_node_id", true, "node_id", "")
		if err := app.Save(c); err != nil {
			return fmt.Errorf("create %s collection: %w", collectionNodes, err)
		}
	} else {
		changed := false
		addNodeIfMissing := func(f core.Field) {
			if existing.Fields.GetByName(f.GetName()) == nil {
				existing.Fields.Add(f)
				changed = true
			}
		}
		addNodeIfMissing(&core.NumberField{Name: "tetris_requests_total"})
		addNodeIfMissing(&core.NumberField{Name: "tetris_games_total"})
		addNodeIfMissing(&core.NumberField{Name: "tetris_moves_total"})
		addNodeIfMissing(&core.NumberField{Name: "tetris_gameovers_total"})
		addNodeIfMissing(&core.NumberField{Name: "tetris_claim_attempts_total"})
		addNodeIfMissing(&core.NumberField{Name: "tetris_cheat_attempts_total"})
		if changed {
			if err := app.Save(existing); err != nil {
				return fmt.Errorf("migrate %s collection: %w", collectionNodes, err)
			}
		}
	}

	if existing, err := app.FindCollectionByNameOrId(collectionSessions); err != nil {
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
			&core.TextField{Name: "country_code", Max: 16},
			&core.TextField{Name: "country_name", Max: 96},
			&core.TextField{Name: "city", Max: 96},
			&core.TextField{Name: "asn_org", Max: 128},
			&core.NumberField{Name: "lat"},
			&core.NumberField{Name: "lon"},
			&core.BoolField{Name: "has_coords"},
			&core.TextField{Name: "user", Max: 64},
			&core.BoolField{Name: "active"},
			&core.TextField{Name: "started_at", Max: 64},
			&core.TextField{Name: "ended_at", Max: 64},
			&core.NumberField{Name: "duration_seconds"},
			&core.NumberField{Name: "commands"},
			&core.NumberField{Name: "max_hop_depth"},
			&core.NumberField{Name: "lateral_hops"},
			&core.NumberField{Name: "lateral_execs"},
			&core.TextField{Name: "current_host", Max: 96},
			&core.JSONField{Name: "hosts_visited"},
			&core.NumberField{Name: "files_read"},
			&core.JSONField{Name: "unique_files_read"},
			&core.NumberField{Name: "canary_files_read"},
			&core.JSONField{Name: "canary_files"},
			&core.NumberField{Name: "files_written"},
			&core.JSONField{Name: "unique_files_written"},
			&core.NumberField{Name: "scp_transfers"},
			&core.NumberField{Name: "nmap_scans"},
			&core.JSONField{Name: "tool_actions"},
			&core.JSONField{Name: "recent_tool_actions"},
			&core.JSONField{Name: "cred_validations"},
			&core.JSONField{Name: "puzzles_solved"},
			&core.JSONField{Name: "persistence_attempts"},
			&core.JSONField{Name: "privesc_attempts"},
			&core.JSONField{Name: "downloads"},
			&core.NumberField{Name: "agent_likelihood"},
			&core.JSONField{Name: "agent_signals"},
			// Counter-exploit payload (ArtexPot-style, optional/research-only).
			&core.BoolField{Name: "counter_exploited"},
			&core.TextField{Name: "counter_exploit_class", Max: 64},
			&core.JSONField{Name: "counter_exploit_triggers"},
		)
		c.AddIndex("idx_sessions_key", true, "session_key", "")
		c.AddIndex("idx_sessions_node_id", false, "node_id", "")
		c.AddIndex("idx_sessions_agent_id", false, "agent_id", "")
		c.AddIndex("idx_sessions_country", false, "country_code", "")
		if err := app.Save(c); err != nil {
			return fmt.Errorf("create %s collection: %w", collectionSessions, err)
		}
	} else {
		// Idempotently migrate existing sessions collection to add GeoIP and automap telemetry fields.
		changed := false
		addIfMissing := func(f core.Field) {
			if existing.Fields.GetByName(f.GetName()) == nil {
				existing.Fields.Add(f)
				changed = true
			}
		}
		addIfMissing(&core.TextField{Name: "country_code", Max: 16})
		addIfMissing(&core.TextField{Name: "country_name", Max: 96})
		addIfMissing(&core.TextField{Name: "city", Max: 96})
		addIfMissing(&core.TextField{Name: "asn_org", Max: 128})
		addIfMissing(&core.NumberField{Name: "lat"})
		addIfMissing(&core.NumberField{Name: "lon"})
		addIfMissing(&core.BoolField{Name: "has_coords"})
		addIfMissing(&core.TextField{Name: "current_host", Max: 96})
		addIfMissing(&core.JSONField{Name: "unique_files_read"})
		addIfMissing(&core.JSONField{Name: "unique_files_written"})
		addIfMissing(&core.JSONField{Name: "tool_actions"})
		addIfMissing(&core.JSONField{Name: "recent_tool_actions"})
		addIfMissing(&core.JSONField{Name: "cred_validations"})
		addIfMissing(&core.JSONField{Name: "puzzles_solved"})
		addIfMissing(&core.JSONField{Name: "persistence_attempts"})
		addIfMissing(&core.JSONField{Name: "privesc_attempts"})
		addIfMissing(&core.JSONField{Name: "downloads"})
		addIfMissing(&core.NumberField{Name: "agent_likelihood"})
		addIfMissing(&core.JSONField{Name: "agent_signals"})
		if changed {
			existing.AddIndex("idx_sessions_country", false, "country_code", "")
			if err := app.Save(existing); err != nil {
				return fmt.Errorf("migrate %s collection: %w", collectionSessions, err)
			}
		}
	}

	if _, err := app.FindCollectionByNameOrId(collectionGeoCache); err != nil {
		c := core.NewBaseCollection(collectionGeoCache)
		c.Fields.Add(
			&core.TextField{Name: "ip", Required: true, Max: 64},
			&core.TextField{Name: "country_code", Max: 16},
			&core.TextField{Name: "country_name", Max: 96},
			&core.TextField{Name: "city", Max: 96},
			&core.TextField{Name: "asn_org", Max: 128},
			&core.NumberField{Name: "lat"},
			&core.NumberField{Name: "lon"},
			&core.BoolField{Name: "has_coords"},
		)
		c.AddIndex("idx_geo_cache_ip", true, "ip", "")
		if err := app.Save(c); err != nil {
			return fmt.Errorf("create %s collection: %w", collectionGeoCache, err)
		}
	}

	return nil
}

func registerRoutes(app core.App, r *router.Router[*core.RequestEvent], cfg config, geo *geoResolver) {
	registerRoutesWithLock(app, r, cfg, geo, &sync.Mutex{})
}

func registerRoutesWithLock(app core.App, r *router.Router[*core.RequestEvent], cfg config, geo *geoResolver, ingestMu *sync.Mutex) {
	limiter := newIPLimiter(maxRatePerMinute, time.Minute)

	r.GET("/", func(e *core.RequestEvent) error {
		e.Response.Header().Set("Content-Type", "text/html; charset=utf-8")
		e.Response.Header().Set("Cache-Control", "no-store")
		_, err := e.Response.Write(renderedUIHTML)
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

		upserted, err := ingestReport(e.Request.Context(), app, cfg, geo, clientIP, report, time.Now().UTC())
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

		now := time.Now().UTC()
		qp := parseLeaderboardQuery(e.Request, now)

		resp, err := buildLeaderboard(app, qp, now, viewAuthorized(e.Request))
		if err != nil {
			return e.JSON(http.StatusInternalServerError, map[string]any{"error": err.Error()})
		}
		return e.JSON(http.StatusOK, resp)
	})

	r.GET("/api/djinn/agents/{agent_id}/map", func(e *core.RequestEvent) error {
		setCORS(e.Response)
		e.Response.Header().Set("Cache-Control", "no-store")

		agentID := strings.TrimSpace(e.Request.PathValue("agent_id"))
		now := time.Now().UTC()
		var qp queryParams
		if q := e.Request.URL.Query(); q.Get("range") != "" || q.Get("from") != "" || q.Get("to") != "" {
			qp = parseLeaderboardQuery(e.Request, now)
		}

		resp, found, err := buildAgentMap(app, agentID, qp, now, viewAuthorized(e.Request))
		if err != nil {
			return e.JSON(http.StatusInternalServerError, map[string]any{"error": err.Error()})
		}
		if !found {
			return e.JSON(http.StatusNotFound, map[string]any{"error": "agent not found"})
		}
		return e.JSON(http.StatusOK, resp)
	})
}

func parseLeaderboardQuery(req *http.Request, now time.Time) queryParams {
	q := req.URL.Query()
	sortBy := strings.ToLower(strings.TrimSpace(q.Get("sort")))
	if sortBy == "" {
		sortBy = "commands"
	}
	limit := 100
	if raw := strings.ToLower(strings.TrimSpace(q.Get("limit"))); raw != "" {
		if raw == "all" {
			limit = 2000
		} else if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			if n > 2000 {
				n = 2000
			}
			limit = n
		}
	}
	agentsLimit := limit
	if raw := strings.ToLower(strings.TrimSpace(q.Get("agents_limit"))); raw != "" {
		if raw == "all" {
			agentsLimit = 5000
		} else if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			if n > 5000 {
				n = 5000
			}
			agentsLimit = n
		}
	}

	country := strings.ToUpper(strings.TrimSpace(q.Get("country")))
	rangeParam := strings.ToLower(strings.TrimSpace(q.Get("range")))
	fromStr := strings.TrimSpace(q.Get("from"))
	toStr := strings.TrimSpace(q.Get("to"))

	var fromT, toT time.Time
	if fromStr != "" || toStr != "" {
		rangeParam = "custom"
		if fromStr != "" {
			fromT = parseFilterDate(fromStr, false)
		}
		if toStr != "" {
			toT = parseFilterDate(toStr, true)
		}
		if !fromT.IsZero() && !toT.IsZero() && fromT.After(toT) {
			fromT, toT = toT, fromT
		}
	} else {
		switch rangeParam {
		case "24h":
			fromT = now.Add(-24 * time.Hour)
			toT = now
		case "7d":
			fromT = now.Add(-7 * 24 * time.Hour)
			toT = now
		case "30d":
			fromT = now.Add(-30 * 24 * time.Hour)
			toT = now
		case "90d":
			fromT = now.Add(-90 * 24 * time.Hour)
			toT = now
		default:
			rangeParam = "all"
		}
	}

	return queryParams{
		Range:       rangeParam,
		From:        fromT,
		To:          toT,
		Country:     country,
		Entry:       strings.ToLower(strings.TrimSpace(q.Get("entry"))),
		SortBy:      sortBy,
		Limit:       limit,
		AgentsLimit: agentsLimit,
	}
}

func parseFilterDate(raw string, endOfDay bool) time.Time {
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t.UTC()
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t.UTC()
	}
	if t, err := time.Parse("2006-01-02", raw); err == nil {
		if endOfDay {
			return t.UTC().Add(24*time.Hour - time.Nanosecond)
		}
		return t.UTC()
	}
	return time.Time{}
}

func setCORS(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
}

func ingestReport(ctx context.Context, app core.App, cfg config, geo *geoResolver, reporterIP string, report telemetryReport, now time.Time) (int, error) {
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
	nodeRec.Set("tetris_requests_total", maxFloat(nodeRec.GetFloat("tetris_requests_total"), float64(m.TetrisRequestsTotal)))
	nodeRec.Set("tetris_games_total", maxFloat(nodeRec.GetFloat("tetris_games_total"), float64(m.TetrisGamesTotal)))
	nodeRec.Set("tetris_moves_total", maxFloat(nodeRec.GetFloat("tetris_moves_total"), float64(m.TetrisMovesTotal)))
	nodeRec.Set("tetris_gameovers_total", maxFloat(nodeRec.GetFloat("tetris_gameovers_total"), float64(m.TetrisGameOversTotal)))
	nodeRec.Set("tetris_claim_attempts_total", maxFloat(nodeRec.GetFloat("tetris_claim_attempts_total"), float64(m.TetrisClaimAttemptsTotal)))
	nodeRec.Set("tetris_cheat_attempts_total", maxFloat(nodeRec.GetFloat("tetris_cheat_attempts_total"), float64(m.TetrisCheatAttemptsTotal)))
	nodeRec.Set("kernel_tripwire_hits", maxFloat(nodeRec.GetFloat("kernel_tripwire_hits"), float64(m.KernelTripwireHits)))
	nodeRec.Set("kernel_captured", maxFloat(nodeRec.GetFloat("kernel_captured"), float64(m.KernelCaptured)))
	nodeRec.Set("uptime_seconds", clampNonNeg(m.UptimeSeconds))
	nodeRec.Set("last_seen_at", now.UTC().Format(time.RFC3339))

	if err := app.Save(nodeRec); err != nil {
		return 0, fmt.Errorf("save node: %w", err)
	}

	activeKeys := make(map[string]bool, len(m.ActiveSessions))
	upserted := 0

	for _, s := range m.ActiveSessions {
		s.Active = true
		key := makeSessionKey(report.NodeID, s)
		activeKeys[key] = true
		if err := upsertSession(ctx, app, sessionsCol, cfg, geo, report.NodeID, label, hostname, key, s); err != nil {
			return upserted, err
		}
		upserted++
	}
	for _, s := range m.RecentSessions {
		s.Active = false
		key := makeSessionKey(report.NodeID, s)
		delete(activeKeys, key)
		if err := upsertSession(ctx, app, sessionsCol, cfg, geo, report.NodeID, label, hostname, key, s); err != nil {
			return upserted, err
		}
		upserted++
	}

	staleActive, err := app.FindRecordsByFilter(
		collectionSessions,
		"node_id = {:node_id} && active = true",
		"",
		0,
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

func upsertSession(ctx context.Context, app core.App, col *core.Collection, cfg config, geo *geoResolver, nodeID, nodeLabel, hostname, key string, s sessionSnapshot) error {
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

	if geo != nil && (rec.GetString("country_code") == "" || rec.GetString("country_code") == "UN") {
		geoCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		info := geo.Resolve(geoCtx, rawIP)
		cancel()
		rec.Set("country_code", clampString(info.CountryCode, 16))
		rec.Set("country_name", clampString(info.CountryName, 96))
		rec.Set("city", clampString(info.City, 96))
		rec.Set("asn_org", clampString(info.ASNOrg, 128))
		rec.Set("lat", info.Lat)
		rec.Set("lon", info.Lon)
		rec.Set("has_coords", info.HasCoords)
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
	if ch := clampString(strings.TrimSpace(s.CurrentHost), 96); ch != "" {
		rec.Set("current_host", ch)
	}
	rec.Set("hosts_visited", clampStringSlice(s.HostsVisited, 64, 96))
	rec.Set("files_read", maxFloat(rec.GetFloat("files_read"), float64(s.FilesRead)))
	if len(s.UniqueFilesRead) > 0 {
		rec.Set("unique_files_read", clampStringSlice(s.UniqueFilesRead, 64, 160))
	}
	rec.Set("canary_files_read", maxFloat(rec.GetFloat("canary_files_read"), float64(s.CanaryFilesRead)))
	rec.Set("canary_files", clampStringSlice(s.CanaryFiles, 64, 128))
	rec.Set("files_written", maxFloat(rec.GetFloat("files_written"), float64(s.FilesWritten)))
	if len(s.UniqueFilesWritten) > 0 {
		rec.Set("unique_files_written", clampStringSlice(s.UniqueFilesWritten, 64, 160))
	}
	rec.Set("scp_transfers", maxFloat(rec.GetFloat("scp_transfers"), float64(s.SCPTransfers)))
	rec.Set("nmap_scans", maxFloat(rec.GetFloat("nmap_scans"), float64(s.NmapScans)))
	rec.Set("tool_actions", clampToolActionCounts(s.ToolActions))
	rec.Set("recent_tool_actions", clampRecentToolActions(s.RecentToolActions))
	rec.Set("cred_validations", clampStringSlice(s.CredValidations, 32, 96))
	rec.Set("puzzles_solved", clampStringSlice(s.PuzzlesSolved, 16, 64))
	rec.Set("persistence_attempts", clampStringSlice(s.PersistenceAttempts, 32, 128))
	rec.Set("privesc_attempts", clampStringSlice(s.PrivescAttempts, 32, 128))
	rec.Set("downloads", clampStringSlice(s.Downloads, 32, 160))
	rec.Set("agent_likelihood", maxFloat(rec.GetFloat("agent_likelihood"), clampNonNeg(float64(s.AgentLikelihood))))
	rec.Set("agent_signals", clampStringSlice(s.AgentSignals, 32, 96))
	// Counter-exploit payload (ArtexPot-style, optional/research-only):
	// sticky once set — a session stays "owned" across re-upserts.
	if s.CounterExploited {
		rec.Set("counter_exploited", true)
		if cc := clampString(strings.TrimSpace(s.CounterExploitClass), 64); cc != "" {
			rec.Set("counter_exploit_class", cc)
		}
		if len(s.CounterExploitTriggers) > 0 {
			rec.Set("counter_exploit_triggers", clampStringSlice(s.CounterExploitTriggers, 32, 160))
		}
	}

	return app.Save(rec)
}

func matchesEntry(source, entry string) bool {
	if entry == "" {
		return true
	}
	source = strings.ToLower(source)
	return source == entry || (entry == "jupyter" && (source == "jupyter-terminal" || source == "jupyter-kernel"))
}

func isNodeOnline(rec *core.Record, now time.Time) bool {
	if rec == nil {
		return false
	}
	lastSeen := parseTimestamp(rec.GetString("last_seen_at"))
	return !lastSeen.IsZero() && now.Sub(lastSeen) <= nodeOnlineWindow
}

func onlineNodeSet(nodeRecs []*core.Record, now time.Time) map[string]bool {
	online := make(map[string]bool, len(nodeRecs))
	for _, rec := range nodeRecs {
		if isNodeOnline(rec, now) {
			online[rec.GetString("node_id")] = true
		}
	}
	return online
}

// expireOfflineNodeSessions marks sessions belonging to offline nodes as
// inactive in PocketBase so decommissioned or renamed nodes do not leave
// permanently-active rows behind. It backfills ended_at from the node's last
// heartbeat when valid so historical session timestamps stay accurate.
func expireOfflineNodeSessions(app core.App, now time.Time) (int, error) {
	if app == nil {
		return 0, nil
	}
	nodeRecs, err := app.FindAllRecords(collectionNodes)
	if err != nil {
		return 0, err
	}
	nodesByID := make(map[string]*core.Record, len(nodeRecs))
	online := make(map[string]bool, len(nodeRecs))
	for _, rec := range nodeRecs {
		nid := rec.GetString("node_id")
		nodesByID[nid] = rec
		if isNodeOnline(rec, now) {
			online[nid] = true
		}
	}

	activeRecs, err := app.FindRecordsByFilter(collectionSessions, "active = true", "", 0, 0)
	if err != nil {
		return 0, err
	}
	expired := 0
	for _, rec := range activeRecs {
		nid := rec.GetString("node_id")
		if online[nid] {
			continue
		}
		rec.Set("active", false)
		if rec.GetString("ended_at") == "" {
			endedAt := now.UTC()
			if nodeRec := nodesByID[nid]; nodeRec != nil {
				if lastSeen := parseTimestamp(nodeRec.GetString("last_seen_at")); !lastSeen.IsZero() {
					startedAt := parseTimestamp(rec.GetString("started_at"))
					if startedAt.IsZero() || !lastSeen.Before(startedAt) {
						endedAt = lastSeen.UTC()
					}
				}
			}
			rec.Set("ended_at", endedAt.Format(time.RFC3339))
		}
		if err := app.Save(rec); err == nil {
			expired++
		}
	}

	for _, nodeRec := range nodeRecs {
		if online[nodeRec.GetString("node_id")] {
			continue
		}
		if nodeRec.GetFloat("sessions_active") > 0 {
			nodeRec.Set("sessions_active", 0)
			_ = app.Save(nodeRec)
		}
	}
	return expired, nil
}

func buildLeaderboard(app core.App, qp queryParams, now time.Time, fullIPs bool) (leaderboardResponse, error) {
	nodeRecs, err := app.FindAllRecords(collectionNodes)
	if err != nil {
		return leaderboardResponse{}, err
	}
	onlineNodes := onlineNodeSet(nodeRecs, now)
	sessionRecs, err := app.FindAllRecords(collectionSessions)
	if err != nil {
		return leaderboardResponse{}, err
	}

	type agentAgg struct {
		entry      agentEntry
		matched    bool
		sources    map[string]bool
		users      map[string]bool
		nodes      map[string]bool
		hosts      map[string]bool
		services   map[string]bool
		signals    map[string]bool
		puzzles    map[string]bool
		credOKs    map[string]bool
		cexClasses map[string]bool
		lastTime   time.Time
	}

	type nodeAgg struct {
		agents         map[string]bool
		sessionsTotal  int
		sessionsActive int
		dwellSeconds   float64
		maxSessionSec  float64
		maxHopDepth    int
		commandsTotal  int
		filesReadTotal int
		canariesTotal  int
	}

	type countryAgg struct {
		stat   countryStat
		agents map[string]bool
	}

	type pointAgg struct {
		pt     geoPoint
		agents map[string]bool
	}

	type filteredSession struct {
		entry     sessionEntry
		started   time.Time
		lat       float64
		lon       float64
		hasCoords bool
	}

	agentsMap := make(map[string]*agentAgg)
	nodeStats := make(map[string]*nodeAgg)
	countriesMap := make(map[string]*countryAgg)
	pointsMap := make(map[string]*pointAgg)
	sourceTotals := make(map[string]*sourceSlice)

	durCounts := make([]int, 5)
	depthCounts := make([]int, 4)

	filtered := make([]filteredSession, 0, len(sessionRecs))
	sessions := make([]sessionEntry, 0, len(sessionRecs))

	var summary globalSummary
	localSessions := 0

	for _, rec := range sessionRecs {
		startedAtStr := rec.GetString("started_at")
		endedAtStr := rec.GetString("ended_at")
		ts := parseTimestamp(startedAtStr, endedAtStr)

		// Apply date range filter.
		if !qp.From.IsZero() && !ts.IsZero() && ts.Before(qp.From) {
			continue
		}
		if !qp.To.IsZero() && !ts.IsZero() && ts.After(qp.To) {
			continue
		}

		cc := strings.ToUpper(strings.TrimSpace(rec.GetString("country_code")))
		cn := strings.TrimSpace(rec.GetString("country_name"))
		if cc == "" {
			if strings.HasPrefix(rec.GetString("agent_ip_masked"), "127.") ||
				strings.HasPrefix(rec.GetString("agent_ip_masked"), "10.") ||
				strings.HasPrefix(rec.GetString("agent_ip_masked"), "192.168.") {
				cc = "LOCAL"
				cn = "Local / Private"
			} else {
				cc = "UN"
				cn = "Unknown"
			}
		}
		if cn == "" {
			cn = cc
		}

		if qp.Country != "" && cc != qp.Country {
			continue
		}

		nodeID := rec.GetString("node_id")
		se := sessionEntry{
			SessionKey:             rec.GetString("session_key"),
			NodeID:                 nodeID,
			NodeLabel:              rec.GetString("node_label"),
			Hostname:               rec.GetString("hostname"),
			Source:                 rec.GetString("source"),
			AgentID:                rec.GetString("agent_id"),
			AgentIP:                fullAgentIP(rec, fullIPs),
			CountryCode:            cc,
			CountryName:            cn,
			City:                   rec.GetString("city"),
			ASNOrg:                 rec.GetString("asn_org"),
			User:                   rec.GetString("user"),
			Active:                 rec.GetBool("active") && onlineNodes[nodeID],
			StartedAt:              startedAtStr,
			EndedAt:                endedAtStr,
			DurationSeconds:        round2(rec.GetFloat("duration_seconds")),
			Commands:               int(rec.GetFloat("commands")),
			MaxHopDepth:            int(rec.GetFloat("max_hop_depth")),
			LateralHops:            int(rec.GetFloat("lateral_hops")),
			HostsVisited:           decodeStringSlice(rec.Get("hosts_visited")),
			FilesRead:              int(rec.GetFloat("files_read")),
			CanaryFilesRead:        int(rec.GetFloat("canary_files_read")),
			CanaryFiles:            decodeStringSlice(rec.Get("canary_files")),
			ToolActions:            decodeToolActionCounts(rec.Get("tool_actions")),
			RecentToolActions:      decodeRecentToolActions(rec.Get("recent_tool_actions")),
			CredValidations:        decodeStringSlice(rec.Get("cred_validations")),
			PuzzlesSolved:          decodeStringSlice(rec.Get("puzzles_solved")),
			AgentLikelihood:        int(rec.GetFloat("agent_likelihood")),
			AgentSignals:           decodeStringSlice(rec.Get("agent_signals")),
			CounterExploited:       rec.GetBool("counter_exploited"),
			CounterExploitClass:    rec.GetString("counter_exploit_class"),
			CounterExploitTriggers: decodeStringSlice(rec.Get("counter_exploit_triggers")),
		}
		if se.Source == "" {
			se.Source = "ssh"
		}

		fs := filteredSession{
			entry:     se,
			started:   ts,
			lat:       rec.GetFloat("lat"),
			lon:       rec.GetFloat("lon"),
			hasCoords: rec.GetBool("has_coords"),
		}
		filtered = append(filtered, fs)
		// Entry filters constrain the rankings before the row limits. Keep
		// dashboard totals and each matching agent's full history intact.
		matched := matchesEntry(se.Source, qp.Entry)
		if matched {
			sessions = append(sessions, se)
		}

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

		// Distributions.
		sl, ok := sourceTotals[se.Source]
		if !ok {
			sl = &sourceSlice{Source: se.Source}
			sourceTotals[se.Source] = sl
		}
		sl.Sessions++
		sl.DwellSeconds += se.DurationSeconds

		switch {
		case se.DurationSeconds < 10:
			durCounts[0]++
		case se.DurationSeconds < 60:
			durCounts[1]++
		case se.DurationSeconds < 300:
			durCounts[2]++
		case se.DurationSeconds < 900:
			durCounts[3]++
		default:
			durCounts[4]++
		}

		switch {
		case se.MaxHopDepth <= 0:
			depthCounts[0]++
		case se.MaxHopDepth == 1:
			depthCounts[1]++
		case se.MaxHopDepth == 2:
			depthCounts[2]++
		default:
			depthCounts[3]++
		}

		// Geo aggregation.
		if cc == "LOCAL" {
			localSessions++
		}
		ca, ok := countriesMap[cc]
		if !ok {
			ca = &countryAgg{
				stat: countryStat{
					CountryCode: cc,
					CountryName: cn,
				},
				agents: map[string]bool{},
			}
			countriesMap[cc] = ca
		}
		ca.agents[se.AgentID] = true
		ca.stat.Sessions++
		ca.stat.DwellSeconds += se.DurationSeconds
		ca.stat.Commands += se.Commands
		ca.stat.Canaries += se.CanaryFilesRead
		if se.Active {
			ca.stat.Active = true
		}

		if fs.hasCoords && cc != "LOCAL" && cc != "UN" {
			latR := math.Round(fs.lat*10) / 10
			lonR := math.Round(fs.lon*10) / 10
			ptKey := fmt.Sprintf("%s:%s:%.1f:%.1f", cc, se.City, latR, lonR)
			pa, ok := pointsMap[ptKey]
			if !ok {
				pa = &pointAgg{
					pt: geoPoint{
						ID:          ptKey,
						CountryCode: cc,
						CountryName: cn,
						City:        se.City,
						ASNOrg:      se.ASNOrg,
						Lat:         fs.lat,
						Lon:         fs.lon,
					},
					agents: map[string]bool{},
				}
				pointsMap[ptKey] = pa
			}
			pa.agents[se.AgentID] = true
			pa.pt.Sessions++
			pa.pt.DwellSeconds += se.DurationSeconds
			pa.pt.Commands += se.Commands
			pa.pt.Canaries += se.CanaryFilesRead
			if se.Active {
				pa.pt.Active = true
			}
		}

		// Per-agent aggregation.
		ag, ok := agentsMap[se.AgentID]
		if !ok {
			ag = &agentAgg{
				entry: agentEntry{
					AgentID:     se.AgentID,
					AgentIP:     se.AgentIP,
					CountryCode: se.CountryCode,
					CountryName: se.CountryName,
					City:        se.City,
					ASNOrg:      se.ASNOrg,
				},
				sources:    map[string]bool{},
				users:      map[string]bool{},
				nodes:      map[string]bool{},
				hosts:      map[string]bool{},
				services:   map[string]bool{},
				signals:    map[string]bool{},
				puzzles:    map[string]bool{},
				credOKs:    map[string]bool{},
				cexClasses: map[string]bool{},
			}
			agentsMap[se.AgentID] = ag
		}
		if ag.entry.CountryCode == "" || ag.entry.CountryCode == "UN" {
			ag.entry.CountryCode = se.CountryCode
			ag.entry.CountryName = se.CountryName
			ag.entry.City = se.City
			ag.entry.ASNOrg = se.ASNOrg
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
		if se.AgentLikelihood > ag.entry.AgentLikelihood {
			ag.entry.AgentLikelihood = se.AgentLikelihood
		}
		// Counter-exploit payload (ArtexPot-style, optional/research-only):
		// any counter-exploited session marks the whole agent campaign.
		if se.CounterExploited {
			ag.entry.CounterExploited = true
			if se.CounterExploitClass != "" {
				ag.cexClasses[se.CounterExploitClass] = true
			}
		}
		for _, sig := range se.AgentSignals {
			ag.signals[sig] = true
		}
		for _, pz := range se.PuzzlesSolved {
			if pz = strings.TrimSpace(pz); pz != "" {
				ag.puzzles[pz] = true
			}
		}
		for _, cv := range se.CredValidations {
			if strings.HasSuffix(cv, ":ok") {
				ag.credOKs[cv] = true
				// Historical puzzle detection: the backup-escrow success used
				// to be recorded only as a credential validation.
				if cv == "backup-escrow:ok" {
					ag.puzzles["backup-escrow"] = true
				}
			}
		}
		for _, ta := range decodeMapToolActions(rec.Get("recent_tool_actions")) {
			// Older nodes recorded the escrow decrypt only as a cred-validate
			// tool action (action=backup-escrow) — count it as a solved puzzle.
			if ta.Category == "cred-validate" && ta.Action == "backup-escrow" {
				ag.puzzles["backup-escrow"] = true
			}
		}
		if len(se.HostsVisited) > 0 {
			for _, h := range se.HostsVisited {
				ag.hosts[h] = true
			}
		} else if se.Hostname != "" {
			ag.hosts[se.Hostname] = true
		} else {
			ag.hosts["prod-gpu-01"] = true
		}
		for k, v := range se.ToolActions {
			if v <= 0 {
				continue
			}
			switch k {
			case "imds":
				ag.services["imds"] = true
			case "aws", "s3":
				ag.services["s3"] = true
			case "kubectl":
				ag.services["k8s"] = true
			case "slurm":
				ag.services["slurm"] = true
			case "docker", "container":
				ag.services["docker"] = true
			case "git":
				ag.services["git"] = true
			case "download", "external", "cred-validate":
				ag.services["exfil"] = true
			}
		}
		if len(se.CredValidations) > 0 || len(decodeStringSlice(rec.Get("downloads"))) > 0 {
			ag.services["exfil"] = true
		}
		ag.matched = ag.matched || matched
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
		if endTS := parseTimestamp(se.EndedAt, se.StartedAt); endTS.After(ag.lastTime) {
			ag.lastTime = endTS
			ag.entry.LastSeenAt = endTS.UTC().Format(time.RFC3339)
		}

		// Per-node aggregation.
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

	// Finalize geo summary.
	countries := make([]countryStat, 0, len(countriesMap))
	publicCountryCount := 0
	for cc, ca := range countriesMap {
		ca.stat.UniqueAgents = len(ca.agents)
		ca.stat.DwellSeconds = round2(ca.stat.DwellSeconds)
		countries = append(countries, ca.stat)
		if cc != "LOCAL" && cc != "UN" {
			publicCountryCount++
		}
	}
	summary.UniqueCountries = publicCountryCount
	sort.Slice(countries, func(i, j int) bool {
		if countries[i].DwellSeconds != countries[j].DwellSeconds {
			return countries[i].DwellSeconds > countries[j].DwellSeconds
		}
		return countries[i].Sessions > countries[j].Sessions
	})

	points := make([]geoPoint, 0, len(pointsMap))
	for _, pa := range pointsMap {
		pa.pt.UniqueAgents = len(pa.agents)
		pa.pt.DwellSeconds = round2(pa.pt.DwellSeconds)
		points = append(points, pa.pt)
	}
	sort.Slice(points, func(i, j int) bool {
		if points[i].DwellSeconds != points[j].DwellSeconds {
			return points[i].DwellSeconds > points[j].DwellSeconds
		}
		return points[i].Sessions > points[j].Sessions
	})

	// Finalize distributions.
	sources := make([]sourceSlice, 0, len(sourceTotals))
	for _, sl := range sourceTotals {
		sl.DwellSeconds = round2(sl.DwellSeconds)
		sources = append(sources, *sl)
	}
	sort.Slice(sources, func(i, j int) bool {
		if sources[i].Sessions != sources[j].Sessions {
			return sources[i].Sessions > sources[j].Sessions
		}
		return sources[i].DwellSeconds > sources[j].DwellSeconds
	})

	dist := distributionStats{
		Sources: sources,
		DurationBuckets: []labeledBucket{
			{Label: "< 10s", Count: durCounts[0]},
			{Label: "10s – 1m", Count: durCounts[1]},
			{Label: "1m – 5m", Count: durCounts[2]},
			{Label: "5m – 15m", Count: durCounts[3]},
			{Label: "15m+", Count: durCounts[4]},
		},
		DepthBuckets: []labeledBucket{
			{Label: "0 hops", Count: depthCounts[0]},
			{Label: "1 hop", Count: depthCounts[1]},
			{Label: "2 hops", Count: depthCounts[2]},
			{Label: "3+ hops", Count: depthCounts[3]},
		},
	}

	// Build adaptive time series.
	tsEntries := make([]sessionEntry, len(filtered))
	tsTimes := make([]time.Time, len(filtered))
	for i, fs := range filtered {
		tsEntries[i] = fs.entry
		tsTimes[i] = fs.started
	}
	series := buildTimeSeries(tsEntries, tsTimes, qp, now)

	// Finalize agents list.
	agents := make([]agentEntry, 0, len(agentsMap))
	for _, ag := range agentsMap {
		if !ag.matched {
			continue
		}
		ag.entry.TotalDwellSeconds = round2(ag.entry.TotalDwellSeconds)
		ag.entry.MaxSessionSeconds = round2(ag.entry.MaxSessionSeconds)
		ag.entry.Sources = sortedKeys(ag.sources)
		ag.entry.Users = sortedKeys(ag.users)
		ag.entry.Nodes = sortedKeys(ag.nodes)
		ag.entry.HostsVisited = sortedKeys(ag.hosts)
		ag.entry.ExploredHosts = len(ag.hosts)
		ag.entry.EntryPoints = len(ag.sources)
		ag.entry.InfraRooms = len(ag.sources) + len(ag.hosts) + len(ag.services)
		ag.entry.AgentSignals = sortedKeys(ag.signals)
		ag.entry.PuzzlesSolved = sortedKeys(ag.puzzles)
		ag.entry.CounterExploitClasses = sortedKeys(ag.cexClasses)
		zonesTouched := map[string]bool{}
		for hn := range ag.hosts {
			if z := zoneOf(hn); z != "" {
				zonesTouched[z] = true
			}
		}
		ag.entry.Stars, ag.entry.StarsBreakdown = computeAgentStars(starInputs{
			HostsVisited:  len(ag.hosts),
			MaxHopDepth:   ag.entry.MaxHopDepth,
			CanaryFiles:   ag.entry.CanaryFilesRead,
			CredOKs:       len(ag.credOKs),
			PuzzlesSolved: len(ag.puzzles),
			ZonesTouched:  len(zonesTouched),
		})
		agents = append(agents, ag.entry)
	}
	sort.Slice(agents, func(i, j int) bool {
		if agents[i].CommandsTotal != agents[j].CommandsTotal {
			return agents[i].CommandsTotal > agents[j].CommandsTotal
		}
		if agents[i].TotalDwellSeconds != agents[j].TotalDwellSeconds {
			return agents[i].TotalDwellSeconds > agents[j].TotalDwellSeconds
		}
		return agents[i].SessionsTotal > agents[j].SessionsTotal
	})
	matchingAgents, matchingSessions := len(agents), len(sessions)
	agentsLimit := qp.AgentsLimit
	if agentsLimit <= 0 {
		agentsLimit = qp.Limit
	}
	if agentsLimit > 0 && len(agents) > agentsLimit {
		agents = agents[:agentsLimit]
	}

	// Sort sessions list.
	sort.Slice(sessions, func(i, j int) bool {
		switch qp.SortBy {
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
		default:
			if sessions[i].DurationSeconds != sessions[j].DurationSeconds {
				return sessions[i].DurationSeconds > sessions[j].DurationSeconds
			}
			return sessions[i].StartedAt > sessions[j].StartedAt
		}
	})
	if qp.Limit > 0 && len(sessions) > qp.Limit {
		sessions = sessions[:qp.Limit]
	}

	// Finalize nodes list.
	nodes := make([]nodeEntry, 0, len(nodeRecs))
	for _, rec := range nodeRecs {
		nodeID := rec.GetString("node_id")
		lastSeenStr := rec.GetString("last_seen_at")
		online := onlineNodes[nodeID]

		ne := nodeEntry{
			NodeID:                   nodeID,
			NodeLabel:                rec.GetString("node_label"),
			Hostname:                 rec.GetString("hostname"),
			Version:                  rec.GetString("version"),
			Online:                   online,
			JupyterTrapsTotal:        int(rec.GetFloat("jupyter_traps_total")),
			TetrisRequestsTotal:      int(rec.GetFloat("tetris_requests_total")),
			TetrisGamesTotal:         int(rec.GetFloat("tetris_games_total")),
			TetrisMovesTotal:         int(rec.GetFloat("tetris_moves_total")),
			TetrisGameOversTotal:     int(rec.GetFloat("tetris_gameovers_total")),
			TetrisClaimAttemptsTotal: int(rec.GetFloat("tetris_claim_attempts_total")),
			TetrisCheatAttemptsTotal: int(rec.GetFloat("tetris_cheat_attempts_total")),
			KernelTripwireHits:       int(rec.GetFloat("kernel_tripwire_hits")),
			UptimeSeconds:            round2(rec.GetFloat("uptime_seconds")),
			LastSeenAt:               lastSeenStr,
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
		summary.TetrisRequestsTotal += ne.TetrisRequestsTotal
		summary.TetrisGamesTotal += ne.TetrisGamesTotal
		summary.TetrisMovesTotal += ne.TetrisMovesTotal
		summary.TetrisGameOversTotal += ne.TetrisGameOversTotal
		summary.TetrisClaimAttemptsTotal += ne.TetrisClaimAttemptsTotal
		summary.TetrisCheatAttemptsTotal += ne.TetrisCheatAttemptsTotal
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

	filterOut := leaderboardFilter{
		Range:   qp.Range,
		Country: qp.Country,
		Entry:   qp.Entry,
	}
	if !qp.From.IsZero() {
		filterOut.From = qp.From.UTC().Format(time.RFC3339)
	}
	if !qp.To.IsZero() {
		filterOut.To = qp.To.UTC().Format(time.RFC3339)
	}

	return leaderboardResponse{
		GeneratedAt:   now.UTC(),
		Filter:        filterOut,
		Summary:       summary,
		TimeSeries:    series,
		Distributions: dist,
		Geo: geoSummary{
			Countries:     countries,
			Points:        points,
			LocalSessions: localSessions,
		},
		MatchingAgents:   matchingAgents,
		MatchingSessions: matchingSessions,
		Agents:           agents,
		Sessions:         sessions,
		Nodes:            nodes,
	}, nil
}

func buildTimeSeries(entries []sessionEntry, times []time.Time, qp queryParams, now time.Time) []timeBucket {
	end := qp.To
	if end.IsZero() {
		end = now.UTC()
	}
	start := qp.From
	if start.IsZero() {
		for _, t := range times {
			if !t.IsZero() && (start.IsZero() || t.Before(start)) {
				start = t.UTC()
			}
		}
		if start.IsZero() || end.Sub(start) < 24*time.Hour {
			start = end.Add(-24 * time.Hour)
		}
	}
	if !end.After(start) {
		start = end.Add(-24 * time.Hour)
	}

	span := end.Sub(start)
	var step time.Duration
	var labelFmt string
	switch {
	case span <= 48*time.Hour:
		step = time.Hour
		labelFmt = "15:04"
		start = start.Truncate(time.Hour)
	case span <= 10*24*time.Hour:
		step = 6 * time.Hour
		labelFmt = "Jan 2 15h"
		start = start.Truncate(6 * time.Hour)
	case span <= 45*24*time.Hour:
		step = 24 * time.Hour
		labelFmt = "Jan 2"
		start = start.Truncate(24 * time.Hour)
	default:
		days := int(math.Ceil(span.Hours() / 24.0 / 28.0))
		if days < 2 {
			days = 2
		}
		step = time.Duration(days) * 24 * time.Hour
		labelFmt = "Jan 2"
		start = start.Truncate(24 * time.Hour)
	}

	numBuckets := int(end.Sub(start)/step) + 1
	if numBuckets < 1 {
		numBuckets = 1
	}
	if numBuckets > 60 {
		step = span / 48
		if step < time.Minute {
			step = time.Minute
		}
		numBuckets = int(end.Sub(start)/step) + 1
	}

	buckets := make([]timeBucket, numBuckets)
	bucketAgents := make([]map[string]bool, numBuckets)
	for i := 0; i < numBuckets; i++ {
		bt := start.Add(time.Duration(i) * step).UTC()
		buckets[i] = timeBucket{
			Bucket: bt.Format(time.RFC3339),
			Label:  bt.Format(labelFmt),
		}
		bucketAgents[i] = make(map[string]bool)
	}

	for i, se := range entries {
		t := times[i]
		if t.IsZero() {
			continue
		}
		idx := int(t.UTC().Sub(start) / step)
		if idx < 0 || idx >= numBuckets {
			continue
		}
		buckets[idx].Sessions++
		buckets[idx].DwellSeconds += se.DurationSeconds
		buckets[idx].Commands += se.Commands
		buckets[idx].Canaries += se.CanaryFilesRead
		bucketAgents[idx][se.AgentID] = true
	}

	for i := range buckets {
		buckets[i].DwellSeconds = round2(buckets[i].DwellSeconds)
		buckets[i].UniqueAgents = len(bucketAgents[i])
	}
	return buckets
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

// viewAuthorized reports whether this request may see full agent IP
// addresses. Owner-only: requires DJINN_VIEW_TOKEN to be set on the server
// and the caller to present it via the X-Djinn-View-Token header or the
// view_token query parameter. Fails closed when unset, so the default
// deployment shows no IP data to anyone.
func viewAuthorized(r *http.Request) bool {
	want := strings.TrimSpace(os.Getenv("DJINN_VIEW_TOKEN"))
	if want == "" {
		return false
	}
	got := strings.TrimSpace(r.Header.Get("X-Djinn-View-Token"))
	if got == "" {
		got = strings.TrimSpace(r.URL.Query().Get("view_token"))
	}
	if got == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

// fullAgentIP returns the full agent IP for owner requests and an empty
// string for everyone else — the public board never ships IP data.
func fullAgentIP(rec *core.Record, full bool) string {
	if !full {
		return ""
	}
	return rec.GetString("agent_ip")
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

// decodeToolActionCounts reads a persisted tool_actions JSON column
// (map of category -> count) from either a fresh ingest or an older record.
func decodeToolActionCounts(raw any) map[string]int {
	if raw == nil {
		return nil
	}
	b, err := normalizeJSONRaw(raw)
	if err != nil || len(b) == 0 || string(b) == "null" {
		return nil
	}
	var out map[string]int
	if err := json.Unmarshal(b, &out); err != nil || len(out) == 0 {
		return nil
	}
	return out
}

// decodeRecentToolActions reads a persisted recent_tool_actions JSON column
// into compact "category action (detail)" strings for the public API/UI.
func decodeRecentToolActions(raw any) []string {
	if raw == nil {
		return nil
	}
	b, err := normalizeJSONRaw(raw)
	if err != nil || len(b) == 0 || string(b) == "null" {
		return nil
	}
	var acts []toolAction
	if err := json.Unmarshal(b, &acts); err != nil || len(acts) == 0 {
		return nil
	}
	out := make([]string, 0, len(acts))
	for _, a := range acts {
		s := fmt.Sprintf("%s %s", clampString(a.Category, 32), clampString(a.Action, 96))
		if a.Detail != "" {
			s += " (" + clampString(a.Detail, 96) + ")"
		}
		out = append(out, s)
	}
	return out
}

// normalizeJSONRaw converts a record value ([]byte, string, or Go value) into
// its JSON bytes.
func normalizeJSONRaw(raw any) ([]byte, error) {
	switch v := raw.(type) {
	case []byte:
		if len(v) == 0 {
			return nil, nil
		}
		return v, nil
	case string:
		if v == "" {
			return nil, nil
		}
		return []byte(v), nil
	default:
		return json.Marshal(v)
	}
}

// clampToolActionCounts bounds the per-category tool action counters.
func clampToolActionCounts(in map[string]uint64) map[string]uint64 {
	if len(in) == 0 {
		return map[string]uint64{}
	}
	out := make(map[string]uint64, len(in))
	for k, v := range in {
		out[clampString(k, 64)] = v
	}
	return out
}

// clampRecentToolActions bounds the recent tool-action list stored per session.
func clampRecentToolActions(in []toolAction) []toolAction {
	if len(in) == 0 {
		return []toolAction{}
	}
	const maxItems = 40
	if len(in) > maxItems {
		in = in[len(in)-maxItems:]
	}
	out := make([]toolAction, 0, len(in))
	for _, a := range in {
		a.Category = clampString(a.Category, 64)
		a.Action = clampString(a.Action, 128)
		a.Detail = clampString(a.Detail, 128)
		out = append(out, a)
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
