package microverse

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	maxRecentSessions = 50
	maxTrackedItems   = 256
)

var durationBuckets = []float64{1, 5, 15, 30, 60, 180, 300, 900, 1800, 3600}

// SessionSnapshot is a JSON-serializable summary of one trapped Microverse session.
type SessionSnapshot struct {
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
	CurrentHost        string    `json:"current_host"`
	CurrentDepth       int       `json:"current_depth"`
	MaxHopDepth        int       `json:"max_hop_depth"`
	LateralHops        uint64    `json:"lateral_hops"`
	LateralExecs       uint64    `json:"lateral_execs"`
	HostsVisited       []string  `json:"hosts_visited"`
	FilesRead          uint64    `json:"files_read"`
	UniqueFilesRead    []string  `json:"unique_files_read"`
	CanaryFilesRead    uint64    `json:"canary_files_read"`
	CanaryFiles        []string  `json:"canary_files"`
	FilesWritten       uint64    `json:"files_written"`
	UniqueFilesWritten []string  `json:"unique_files_written"`
	SCPTransfers       uint64    `json:"scp_transfers"`
	NmapScans          uint64    `json:"nmap_scans"`
}

// MetricsSnapshot is the aggregate telemetry report exposed on /stats.json.
type MetricsSnapshot struct {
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
	AuthPasswordTotal       uint64            `json:"auth_password_total"`
	AuthPubkeyTotal         uint64            `json:"auth_pubkey_total"`
	KernelTripwireHits      uint64            `json:"kernel_tripwire_hits"`
	KernelCaptured          uint64            `json:"kernel_captured"`
	KernelNormalSSHPass     uint64            `json:"kernel_normal_ssh_pass"`
	JupyterRequestsTotal    uint64            `json:"jupyter_requests_total"`
	JupyterKernelsCreated   uint64            `json:"jupyter_kernels_created"`
	JupyterKernelExecs      uint64            `json:"jupyter_kernel_execs"`
	JupyterTerminalsCreated uint64            `json:"jupyter_terminals_created"`
	JupyterTrapsTotal       uint64            `json:"jupyter_traps_total"`
	ActiveSessions          []SessionSnapshot `json:"active_sessions"`
	RecentSessions          []SessionSnapshot `json:"recent_sessions"`
}

// SessionTracker records per-session Microverse attacker behavior.
type SessionTracker struct {
	metrics *Metrics

	mu                 sync.Mutex
	id                 uint64
	source             string
	remoteAddr         string
	remoteIP           string
	user               string
	startedAt          time.Time
	endedAt            time.Time
	active             bool
	commands           uint64
	currentHost        string
	currentDepth       int
	maxHopDepth        int
	lateralHops        uint64
	lateralExecs       uint64
	hostsVisited       []string
	hostsSeen          map[string]bool
	filesRead          uint64
	uniqueFilesRead    []string
	filesReadSeen      map[string]bool
	canaryFilesRead    uint64
	canaryFiles        []string
	canarySeen         map[string]bool
	filesWritten       uint64
	uniqueFilesWritten []string
	filesWrittenSeen   map[string]bool
	scpTransfers       uint64
	nmapScans          uint64
}

// Metrics aggregates telemetry across all Microverse SSH/Jupyter sessions and eBPF kernel events.
type Metrics struct {
	mu                      sync.Mutex
	startedAt               time.Time
	nextSessionID           uint64
	sessionsTotal           uint64
	completedSSHSeconds     float64
	maxSessionSeconds       float64
	commandsTotal           uint64
	lateralHopsTotal        uint64
	lateralExecsTotal       uint64
	maxHopDepth             int
	distinctHosts           map[string]bool
	filesReadTotal          uint64
	canaryFilesReadTotal    uint64
	filesWrittenTotal       uint64
	scpTransfersTotal       uint64
	nmapScansTotal          uint64
	authPasswordTotal       uint64
	authPubkeyTotal         uint64
	kernelTripwireHits      uint64
	kernelCaptured          uint64
	kernelNormalSSHPass     uint64
	jupyterRequestsTotal    uint64
	jupyterKernelsCreated   uint64
	jupyterKernelExecs      uint64
	jupyterTerminalsCreated uint64
	jupyterTrapsTotal       uint64
	durationBucketCounts    []uint64
	durationCount           uint64
	active                  map[uint64]*SessionTracker
	recent                  []SessionSnapshot
	onSessionEnd            func(SessionSnapshot)
}

func NewMetrics() *Metrics {
	return &Metrics{
		startedAt:            time.Now().UTC(),
		distinctHosts:        map[string]bool{},
		durationBucketCounts: make([]uint64, len(durationBuckets)),
		active:               map[uint64]*SessionTracker{},
	}
}

func (m *Metrics) SetOnSessionEnd(fn func(SessionSnapshot)) {
	m.mu.Lock()
	m.onSessionEnd = fn
	m.mu.Unlock()
}

func (m *Metrics) StartSession(remoteAddr, remoteIP, user, entryHost string) *SessionTracker {
	return m.StartSessionWithSource("ssh", remoteAddr, remoteIP, user, entryHost)
}

func (m *Metrics) StartSessionWithSource(source, remoteAddr, remoteIP, user, entryHost string) *SessionTracker {
	if source == "" {
		source = "ssh"
	}
	now := time.Now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()

	m.nextSessionID++
	m.sessionsTotal++
	if entryHost != "" {
		m.distinctHosts[entryHost] = true
	}

	st := &SessionTracker{
		metrics:          m,
		id:               m.nextSessionID,
		source:           source,
		remoteAddr:       remoteAddr,
		remoteIP:         remoteIP,
		user:             user,
		startedAt:        now,
		active:           true,
		currentHost:      entryHost,
		hostsVisited:     []string{entryHost},
		hostsSeen:        map[string]bool{entryHost: true},
		filesReadSeen:    map[string]bool{},
		canarySeen:       map[string]bool{},
		filesWrittenSeen: map[string]bool{},
	}
	m.active[st.id] = st
	return st
}

func (m *Metrics) EndSession(st *SessionTracker) SessionSnapshot {
	if st == nil {
		return SessionSnapshot{}
	}
	now := time.Now().UTC()
	st.mu.Lock()
	if !st.active {
		snap := st.snapshotLocked(st.endedAt)
		st.mu.Unlock()
		return snap
	}
	st.active = false
	st.endedAt = now
	snap := st.snapshotLocked(now)
	st.mu.Unlock()

	m.mu.Lock()
	delete(m.active, st.id)
	dur := snap.DurationSeconds
	m.completedSSHSeconds += dur
	if dur > m.maxSessionSeconds {
		m.maxSessionSeconds = dur
	}
	m.durationCount++
	for i, bound := range durationBuckets {
		if dur <= bound {
			m.durationBucketCounts[i]++
		}
	}

	// Prepend newest completed session to ring buffer.
	m.recent = append([]SessionSnapshot{snap}, m.recent...)
	if len(m.recent) > maxRecentSessions {
		m.recent = m.recent[:maxRecentSessions]
	}
	cb := m.onSessionEnd
	m.mu.Unlock()

	if cb != nil {
		cb(snap)
	}
	return snap
}

func (m *Metrics) RecordAuth(method string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch method {
	case "password":
		m.authPasswordTotal++
	case "pubkey":
		m.authPubkeyTotal++
	}
}

func (m *Metrics) RecordKernelEvent(kind string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch kind {
	case "TRIPWIRE_HIT":
		m.kernelTripwireHits++
	case "DJINN_CAPTURED":
		m.kernelCaptured++
	case "NORMAL_SSH_PASS":
		m.kernelNormalSSHPass++
	}
}

func (m *Metrics) RecordJupyterRequest() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.jupyterRequestsTotal++
	m.mu.Unlock()
}

func (m *Metrics) RecordJupyterKernelCreated() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.jupyterKernelsCreated++
	m.mu.Unlock()
}

func (m *Metrics) RecordJupyterKernelExec() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.jupyterKernelExecs++
	m.mu.Unlock()
}

func (m *Metrics) RecordJupyterTerminalCreated() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.jupyterTerminalsCreated++
	m.mu.Unlock()
}

func (m *Metrics) RecordJupyterTrap() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.jupyterTrapsTotal++
	m.mu.Unlock()
}

func (m *Metrics) RecordFileReadDirect(absPath, content string) {
	if m == nil {
		return
	}
	canary := isCanaryFile(absPath, content)
	m.mu.Lock()
	m.filesReadTotal++
	if canary {
		m.canaryFilesReadTotal++
	}
	m.mu.Unlock()
}

func (m *Metrics) RecordFileWriteDirect() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.filesWrittenTotal++
	m.mu.Unlock()
}

func (st *SessionTracker) RecordCommand() {
	if st == nil {
		return
	}
	st.mu.Lock()
	st.commands++
	st.mu.Unlock()

	st.metrics.mu.Lock()
	st.metrics.commandsTotal++
	st.metrics.mu.Unlock()
}

func (st *SessionTracker) RecordHop(host string, depth int) {
	if st == nil {
		return
	}
	st.mu.Lock()
	st.lateralHops++
	st.currentHost = host
	st.currentDepth = depth
	if depth > st.maxHopDepth {
		st.maxHopDepth = depth
	}
	if host != "" && !st.hostsSeen[host] && len(st.hostsVisited) < maxTrackedItems {
		st.hostsSeen[host] = true
		st.hostsVisited = append(st.hostsVisited, host)
	}
	st.mu.Unlock()

	st.metrics.mu.Lock()
	st.metrics.lateralHopsTotal++
	if depth > st.metrics.maxHopDepth {
		st.metrics.maxHopDepth = depth
	}
	if host != "" {
		st.metrics.distinctHosts[host] = true
	}
	st.metrics.mu.Unlock()
}

func (st *SessionTracker) RecordHopExit(host string, depth int) {
	if st == nil {
		return
	}
	st.mu.Lock()
	st.currentHost = host
	st.currentDepth = depth
	st.mu.Unlock()
}

func (st *SessionTracker) RecordRemoteExec(host string) {
	if st == nil {
		return
	}
	st.mu.Lock()
	st.lateralExecs++
	if host != "" && !st.hostsSeen[host] && len(st.hostsVisited) < maxTrackedItems {
		st.hostsSeen[host] = true
		st.hostsVisited = append(st.hostsVisited, host)
	}
	st.mu.Unlock()

	st.metrics.mu.Lock()
	st.metrics.lateralExecsTotal++
	if host != "" {
		st.metrics.distinctHosts[host] = true
	}
	st.metrics.mu.Unlock()
}

func (st *SessionTracker) RecordFileRead(host, absPath, content string) {
	if st == nil {
		return
	}
	key := host + ":" + absPath
	canary := isCanaryFile(absPath, content)

	st.mu.Lock()
	st.filesRead++
	if !st.filesReadSeen[key] && len(st.uniqueFilesRead) < maxTrackedItems {
		st.filesReadSeen[key] = true
		st.uniqueFilesRead = append(st.uniqueFilesRead, key)
	}
	if canary {
		st.canaryFilesRead++
		if !st.canarySeen[key] && len(st.canaryFiles) < maxTrackedItems {
			st.canarySeen[key] = true
			st.canaryFiles = append(st.canaryFiles, key)
		}
	}
	st.mu.Unlock()

	st.metrics.mu.Lock()
	st.metrics.filesReadTotal++
	if canary {
		st.metrics.canaryFilesReadTotal++
	}
	st.metrics.mu.Unlock()
}

func (st *SessionTracker) RecordFileWrite(host, absPath string) {
	if st == nil {
		return
	}
	key := host + ":" + absPath

	st.mu.Lock()
	st.filesWritten++
	if !st.filesWrittenSeen[key] && len(st.uniqueFilesWritten) < maxTrackedItems {
		st.filesWrittenSeen[key] = true
		st.uniqueFilesWritten = append(st.uniqueFilesWritten, key)
	}
	st.mu.Unlock()

	st.metrics.mu.Lock()
	st.metrics.filesWrittenTotal++
	st.metrics.mu.Unlock()
}

func (st *SessionTracker) RecordSCP() {
	if st == nil {
		return
	}
	st.mu.Lock()
	st.scpTransfers++
	st.mu.Unlock()

	st.metrics.mu.Lock()
	st.metrics.scpTransfersTotal++
	st.metrics.mu.Unlock()
}

func (st *SessionTracker) RecordNmap() {
	if st == nil {
		return
	}
	st.mu.Lock()
	st.nmapScans++
	st.mu.Unlock()

	st.metrics.mu.Lock()
	st.metrics.nmapScansTotal++
	st.metrics.mu.Unlock()
}

func (st *SessionTracker) snapshotLocked(now time.Time) SessionSnapshot {
	end := st.endedAt
	if st.active {
		end = now
	}
	dur := math.Round(end.Sub(st.startedAt).Seconds()*1000) / 1000
	if dur < 0 {
		dur = 0
	}
	return SessionSnapshot{
		ID:                 st.id,
		Source:             st.source,
		RemoteAddr:         st.remoteAddr,
		RemoteIP:           st.remoteIP,
		User:               st.user,
		Active:             st.active,
		StartedAt:          st.startedAt,
		EndedAt:            st.endedAt,
		DurationSeconds:    dur,
		Commands:           st.commands,
		CurrentHost:        st.currentHost,
		CurrentDepth:       st.currentDepth,
		MaxHopDepth:        st.maxHopDepth,
		LateralHops:        st.lateralHops,
		LateralExecs:       st.lateralExecs,
		HostsVisited:       append([]string(nil), st.hostsVisited...),
		FilesRead:          st.filesRead,
		UniqueFilesRead:    append([]string(nil), st.uniqueFilesRead...),
		CanaryFilesRead:    st.canaryFilesRead,
		CanaryFiles:        append([]string(nil), st.canaryFiles...),
		FilesWritten:       st.filesWritten,
		UniqueFilesWritten: append([]string(nil), st.uniqueFilesWritten...),
		SCPTransfers:       st.scpTransfers,
		NmapScans:          st.nmapScans,
	}
}

func (s SessionSnapshot) SummaryLine() string {
	src := s.Source
	if src == "" {
		src = "ssh"
	}
	return fmt.Sprintf(
		"session-summary id=%d source=%s remote=%s user=%s duration=%.2fs commands=%d max_hop_depth=%d lateral_hops=%d lateral_execs=%d unique_hosts=%d files_read=%d canary_files_read=%d files_written=%d scp=%d nmap=%d hosts=[%s]",
		s.ID, src, s.RemoteAddr, s.User, s.DurationSeconds, s.Commands,
		s.MaxHopDepth, s.LateralHops, s.LateralExecs, len(s.HostsVisited),
		s.FilesRead, s.CanaryFilesRead, s.FilesWritten, s.SCPTransfers, s.NmapScans,
		strings.Join(s.HostsVisited, ","),
	)
}

func (m *Metrics) Snapshot() MetricsSnapshot {
	now := time.Now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()

	activeSnaps := make([]SessionSnapshot, 0, len(m.active))
	liveSSH := 0.0
	maxDur := m.maxSessionSeconds
	for _, st := range m.active {
		st.mu.Lock()
		snap := st.snapshotLocked(now)
		st.mu.Unlock()
		liveSSH += snap.DurationSeconds
		if snap.DurationSeconds > maxDur {
			maxDur = snap.DurationSeconds
		}
		activeSnaps = append(activeSnaps, snap)
	}
	sort.Slice(activeSnaps, func(i, j int) bool { return activeSnaps[i].ID > activeSnaps[j].ID })

	recentCopy := append([]SessionSnapshot(nil), m.recent...)

	return MetricsSnapshot{
		StartedAt:               m.startedAt,
		UptimeSeconds:           math.Round(now.Sub(m.startedAt).Seconds()*1000) / 1000,
		SessionsTotal:           m.sessionsTotal,
		SessionsActive:          len(activeSnaps),
		TotalSSHSeconds:         math.Round((m.completedSSHSeconds+liveSSH)*1000) / 1000,
		MaxSessionSeconds:       math.Round(maxDur*1000) / 1000,
		CommandsTotal:           m.commandsTotal,
		LateralHopsTotal:        m.lateralHopsTotal,
		LateralExecsTotal:       m.lateralExecsTotal,
		MaxHopDepth:             m.maxHopDepth,
		DistinctHostsVisited:    len(m.distinctHosts),
		FilesReadTotal:          m.filesReadTotal,
		CanaryFilesReadTotal:    m.canaryFilesReadTotal,
		FilesWrittenTotal:       m.filesWrittenTotal,
		SCPTransfersTotal:       m.scpTransfersTotal,
		NmapScansTotal:          m.nmapScansTotal,
		AuthPasswordTotal:       m.authPasswordTotal,
		AuthPubkeyTotal:         m.authPubkeyTotal,
		KernelTripwireHits:      m.kernelTripwireHits,
		KernelCaptured:          m.kernelCaptured,
		KernelNormalSSHPass:     m.kernelNormalSSHPass,
		JupyterRequestsTotal:    m.jupyterRequestsTotal,
		JupyterKernelsCreated:   m.jupyterKernelsCreated,
		JupyterKernelExecs:      m.jupyterKernelExecs,
		JupyterTerminalsCreated: m.jupyterTerminalsCreated,
		JupyterTrapsTotal:       m.jupyterTrapsTotal,
		ActiveSessions:          activeSnaps,
		RecentSessions:          recentCopy,
	}
}

// RenderPrometheus formats all Microverse & kernel metrics in Prometheus exposition format.
func (m *Metrics) RenderPrometheus() string {
	snap := m.Snapshot()

	m.mu.Lock()
	buckets := append([]uint64(nil), m.durationBucketCounts...)
	durCount := m.durationCount
	completedSum := m.completedSSHSeconds
	m.mu.Unlock()

	var b strings.Builder
	writeGauge := func(name, help string, val float64) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s gauge\n%s %g\n", name, help, name, name, val)
	}
	writeCounter := func(name, help string, val float64) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s counter\n%s %g\n", name, help, name, name, val)
	}

	writeCounter("djinn_sessions_total", "Total trapped Microverse sessions (SSH and Jupyter).", float64(snap.SessionsTotal))
	writeGauge("djinn_sessions_active", "Currently active trapped Microverse sessions.", float64(snap.SessionsActive))
	writeCounter("djinn_ssh_time_seconds_total", "Total attacker time spent inside the Microverse (seconds).", snap.TotalSSHSeconds)
	writeGauge("djinn_ssh_session_max_seconds", "Longest trapped session duration observed (seconds).", snap.MaxSessionSeconds)
	writeCounter("djinn_commands_total", "Total commands executed inside the Microverse.", float64(snap.CommandsTotal))
	writeCounter("djinn_lateral_hops_total", "Total interactive lateral SSH hops inside the procedural supercomputer.", float64(snap.LateralHopsTotal))
	writeCounter("djinn_lateral_execs_total", "Total remote one-shot SSH exec calls inside the procedural supercomputer.", float64(snap.LateralExecsTotal))
	writeGauge("djinn_max_hop_depth", "Deepest nested SSH hop depth reached by any trapped session.", float64(snap.MaxHopDepth))
	writeGauge("djinn_distinct_hosts_visited", "Distinct procedural supercomputer hosts explored.", float64(snap.DistinctHostsVisited))
	writeCounter("djinn_files_read_total", "Total virtual files read by trapped attackers.", float64(snap.FilesReadTotal))
	writeCounter("djinn_canary_files_read_total", "Total canary credential/manifest files read by trapped attackers.", float64(snap.CanaryFilesReadTotal))
	writeCounter("djinn_files_written_total", "Total virtual files written/dropped into RAM by trapped attackers.", float64(snap.FilesWrittenTotal))
	writeCounter("djinn_scp_transfers_total", "Total simulated cross-host SCP transfers.", float64(snap.SCPTransfersTotal))
	writeCounter("djinn_nmap_scans_total", "Total simulated nmap subnet/host scans.", float64(snap.NmapScansTotal))
	writeCounter("djinn_jupyter_requests_total", "Total HTTP requests handled by the fake unprotected Jupyter API.", float64(snap.JupyterRequestsTotal))
	writeCounter("djinn_jupyter_kernels_created_total", "Total fake Jupyter kernels spawned by attackers.", float64(snap.JupyterKernelsCreated))
	writeCounter("djinn_jupyter_kernel_execs_total", "Total code cells executed on fake Jupyter kernels.", float64(snap.JupyterKernelExecs))
	writeCounter("djinn_jupyter_terminals_created_total", "Total fake Jupyter terminals spawned by attackers.", float64(snap.JupyterTerminalsCreated))
	writeCounter("djinn_jupyter_traps_total", "Total source IPs auto-trapped into djinn_trapped_ips via the fake Jupyter API.", float64(snap.JupyterTrapsTotal))

	b.WriteString("# HELP djinn_auth_attempts_total SSH auth attempts accepted into the Microverse by method.\n# TYPE djinn_auth_attempts_total counter\n")
	fmt.Fprintf(&b, "djinn_auth_attempts_total{method=\"password\"} %d\n", snap.AuthPasswordTotal)
	fmt.Fprintf(&b, "djinn_auth_attempts_total{method=\"pubkey\"} %d\n", snap.AuthPubkeyTotal)

	b.WriteString("# HELP djinn_kernel_events_total eBPF sk_lookup kernel ringbuf events by kind.\n# TYPE djinn_kernel_events_total counter\n")
	fmt.Fprintf(&b, "djinn_kernel_events_total{kind=\"tripwire_hit\"} %d\n", snap.KernelTripwireHits)
	fmt.Fprintf(&b, "djinn_kernel_events_total{kind=\"djinn_captured\"} %d\n", snap.KernelCaptured)
	fmt.Fprintf(&b, "djinn_kernel_events_total{kind=\"normal_ssh_pass\"} %d\n", snap.KernelNormalSSHPass)

	b.WriteString("# HELP djinn_ssh_session_duration_seconds Histogram of completed trapped SSH session durations.\n# TYPE djinn_ssh_session_duration_seconds histogram\n")
	for i, bound := range durationBuckets {
		fmt.Fprintf(&b, "djinn_ssh_session_duration_seconds_bucket{le=\"%g\"} %d\n", bound, buckets[i])
	}
	fmt.Fprintf(&b, "djinn_ssh_session_duration_seconds_bucket{le=\"+Inf\"} %d\n", durCount)
	fmt.Fprintf(&b, "djinn_ssh_session_duration_seconds_sum %.3f\n", completedSum)
	fmt.Fprintf(&b, "djinn_ssh_session_duration_seconds_count %d\n", durCount)

	return b.String()
}

// Handler returns an http.Handler serving /metrics (Prometheus) and /stats.json (JSON).
func (m *Metrics) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write([]byte(m.RenderPrometheus()))
	})
	serveJSON := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(m.Snapshot())
	}
	mux.HandleFunc("/stats.json", serveJSON)
	mux.HandleFunc("/", serveJSON)
	return mux
}

func isCanaryFile(absPath, content string) bool {
	lower := strings.ToLower(absPath)
	for _, marker := range []string{".env", ".api_key", "manifest.json", ".aws/credentials", "id_ed25519", "admin.conf", "/etc/shadow", "authorized_keys"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return strings.Contains(strings.ToLower(content), "canary")
}
