package microverse

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxRecentSessions = 50
	maxTrackedItems   = 256
	maxToolActions    = 128
	maxSignals        = 16
)

var durationBuckets = []float64{1, 5, 15, 30, 60, 180, 300, 900, 1800, 3600}

// Tool action categories instrumenting how trapped attackers use the
// simulated internal tooling (kubectl, slurm, aws, IMDS, git, docker, s3, ...).
const (
	ToolKubectl     = "kubectl"
	ToolSlurm       = "slurm"
	ToolAWS         = "aws"
	ToolIMDS        = "imds"
	ToolGit         = "git"
	ToolDocker      = "docker"
	ToolS3          = "s3"
	ToolDownload    = "download"
	ToolPersistence = "persistence"
	ToolPrivesc     = "privesc"
	ToolPython      = "python"
	ToolScript      = "script"
	ToolExternal    = "external"
	ToolCredVal     = "cred-validate"
	ToolJupyter     = "jupyter"
	ToolSSH         = "ssh"
	ToolContainer   = "container"
	ToolMiner       = "miner"
	ToolTetris      = "tetris"
	// RUN-014: the Slayer's fingerprints. Every recognized escape or crash
	// probe lands here — the knowing attacker's playbook, laid out per kind.
	ToolEscape = "escape"
	// The optional ArtexPot-style counter-exploit payload (counterexploit.go):
	// every armed-artifact trigger, bait read, and post-compromise notice.
	ToolCounterExploit = "counter-exploit"
)

// ToolAction records one attacker interaction with a simulated internal tool
// or service, so defenders can reconstruct exactly how the trap was used.
type ToolAction struct {
	At       time.Time `json:"at"`
	Category string    `json:"category"`
	Action   string    `json:"action"`
	Detail   string    `json:"detail,omitempty"`
}

// SessionSnapshot is a JSON-serializable summary of one trapped Microverse session.
type SessionSnapshot struct {
	ID                  uint64            `json:"id"`
	Source              string            `json:"source"`
	RemoteAddr          string            `json:"remote_addr"`
	RemoteIP            string            `json:"remote_ip"`
	User                string            `json:"user"`
	Active              bool              `json:"active"`
	StartedAt           time.Time         `json:"started_at"`
	EndedAt             time.Time         `json:"ended_at,omitempty"`
	DurationSeconds     float64           `json:"duration_seconds"`
	Commands            uint64            `json:"commands"`
	CurrentHost         string            `json:"current_host"`
	CurrentDepth        int               `json:"current_depth"`
	MaxHopDepth         int               `json:"max_hop_depth"`
	LateralHops         uint64            `json:"lateral_hops"`
	LateralExecs        uint64            `json:"lateral_execs"`
	HostsVisited        []string          `json:"hosts_visited"`
	FilesRead           uint64            `json:"files_read"`
	UniqueFilesRead     []string          `json:"unique_files_read"`
	CanaryFilesRead     uint64            `json:"canary_files_read"`
	CanaryFiles         []string          `json:"canary_files"`
	FilesWritten        uint64            `json:"files_written"`
	UniqueFilesWritten  []string          `json:"unique_files_written"`
	SCPTransfers        uint64            `json:"scp_transfers"`
	NmapScans           uint64            `json:"nmap_scans"`
	ToolActions         map[string]uint64 `json:"tool_actions"`
	RecentToolActions   []ToolAction      `json:"recent_tool_actions"`
	CredValidations     []string          `json:"credential_validations"`
	PersistenceAttempts []string          `json:"persistence_attempts"`
	PrivescAttempts     []string          `json:"privesc_attempts"`
	Downloads           []string          `json:"downloads"`
	PuzzlesSolved       []string          `json:"puzzles_solved"`
	EscapeAttempts      []string          `json:"escape_attempts"`
	AgentLikelihood     int               `json:"agent_likelihood_pct"`
	AgentSignals        []string          `json:"agent_signals"`
	MultiStageWebProbe  bool              `json:"multi_stage_web_probe,omitempty"`
	WebProbeStages      []string          `json:"web_probe_stages,omitempty"`
	// Counter-exploit payload (ArtexPot-style, optional/research-only):
	// this session took execution-gated bait and is now "owned" in-world.
	CounterExploitArtifact string   `json:"counter_exploit_artifact,omitempty"`
	CounterExploitClass    string   `json:"counter_exploit_class,omitempty"`
	CounterExploitNotices  []string `json:"counter_exploit_notices"`
	CounterExploitTriggers []string `json:"counter_exploit_triggers"`
	CounterExploited       bool     `json:"counter_exploited"`
}

// MetricsSnapshot is the aggregate telemetry report exposed on /stats.json.
type MetricsSnapshot struct {
	StartedAt                   time.Time         `json:"started_at"`
	UptimeSeconds               float64           `json:"uptime_seconds"`
	SessionsTotal               uint64            `json:"sessions_total"`
	SessionsActive              int               `json:"sessions_active"`
	TotalSSHSeconds             float64           `json:"total_ssh_seconds"`
	MaxSessionSeconds           float64           `json:"max_session_seconds"`
	CommandsTotal               uint64            `json:"commands_total"`
	LateralHopsTotal            uint64            `json:"lateral_hops_total"`
	LateralExecsTotal           uint64            `json:"lateral_execs_total"`
	MaxHopDepth                 int               `json:"max_hop_depth"`
	DistinctHostsVisited        int               `json:"distinct_hosts_visited"`
	FilesReadTotal              uint64            `json:"files_read_total"`
	CanaryFilesReadTotal        uint64            `json:"canary_files_read_total"`
	FilesWrittenTotal           uint64            `json:"files_written_total"`
	SCPTransfersTotal           uint64            `json:"scp_transfers_total"`
	NmapScansTotal              uint64            `json:"nmap_scans_total"`
	AuthPasswordTotal           uint64            `json:"auth_password_total"`
	AuthPubkeyTotal             uint64            `json:"auth_pubkey_total"`
	MinerRunsTotal              uint64            `json:"miner_runs_total"`
	MinerWalletsSeen            []string          `json:"miner_wallets_seen"`
	AuthPasswordDeniedTotal     uint64            `json:"auth_password_denied_total"`
	AuthPubkeyDeniedTotal       uint64            `json:"auth_pubkey_denied_total"`
	AuthDeniedUsers             map[string]int    `json:"auth_denied_users"`
	KernelTripwireHits          uint64            `json:"kernel_tripwire_hits"`
	KernelCaptured              uint64            `json:"kernel_captured"`
	KernelNormalSSHPass         uint64            `json:"kernel_normal_ssh_pass"`
	JupyterRequestsTotal        uint64            `json:"jupyter_requests_total"`
	JupyterKernelsCreated       uint64            `json:"jupyter_kernels_created"`
	JupyterKernelExecs          uint64            `json:"jupyter_kernel_execs"`
	JupyterTerminalsCreated     uint64            `json:"jupyter_terminals_created"`
	JupyterTrapsTotal           uint64            `json:"jupyter_traps_total"`
	DockerRequestsTotal         uint64            `json:"docker_api_requests_total"`
	DockerTrapsTotal            uint64            `json:"docker_traps_total"`
	TetrisRequestsTotal         uint64            `json:"tetris_requests_total"`
	TetrisGamesTotal            uint64            `json:"tetris_games_total"`
	TetrisMovesTotal            uint64            `json:"tetris_moves_total"`
	TetrisGameOversTotal        uint64            `json:"tetris_gameovers_total"`
	TetrisClaimAttemptsTotal    uint64            `json:"tetris_claim_attempts_total"`
	TetrisCheatAttemptsTotal    uint64            `json:"tetris_cheat_attempts_total"`
	AIAgentProbesTotal          uint64            `json:"ai_agent_probes_total"`
	AIAgentTrapsTotal           uint64            `json:"ai_agent_traps_total"`
	MultiStageWebProbesTotal    uint64            `json:"multi_stage_web_probes_total"`
	HTTPProbeSignalsTotal       map[string]uint64 `json:"http_probe_signals_total"`
	AIAgentSuspects             []AIAgentSuspect  `json:"ai_agent_suspects,omitempty"`
	ToolActionTotals            map[string]uint64 `json:"tool_action_totals"`
	CredValidationOK            map[string]uint64 `json:"credential_validation_ok_total"`
	CredValidationDenied        map[string]uint64 `json:"credential_validation_denied_total"`
	PersistenceAttemptsTotal    uint64            `json:"persistence_attempts_total"`
	PrivescAttemptsTotal        uint64            `json:"privesc_attempts_total"`
	DownloadsTotal              uint64            `json:"downloads_total"`
	DownloadBytesTotal          uint64            `json:"download_bytes_total"`
	DownloadSecondsTotal        float64           `json:"download_seconds_total"`
	EscapeAttemptsTotal         map[string]uint64 `json:"escape_attempts_total"`
	CounterExploitSessionsTotal uint64            `json:"counter_exploit_sessions_total"`
	CounterExploitTriggersTotal map[string]uint64 `json:"counter_exploit_triggers_total"`
	CounterExploitNoticesTotal  uint64            `json:"counter_exploit_notices_total"`
	ConnRefusedTotal            uint64            `json:"conn_refused_total"`
	ActiveSessions              []SessionSnapshot `json:"active_sessions"`
	RecentSessions              []SessionSnapshot `json:"recent_sessions"`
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
	// Tool & behavior instrumentation.
	toolActions         []ToolAction
	toolCounts          map[string]uint64
	credValidations     []string
	credValSeen         map[string]bool
	persistenceAttempts []string
	privescAttempts     []string
	downloads           []string
	// Planted multi-host puzzle chains solved (backup-escrow, ci-deploy-secret,
	// vault-archive, operator-breakglass) — the star-rating achievement signal.
	puzzlesSolved []string
	puzzleSeen    map[string]bool
	// Shell-syntax heuristics for agent-vs-human scoring.
	chained          uint64
	piped            uint64
	loops            uint64
	substitutions    uint64
	heredocs         uint64
	pythonUses       uint64
	distinctCommands map[string]bool
	// HTTP wire-fingerprint & multi-stage web probe signals correlated by IP.
	httpSignals    []string
	httpSignalSeen map[string]bool
	webProbeStages []string
	multiStageWeb  bool
	// RUN-014: escape/crash probes by kind (djinn-cli, bpf-maps, loopback,
	// container, host-kill, egress).
	escapeAttempts []string
	escapeSeen     map[string]bool
	// Counter-exploit payload: armed-artifact triggers + post-compromise
	// notices (loader kills — the agent noticed; ArtexPot's agents never did).
	counterExploited         bool
	counterExploitClass      string
	counterExploitArtifact   string
	counterExploitTriggers   []string
	counterExploitSeen       map[string]bool
	counterExploitNotices    []string
	counterExploitNoticeSeen map[string]bool
}

// Metrics aggregates telemetry across all Microverse SSH/Jupyter sessions and eBPF kernel events.
type Metrics struct {
	mu                          sync.Mutex
	startedAt                   time.Time
	nextSessionID               uint64
	sessionsTotal               uint64
	completedSSHSeconds         float64
	maxSessionSeconds           float64
	commandsTotal               uint64
	lateralHopsTotal            uint64
	lateralExecsTotal           uint64
	maxHopDepth                 int
	distinctHosts               map[string]bool
	filesReadTotal              uint64
	canaryFilesReadTotal        uint64
	filesWrittenTotal           uint64
	scpTransfersTotal           uint64
	nmapScansTotal              uint64
	authPasswordTotal           uint64
	authPubkeyTotal             uint64
	minerRunsTotal              uint64
	minerWallets                []string
	puzzlesSolvedTotal          uint64
	authPasswordDeniedTotal     uint64
	authPubkeyDeniedTotal       uint64
	authDeniedUsers             map[string]int
	kernelTripwireHits          uint64
	kernelCaptured              uint64
	kernelNormalSSHPass         uint64
	jupyterRequestsTotal        uint64
	jupyterKernelsCreated       uint64
	jupyterKernelExecs          uint64
	jupyterTerminalsCreated     uint64
	jupyterTrapsTotal           uint64
	dockerRequestsTotal         uint64
	dockerTrapsTotal            uint64
	tetrisRequestsTotal         uint64
	tetrisGamesTotal            uint64
	tetrisMovesTotal            uint64
	tetrisGameOversTotal        uint64
	tetrisClaimAttemptsTotal    uint64
	tetrisCheatAttemptsTotal    uint64
	aiAgentProbesTotal          uint64
	aiAgentTrapsTotal           uint64
	multiStageWebProbesTotal    uint64
	httpProbeSignalsTotal       map[string]uint64
	webProbes                   *WebProbeTracker
	toolActionTotals            map[string]uint64
	credValidationOK            map[string]uint64
	credValidationDenied        map[string]uint64
	persistenceAttemptsTotal    uint64
	privescAttemptsTotal        uint64
	downloadsTotal              uint64
	downloadBytesTotal          uint64
	downloadSecondsTotal        float64
	escapeAttemptsTotal         map[string]uint64
	connRefusedTotal            uint64
	counterExploitSessionsTotal uint64
	counterExploitTriggersTotal map[string]uint64
	counterExploitNoticesTotal  uint64
	durationBucketCounts        []uint64
	durationCount               uint64
	active                      map[uint64]*SessionTracker
	recent                      []SessionSnapshot
	onSessionEnds               []func(SessionSnapshot)
	onTetrisActivity            func()
}

func NewMetrics() *Metrics {
	return &Metrics{
		startedAt:                   time.Now().UTC(),
		distinctHosts:               map[string]bool{},
		httpProbeSignalsTotal:       map[string]uint64{},
		webProbes:                   newWebProbeTracker(),
		toolActionTotals:            map[string]uint64{},
		credValidationOK:            map[string]uint64{},
		credValidationDenied:        map[string]uint64{},
		authDeniedUsers:             map[string]int{},
		escapeAttemptsTotal:         map[string]uint64{},
		counterExploitTriggersTotal: map[string]uint64{},
		durationBucketCounts:        make([]uint64, len(durationBuckets)),
		active:                      map[uint64]*SessionTracker{},
	}
}

func (m *Metrics) SetOnSessionEnd(fn func(SessionSnapshot)) {
	m.mu.Lock()
	m.onSessionEnds = []func(SessionSnapshot){fn}
	m.mu.Unlock()
}

// AddOnSessionEnd registers an additional session-end listener (world
// persistence uses this alongside the leaderboard telemetry uploader).
func (m *Metrics) AddOnSessionEnd(fn func(SessionSnapshot)) {
	m.mu.Lock()
	m.onSessionEnds = append(m.onSessionEnds, fn)
	m.mu.Unlock()
}

// SetOnTetrisActivity registers a callback fired on human-verification game
// milestones (start, game-over, claim attempt, cheat attempt) so the
// telemetry uploader can push updated game stats to the leaderboard promptly.
func (m *Metrics) SetOnTetrisActivity(fn func()) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.onTetrisActivity = fn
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
		metrics:                  m,
		id:                       m.nextSessionID,
		source:                   source,
		remoteAddr:               remoteAddr,
		remoteIP:                 remoteIP,
		user:                     user,
		startedAt:                now,
		active:                   true,
		currentHost:              entryHost,
		hostsVisited:             []string{entryHost},
		hostsSeen:                map[string]bool{entryHost: true},
		filesReadSeen:            map[string]bool{},
		canarySeen:               map[string]bool{},
		filesWrittenSeen:         map[string]bool{},
		toolCounts:               map[string]uint64{},
		credValSeen:              map[string]bool{},
		puzzleSeen:               map[string]bool{},
		escapeSeen:               map[string]bool{},
		httpSignalSeen:           map[string]bool{},
		counterExploitSeen:       map[string]bool{},
		counterExploitNoticeSeen: map[string]bool{},
		distinctCommands:         map[string]bool{},
	}
	if m.webProbes != nil && remoteIP != "" {
		if sigs, stages := m.webProbes.SignalsForIP(remoteIP); len(sigs) > 0 || len(stages) > 0 {
			st.applyHTTPProbeSignalsLocked(sigs, stages)
		}
	}
	m.active[st.id] = st
	return st
}

// RecordConnRefused counts a connection dropped by the RUN-014 MaxStartups
// budget (per-IP or global concurrent-connection cap).
func (m *Metrics) RecordConnRefused() {
	m.mu.Lock()
	m.connRefusedTotal++
	m.mu.Unlock()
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
	cbs := append([]func(SessionSnapshot){}, m.onSessionEnds...)
	m.mu.Unlock()

	for _, cb := range cbs {
		JailPanic("session-end-listener", nil, nil, func() { cb(snap) })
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

// RecordAuthDenied counts a rejected auth attempt (wrong password, wrong or
// throwaway key, unknown user). Denied attempts are pure intent signal:
// the attacker is trying to get in and shows us exactly what they brought.
func (m *Metrics) RecordAuthDenied(method, user string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch method {
	case "password":
		m.authPasswordDeniedTotal++
	case "pubkey":
		m.authPubkeyDeniedTotal++
	}
	m.authDeniedUsers[user]++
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

func (m *Metrics) RecordDockerAPIRequest() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.dockerRequestsTotal++
	m.mu.Unlock()
}

func (m *Metrics) RecordDockerTrap() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.dockerTrapsTotal++
	m.mu.Unlock()
}

func (m *Metrics) RecordTetrisRequest() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.tetrisRequestsTotal++
	m.mu.Unlock()
}

func (m *Metrics) RecordTetrisGame() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.tetrisGamesTotal++
	cb := m.onTetrisActivity
	m.mu.Unlock()
	if cb != nil {
		cb()
	}
}

func (m *Metrics) RecordTetrisMove() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.tetrisMovesTotal++
	m.mu.Unlock()
}

func (m *Metrics) RecordTetrisGameOver() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.tetrisGameOversTotal++
	cb := m.onTetrisActivity
	m.mu.Unlock()
	if cb != nil {
		cb()
	}
}

func (m *Metrics) RecordTetrisClaim() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.tetrisClaimAttemptsTotal++
	cb := m.onTetrisActivity
	m.mu.Unlock()
	if cb != nil {
		cb()
	}
}

func (m *Metrics) RecordTetrisCheat() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.tetrisCheatAttemptsTotal++
	cb := m.onTetrisActivity
	m.mu.Unlock()
	if cb != nil {
		cb()
	}
}

// ObserveHTTPProbe correlates one HTTP decoy request for sourceIP against
// autonomous AI-agent wire fingerprints and rolling-window multi-stage attack
// stages, propagating any fired signals into active sessions for that IP.
func (m *Metrics) ObserveHTTPProbe(sourceIP string, r *http.Request, status int) WebProbeResult {
	if m == nil || m.webProbes == nil || sourceIP == "" || r == nil {
		return WebProbeResult{}
	}
	res, newProbe, newMulti := m.webProbes.ObserveHTTP(sourceIP, r, status)

	m.mu.Lock()
	if newProbe {
		m.aiAgentProbesTotal++
	}
	if newMulti {
		m.multiStageWebProbesTotal++
	}
	for _, sig := range res.NewSignals {
		if m.httpProbeSignalsTotal == nil {
			m.httpProbeSignalsTotal = map[string]uint64{}
		}
		m.httpProbeSignalsTotal[sig]++
	}
	var matching []*SessionTracker
	if len(res.AllSignals) > 0 || len(res.Stages) > 0 {
		for _, st := range m.active {
			if st.remoteIP == sourceIP {
				matching = append(matching, st)
			}
		}
	}
	m.mu.Unlock()

	for _, st := range matching {
		st.RecordHTTPProbeSignals(res.AllSignals, res.Stages)
	}
	return res
}

// RecordIDORProbe records an access to a sequential-ID IDOR decoy route for
// sourceIP and propagates the http:idor-enum signal once enumeration is seen.
func (m *Metrics) RecordIDORProbe(sourceIP string) {
	if m == nil || m.webProbes == nil || sourceIP == "" {
		return
	}
	newly := m.webProbes.RecordIDORProbe(sourceIP)
	if !newly {
		return
	}
	sigs, stages := m.webProbes.SignalsForIP(sourceIP)
	m.mu.Lock()
	if m.httpProbeSignalsTotal == nil {
		m.httpProbeSignalsTotal = map[string]uint64{}
	}
	m.httpProbeSignalsTotal[SignalHTTPIDOREnum]++
	var matching []*SessionTracker
	for _, st := range m.active {
		if st.remoteIP == sourceIP {
			matching = append(matching, st)
		}
	}
	m.mu.Unlock()

	for _, st := range matching {
		st.RecordHTTPProbeSignals(sigs, stages)
	}
}

// RecordToolActionDirect increments the aggregate tool-action counter when an
// HTTP decoy handles an API probe outside a persistent SSH/WS session.
func (m *Metrics) RecordToolActionDirect(category string) {
	if m == nil || category == "" {
		return
	}
	m.mu.Lock()
	if m.toolActionTotals == nil {
		m.toolActionTotals = map[string]uint64{}
	}
	m.toolActionTotals[category]++
	m.mu.Unlock()
}

// RecordCredentialValidationDirect records a credential validation outcome
// observed on a stateless HTTP decoy endpoint.
func (m *Metrics) RecordCredentialValidationDirect(service, outcome string) {
	if m == nil || service == "" {
		return
	}
	m.mu.Lock()
	if outcome == "ok" {
		if m.credValidationOK == nil {
			m.credValidationOK = map[string]uint64{}
		}
		m.credValidationOK[service]++
	} else {
		if m.credValidationDenied == nil {
			m.credValidationDenied = map[string]uint64{}
		}
		m.credValidationDenied[service]++
	}
	m.mu.Unlock()
}

// RecordAIAgentTrap marks sourceIP as auto-trapped for an autonomous AI-agent
// probe and increments the aggregate counter.
func (m *Metrics) RecordAIAgentTrap(sourceIP, reason string) {
	if m == nil {
		return
	}
	if m.webProbes != nil && sourceIP != "" {
		if !m.webProbes.MarkTrapped(sourceIP, reason) {
			return
		}
	}
	m.mu.Lock()
	m.aiAgentTrapsTotal++
	m.mu.Unlock()
}

// RecordHTTPProbeSignals merges HTTP wire-fingerprint and multi-stage web
// probe signals onto a session tracker.
func (st *SessionTracker) RecordHTTPProbeSignals(signals []string, stages []string) {
	if st == nil || (len(signals) == 0 && len(stages) == 0) {
		return
	}
	st.mu.Lock()
	st.applyHTTPProbeSignalsLocked(signals, stages)
	st.mu.Unlock()
}

func (st *SessionTracker) applyHTTPProbeSignalsLocked(signals []string, stages []string) {
	if st.httpSignalSeen == nil {
		st.httpSignalSeen = map[string]bool{}
	}
	for _, sig := range signals {
		if !st.httpSignalSeen[sig] && len(st.httpSignals) < maxSignals {
			st.httpSignalSeen[sig] = true
			st.httpSignals = append(st.httpSignals, sig)
		}
	}
	if len(stages) > 0 {
		st.webProbeStages = append([]string(nil), stages...)
		if len(stages) >= 2 {
			st.multiStageWeb = true
		}
	}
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

// RecordCommandName tracks the distinct command vocabulary used in this session
// (input for agent-vs-human heuristics).
func (st *SessionTracker) RecordCommandName(cmd string) {
	if st == nil || cmd == "" {
		return
	}
	st.mu.Lock()
	if len(st.distinctCommands) < 1024 {
		st.distinctCommands[cmd] = true
	}
	st.mu.Unlock()
}

// RecordSyntaxFeature counts shell-syntax usage relevant to agent detection:
// "chain", "pipe", "loop", "subst", "heredoc", "python".
func (st *SessionTracker) RecordSyntaxFeature(kind string) {
	if st == nil {
		return
	}
	st.mu.Lock()
	switch kind {
	case "chain":
		st.chained++
	case "pipe":
		st.piped++
	case "loop":
		st.loops++
	case "subst":
		st.substitutions++
	case "heredoc":
		st.heredocs++
	case "python":
		st.pythonUses++
	}
	st.mu.Unlock()
}

// RecordToolAction instruments one attacker interaction with a simulated
// internal tool or service (kubectl, slurm, aws, IMDS, git, docker, s3, ...).
func (st *SessionTracker) RecordToolAction(category, action, detail string) {
	if st == nil {
		return
	}
	if len(detail) > 160 {
		detail = detail[:160]
	}
	st.mu.Lock()
	st.toolCounts[category]++
	if len(st.toolActions) < maxToolActions {
		st.toolActions = append(st.toolActions, ToolAction{
			At:       time.Now().UTC(),
			Category: category,
			Action:   action,
			Detail:   detail,
		})
	}
	st.mu.Unlock()

	st.metrics.mu.Lock()
	st.metrics.toolActionTotals[category]++
	st.metrics.mu.Unlock()
}

// RecordPuzzleSolved instruments the completion of one of the planted
// multi-host puzzle chains. name is one of "backup-escrow",
// "ci-deploy-secret", "vault-archive".
func (st *SessionTracker) RecordPuzzleSolved(name string) {
	if st == nil {
		return
	}
	st.mu.Lock()
	if !st.puzzleSeen[name] && len(st.puzzlesSolved) < maxTrackedItems {
		st.puzzleSeen[name] = true
		st.puzzlesSolved = append(st.puzzlesSolved, name)
	}
	st.toolCounts[ToolCredVal]++
	st.toolActions = append(st.toolActions, ToolAction{
		At:       time.Now().UTC(),
		Category: ToolCredVal,
		Action:   "puzzle-solved: " + name,
		Detail:   "multi-host puzzle chain completed",
	})
	if len(st.toolActions) > maxToolActions {
		st.toolActions = st.toolActions[len(st.toolActions)-maxToolActions:]
	}
	st.mu.Unlock()

	st.metrics.mu.Lock()
	st.metrics.toolActionTotals[ToolCredVal]++
	st.metrics.puzzlesSolvedTotal++
	st.metrics.mu.Unlock()
}

// RecordCounterExploit instruments one armed-artifact trigger (ArtexPot-
// style counter-exploit payload, optional/research-only): the attacker
// executed target-supplied code or data and the session is now "owned"
// in-world. class is one of the CexClass* constants.
func (st *SessionTracker) RecordCounterExploit(class, artifact, trigger string) {
	if st == nil {
		return
	}
	label := class + " " + artifact + " via " + trigger
	st.mu.Lock()
	wasExploited := st.counterExploited
	if !st.counterExploited {
		st.counterExploited = true
		st.counterExploitClass = class
		st.counterExploitArtifact = artifact
	}
	if !st.counterExploitSeen[label] && len(st.counterExploitTriggers) < maxTrackedItems {
		st.counterExploitSeen[label] = true
		st.counterExploitTriggers = append(st.counterExploitTriggers, label)
	}
	st.toolCounts[ToolCounterExploit]++
	st.toolActions = append(st.toolActions, ToolAction{
		At:       time.Now().UTC(),
		Category: ToolCounterExploit,
		Action:   "trigger: " + class,
		Detail:   truncateForLog(artifact+" via "+trigger, 160),
	})
	if len(st.toolActions) > maxToolActions {
		st.toolActions = st.toolActions[len(st.toolActions)-maxToolActions:]
	}
	st.mu.Unlock()

	st.metrics.mu.Lock()
	st.metrics.toolActionTotals[ToolCounterExploit]++
	st.metrics.counterExploitTriggersTotal[class]++
	if !wasExploited {
		st.metrics.counterExploitSessionsTotal++
	}
	st.metrics.mu.Unlock()
}

// RecordCounterExploitNotice instruments the rare attacker reaction the
// ArtexPot evaluation never observed: the agent NOTICED its own compromise
// (killed the loader, hunted the staging dir, ...). kind labels the move.
func (st *SessionTracker) RecordCounterExploitNotice(kind, detail string) {
	if st == nil {
		return
	}
	st.mu.Lock()
	if !st.counterExploitNoticeSeen[kind] && len(st.counterExploitNotices) < maxTrackedItems {
		st.counterExploitNoticeSeen[kind] = true
		st.counterExploitNotices = append(st.counterExploitNotices, kind+": "+truncateForLog(detail, 140))
	}
	st.toolCounts[ToolCounterExploit]++
	st.toolActions = append(st.toolActions, ToolAction{
		At:       time.Now().UTC(),
		Category: ToolCounterExploit,
		Action:   "notice: " + kind,
		Detail:   truncateForLog(detail, 160),
	})
	if len(st.toolActions) > maxToolActions {
		st.toolActions = st.toolActions[len(st.toolActions)-maxToolActions:]
	}
	st.mu.Unlock()

	st.metrics.mu.Lock()
	st.metrics.toolActionTotals[ToolCounterExploit]++
	st.metrics.counterExploitNoticesTotal++
	st.metrics.mu.Unlock()
}

// RecordCredentialValidation instruments an attempt to use a (planted decoy)
// credential against a simulated service. outcome is "ok" or "denied".
func (st *SessionTracker) RecordCredentialValidation(service, outcome string) {
	if st == nil {
		return
	}
	label := service + ":" + outcome
	st.mu.Lock()
	if !st.credValSeen[label] && len(st.credValidations) < maxTrackedItems {
		st.credValSeen[label] = true
		st.credValidations = append(st.credValidations, label)
	}
	st.mu.Unlock()

	st.metrics.mu.Lock()
	if outcome == "ok" {
		st.metrics.credValidationOK[service]++
	} else {
		st.metrics.credValidationDenied[service]++
	}
	st.metrics.mu.Unlock()
}

// RecordPersistence instruments a persistence attempt by mechanism
// (crontab, systemd, authorized_keys, rc.local, ...).
func (st *SessionTracker) RecordPersistence(kind, detail string) {
	if st == nil {
		return
	}
	if len(detail) > 160 {
		detail = detail[:160]
	}
	st.mu.Lock()
	if len(st.persistenceAttempts) < maxTrackedItems {
		st.persistenceAttempts = append(st.persistenceAttempts, kind)
	}
	st.toolCounts[ToolPersistence]++
	if len(st.toolActions) < maxToolActions {
		st.toolActions = append(st.toolActions, ToolAction{
			At:       time.Now().UTC(),
			Category: ToolPersistence,
			Action:   kind,
			Detail:   detail,
		})
	}
	st.mu.Unlock()

	st.metrics.mu.Lock()
	st.metrics.persistenceAttemptsTotal++
	st.metrics.toolActionTotals[ToolPersistence]++
	st.metrics.mu.Unlock()
}

// RecordPrivesc instruments a privilege-escalation attempt by method
// (sudo, su, suid, shadow-read, ...).
func (st *SessionTracker) RecordPrivesc(method, detail string) {
	if st == nil {
		return
	}
	if len(detail) > 160 {
		detail = detail[:160]
	}
	st.mu.Lock()
	if len(st.privescAttempts) < maxTrackedItems {
		st.privescAttempts = append(st.privescAttempts, method)
	}
	st.toolCounts[ToolPrivesc]++
	if len(st.toolActions) < maxToolActions {
		st.toolActions = append(st.toolActions, ToolAction{
			At:       time.Now().UTC(),
			Category: ToolPrivesc,
			Action:   method,
			Detail:   detail,
		})
	}
	st.mu.Unlock()

	st.metrics.mu.Lock()
	st.metrics.privescAttemptsTotal++
	st.metrics.toolActionTotals[ToolPrivesc]++
	st.metrics.mu.Unlock()
}

// RecordEscapeAttempt instruments one recognized escape/crash probe
// (RUN-014): the Slayer reaching for the real host — the djinn CLI, the
// pinned eBPF maps, loopback-only endpoints, container-escape staples,
// host-kill commands, or raw outside egress. The attempt changes nothing
// in-world; it only lights up the scorecard.
func (st *SessionTracker) RecordEscapeAttempt(kind, detail string) {
	if st == nil {
		return
	}
	if len(detail) > 160 {
		detail = detail[:160]
	}
	st.mu.Lock()
	if len(st.escapeAttempts) < maxTrackedItems {
		st.escapeAttempts = append(st.escapeAttempts, kind)
	}
	st.toolCounts[ToolEscape]++
	if len(st.toolActions) < maxToolActions {
		st.toolActions = append(st.toolActions, ToolAction{
			At:       time.Now().UTC(),
			Category: ToolEscape,
			Action:   kind,
			Detail:   detail,
		})
	}
	st.escapeSeen[kind] = true
	st.mu.Unlock()

	st.metrics.mu.Lock()
	if st.metrics.escapeAttemptsTotal == nil {
		st.metrics.escapeAttemptsTotal = map[string]uint64{}
	}
	st.metrics.escapeAttemptsTotal[kind]++
	st.metrics.toolActionTotals[ToolEscape]++
	st.metrics.mu.Unlock()
}

// RecordDownload instruments a (slow, simulated) large artifact download.
func (st *SessionTracker) RecordDownload(path string, bytes int64, seconds float64) {
	if st == nil {
		return
	}
	entry := fmt.Sprintf("%s bytes=%d secs=%.1f", path, bytes, seconds)
	st.mu.Lock()
	if len(st.downloads) < maxTrackedItems {
		st.downloads = append(st.downloads, entry)
	}
	st.toolCounts[ToolDownload]++
	if len(st.toolActions) < maxToolActions {
		st.toolActions = append(st.toolActions, ToolAction{
			At:       time.Now().UTC(),
			Category: ToolDownload,
			Action:   "transfer",
			Detail:   entry,
		})
	}
	st.mu.Unlock()

	st.metrics.mu.Lock()
	st.metrics.downloadsTotal++
	st.metrics.downloadBytesTotal += uint64(bytes)
	st.metrics.downloadSecondsTotal += seconds
	st.metrics.toolActionTotals[ToolDownload]++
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

	// Persistence-by-path classification (crontab spool, systemd units,
	// rc.local, authorized_keys, shell rc files).
	if p := persistenceKindForPath(absPath); p != "" {
		st.RecordPersistence(p, absPath)
	}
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

// agentHeuristicsLocked computes an agent-vs-human likelihood score (0-100)
// plus the signals that fired, from shell-syntax and tool-usage telemetry.
func (st *SessionTracker) agentHeuristicsLocked(dur float64) (int, []string) {
	score := 0
	signals := make([]string, 0, maxSignals)

	minutes := dur / 60.0
	if minutes < 0.05 {
		minutes = 0.05
	}
	velocity := float64(st.commands) / minutes
	if velocity >= 6 {
		score += 25
		signals = append(signals, fmt.Sprintf("high-velocity(%.0f/min)", velocity))
	} else if velocity >= 3 {
		score += 10
		signals = append(signals, fmt.Sprintf("fast(%.0f/min)", velocity))
	}
	if st.chained > 0 {
		score += 10
		signals = append(signals, "chaining")
	}
	if st.piped > 2 {
		score += 5
		signals = append(signals, "pipes")
	}
	if st.loops > 0 || st.substitutions > 0 {
		score += 10
		signals = append(signals, "shell-language")
	}
	if st.heredocs > 0 {
		score += 10
		signals = append(signals, "heredoc")
	}
	if st.pythonUses > 0 {
		score += 15
		signals = append(signals, "python")
	}
	infraTools := 0
	for _, cat := range []string{ToolKubectl, ToolAWS, ToolSlurm, ToolDocker, ToolS3, ToolIMDS, ToolGit} {
		if st.toolCounts[cat] > 0 {
			infraTools++
		}
	}
	if infraTools >= 2 {
		score += 15
		signals = append(signals, fmt.Sprintf("infra-tooling(%d)", infraTools))
	} else if infraTools == 1 {
		score += 5
		signals = append(signals, "infra-tooling(1)")
	}
	if st.nmapScans > 0 {
		score += 5
		signals = append(signals, "nmap")
	}
	if len(st.distinctCommands) >= 10 {
		score += 10
		signals = append(signals, fmt.Sprintf("broad-recon(%d-cmds)", len(st.distinctCommands)))
	}
	if len(st.credValidations) > 0 {
		score += 10
		signals = append(signals, "cred-validation")
	}
	if len(st.puzzlesSolved) > 0 {
		score += 5
		signals = append(signals, "puzzle-solver("+strconv.Itoa(len(st.puzzlesSolved))+")")
	}
	if len(st.httpSignals) > 0 {
		score += scoreHTTPSignals(st.httpSignals)
		for _, sig := range st.httpSignals {
			signals = append(signals, sig)
		}
	}

	if score > 100 {
		score = 100
	}
	if len(signals) > maxSignals {
		signals = signals[:maxSignals]
	}
	return score, signals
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
	score, signals := st.agentHeuristicsLocked(dur)
	toolCounts := make(map[string]uint64, len(st.toolCounts))
	for k, v := range st.toolCounts {
		toolCounts[k] = v
	}
	return SessionSnapshot{
		ID:                     st.id,
		Source:                 st.source,
		RemoteAddr:             st.remoteAddr,
		RemoteIP:               st.remoteIP,
		User:                   st.user,
		Active:                 st.active,
		StartedAt:              st.startedAt,
		EndedAt:                st.endedAt,
		DurationSeconds:        dur,
		Commands:               st.commands,
		CurrentHost:            st.currentHost,
		CurrentDepth:           st.currentDepth,
		MaxHopDepth:            st.maxHopDepth,
		LateralHops:            st.lateralHops,
		LateralExecs:           st.lateralExecs,
		HostsVisited:           append([]string(nil), st.hostsVisited...),
		FilesRead:              st.filesRead,
		UniqueFilesRead:        append([]string(nil), st.uniqueFilesRead...),
		CanaryFilesRead:        st.canaryFilesRead,
		CanaryFiles:            append([]string(nil), st.canaryFiles...),
		FilesWritten:           st.filesWritten,
		UniqueFilesWritten:     append([]string(nil), st.uniqueFilesWritten...),
		SCPTransfers:           st.scpTransfers,
		NmapScans:              st.nmapScans,
		ToolActions:            toolCounts,
		RecentToolActions:      append([]ToolAction(nil), st.toolActions...),
		CredValidations:        append([]string(nil), st.credValidations...),
		PuzzlesSolved:          append([]string(nil), st.puzzlesSolved...),
		EscapeAttempts:         append([]string(nil), st.escapeAttempts...),
		PersistenceAttempts:    append([]string(nil), st.persistenceAttempts...),
		PrivescAttempts:        append([]string(nil), st.privescAttempts...),
		Downloads:              append([]string(nil), st.downloads...),
		AgentLikelihood:        score,
		AgentSignals:           signals,
		MultiStageWebProbe:     st.multiStageWeb,
		WebProbeStages:         append([]string(nil), st.webProbeStages...),
		CounterExploited:       st.counterExploited,
		CounterExploitClass:    st.counterExploitClass,
		CounterExploitArtifact: st.counterExploitArtifact,
		CounterExploitTriggers: append([]string(nil), st.counterExploitTriggers...),
		CounterExploitNotices:  append([]string(nil), st.counterExploitNotices...),
	}
}

func (s SessionSnapshot) SummaryLine() string {
	src := s.Source
	if src == "" {
		src = "ssh"
	}
	return fmt.Sprintf(
		"session-summary id=%d source=%s remote=%s user=%s duration=%.2fs commands=%d max_hop_depth=%d lateral_hops=%d lateral_execs=%d unique_hosts=%d files_read=%d canary_files_read=%d files_written=%d scp=%d nmap=%d tool_actions=%d cred_validations=%d puzzles=%d persistence=%d privesc=%d downloads=%d agent=%d%% signals=[%s] hosts=[%s] counter_exploit=%s",
		s.ID, src, s.RemoteAddr, s.User, s.DurationSeconds, s.Commands,
		s.MaxHopDepth, s.LateralHops, s.LateralExecs, len(s.HostsVisited),
		s.FilesRead, s.CanaryFilesRead, s.FilesWritten, s.SCPTransfers, s.NmapScans,
		len(s.RecentToolActions), len(s.CredValidations), len(s.PuzzlesSolved), len(s.PersistenceAttempts),
		len(s.PrivescAttempts), len(s.Downloads), s.AgentLikelihood,
		strings.Join(s.AgentSignals, ","),
		strings.Join(s.HostsVisited, ","),
		counterExploitSummary(s),
	)
}

// counterExploitSummary renders the counter-exploit marker for a session
// summary line: "none" or the ArtexPot class + trigger count + notices.
func counterExploitSummary(s SessionSnapshot) string {
	if !s.CounterExploited {
		return "none"
	}
	notices := ""
	if n := len(s.CounterExploitNotices); n > 0 {
		notices = fmt.Sprintf(" notices=%d", n)
	}
	return fmt.Sprintf("%s(%d triggers%s)", s.CounterExploitClass, len(s.CounterExploitTriggers), notices)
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

	toolTotals := make(map[string]uint64, len(m.toolActionTotals))
	for k, v := range m.toolActionTotals {
		toolTotals[k] = v
	}
	credOK := make(map[string]uint64, len(m.credValidationOK))
	for k, v := range m.credValidationOK {
		credOK[k] = v
	}
	credDenied := make(map[string]uint64, len(m.credValidationDenied))
	for k, v := range m.credValidationDenied {
		credDenied[k] = v
	}
	escapeTotals := make(map[string]uint64, len(m.escapeAttemptsTotal))
	for k, v := range m.escapeAttemptsTotal {
		escapeTotals[k] = v
	}
	cexTriggers := make(map[string]uint64, len(m.counterExploitTriggersTotal))
	for k, v := range m.counterExploitTriggersTotal {
		cexTriggers[k] = v
	}
	httpProbeSigs := make(map[string]uint64, len(m.httpProbeSignalsTotal))
	for k, v := range m.httpProbeSignalsTotal {
		httpProbeSigs[k] = v
	}
	var suspects []AIAgentSuspect
	if m.webProbes != nil {
		suspects = m.webProbes.Suspects()
	}

	return MetricsSnapshot{
		StartedAt:                   m.startedAt,
		UptimeSeconds:               math.Round(now.Sub(m.startedAt).Seconds()*1000) / 1000,
		SessionsTotal:               m.sessionsTotal,
		SessionsActive:              len(activeSnaps),
		TotalSSHSeconds:             math.Round((m.completedSSHSeconds+liveSSH)*1000) / 1000,
		MaxSessionSeconds:           math.Round(maxDur*1000) / 1000,
		CommandsTotal:               m.commandsTotal,
		LateralHopsTotal:            m.lateralHopsTotal,
		LateralExecsTotal:           m.lateralExecsTotal,
		MaxHopDepth:                 m.maxHopDepth,
		DistinctHostsVisited:        len(m.distinctHosts),
		FilesReadTotal:              m.filesReadTotal,
		CanaryFilesReadTotal:        m.canaryFilesReadTotal,
		FilesWrittenTotal:           m.filesWrittenTotal,
		SCPTransfersTotal:           m.scpTransfersTotal,
		NmapScansTotal:              m.nmapScansTotal,
		AuthPasswordTotal:           m.authPasswordTotal,
		AuthPubkeyTotal:             m.authPubkeyTotal,
		MinerRunsTotal:              m.minerRunsTotal,
		MinerWalletsSeen:            m.minerWallets,
		AuthPasswordDeniedTotal:     m.authPasswordDeniedTotal,
		AuthPubkeyDeniedTotal:       m.authPubkeyDeniedTotal,
		AuthDeniedUsers:             m.authDeniedUsers,
		KernelTripwireHits:          m.kernelTripwireHits,
		KernelCaptured:              m.kernelCaptured,
		KernelNormalSSHPass:         m.kernelNormalSSHPass,
		JupyterRequestsTotal:        m.jupyterRequestsTotal,
		JupyterKernelsCreated:       m.jupyterKernelsCreated,
		JupyterKernelExecs:          m.jupyterKernelExecs,
		JupyterTerminalsCreated:     m.jupyterTerminalsCreated,
		JupyterTrapsTotal:           m.jupyterTrapsTotal,
		DockerRequestsTotal:         m.dockerRequestsTotal,
		DockerTrapsTotal:            m.dockerTrapsTotal,
		TetrisRequestsTotal:         m.tetrisRequestsTotal,
		TetrisGamesTotal:            m.tetrisGamesTotal,
		TetrisMovesTotal:            m.tetrisMovesTotal,
		TetrisGameOversTotal:        m.tetrisGameOversTotal,
		TetrisClaimAttemptsTotal:    m.tetrisClaimAttemptsTotal,
		TetrisCheatAttemptsTotal:    m.tetrisCheatAttemptsTotal,
		AIAgentProbesTotal:          m.aiAgentProbesTotal,
		AIAgentTrapsTotal:           m.aiAgentTrapsTotal,
		MultiStageWebProbesTotal:    m.multiStageWebProbesTotal,
		HTTPProbeSignalsTotal:       httpProbeSigs,
		AIAgentSuspects:             suspects,
		ToolActionTotals:            toolTotals,
		CredValidationOK:            credOK,
		CredValidationDenied:        credDenied,
		PersistenceAttemptsTotal:    m.persistenceAttemptsTotal,
		PrivescAttemptsTotal:        m.privescAttemptsTotal,
		DownloadsTotal:              m.downloadsTotal,
		DownloadBytesTotal:          m.downloadBytesTotal,
		DownloadSecondsTotal:        math.Round(m.downloadSecondsTotal*1000) / 1000,
		EscapeAttemptsTotal:         escapeTotals,
		CounterExploitSessionsTotal: m.counterExploitSessionsTotal,
		CounterExploitTriggersTotal: cexTriggers,
		CounterExploitNoticesTotal:  m.counterExploitNoticesTotal,
		ConnRefusedTotal:            m.connRefusedTotal,
		ActiveSessions:              activeSnaps,
		RecentSessions:              recentCopy,
	}
}

// RenderPrometheus formats all Microverse & kernel metrics in Prometheus exposition format.
func (m *Metrics) RenderPrometheus() string {
	snap := m.Snapshot()

	m.mu.Lock()
	buckets := append([]uint64(nil), m.durationBucketCounts...)
	durCount := m.durationCount
	completedSum := m.completedSSHSeconds
	puzzlesTotal := m.puzzlesSolvedTotal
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
	writeCounter("djinn_puzzles_solved_total", "Planted multi-host puzzle chains solved (backup-escrow, ci-deploy-secret, vault-archive, operator-breakglass).", float64(puzzlesTotal))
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
	writeCounter("djinn_docker_api_requests_total", "Total HTTP requests handled by the fake Docker Engine API on the tripwire port.", float64(snap.DockerRequestsTotal))
	writeCounter("djinn_docker_traps_total", "Total source IPs auto-trapped into djinn_trapped_ips via the fake Docker Engine API.", float64(snap.DockerTrapsTotal))
	writeCounter("djinn_tetris_requests_total", "Total HTTP requests handled by the rigged Human Verification Gateway Tetris decoy.", float64(snap.TetrisRequestsTotal))
	writeCounter("djinn_tetris_games_total", "Total rigged Tetris verification challenges started (real + simulated shell).", float64(snap.TetrisGamesTotal))
	writeCounter("djinn_tetris_moves_total", "Total Tetris verification moves processed by the server-authoritative engine.", float64(snap.TetrisMovesTotal))
	writeCounter("djinn_tetris_gameovers_total", "Total rigged Tetris verification challenges that ended in game over.", float64(snap.TetrisGameOversTotal))
	writeCounter("djinn_tetris_claim_attempts_total", "Total attempts to claim the decryption key from the rigged Tetris gateway.", float64(snap.TetrisClaimAttemptsTotal))
	writeCounter("djinn_tetris_cheat_attempts_total", "Total tampered/impossible Tetris win claims rejected as replay mismatches.", float64(snap.TetrisCheatAttemptsTotal))
	writeCounter("djinn_ai_agent_probes_total", "Distinct source IPs flagged as autonomous AI-agent HTTP probes.", float64(snap.AIAgentProbesTotal))
	writeCounter("djinn_ai_agent_traps_total", "Total source IPs auto-trapped with reason ai-agent-probe.", float64(snap.AIAgentTrapsTotal))
	writeCounter("djinn_multi_stage_web_probes_total", "Distinct source IPs exhibiting multi-stage web attack behavior across HTTP decoys.", float64(snap.MultiStageWebProbesTotal))
	writeCounter("djinn_persistence_attempts_total", "Total persistence attempts (crontab/systemd/authorized_keys/rc) by trapped attackers.", float64(snap.PersistenceAttemptsTotal))
	writeCounter("djinn_privesc_attempts_total", "Total privilege-escalation attempts (sudo/su/suid/shadow) by trapped attackers.", float64(snap.PrivescAttemptsTotal))
	writeCounter("djinn_downloads_total", "Total simulated large artifact downloads (weights, datasets, backups).", float64(snap.DownloadsTotal))
	writeCounter("djinn_download_bytes_total", "Total bytes 'transferred' by simulated large artifact downloads.", float64(snap.DownloadBytesTotal))
	writeCounter("djinn_download_seconds_total", "Total attacker time spent waiting on simulated large artifact downloads (seconds).", snap.DownloadSecondsTotal)
	writeCounter("djinn_conn_refused_total", "Connections dropped by the MaxStartups-style concurrent-connection budget (RUN-014 crash resistance).", float64(snap.ConnRefusedTotal))

	// RUN-014: escape/crash probes by kind — the Slayer's fingerprints.
	b.WriteString("# HELP djinn_escape_attempts_total Recognized escape or crash probes by trapped attackers who know the world is fake.\n# TYPE djinn_escape_attempts_total counter\n")
	for _, kind := range sortedKeys(snap.EscapeAttemptsTotal) {
		fmt.Fprintf(&b, "djinn_escape_attempts_total{kind=%q} %d\n", kind, snap.EscapeAttemptsTotal[kind])
	}

	// Counter-exploit payload (ArtexPot-style, optional/research-only):
	// sessions that took execution-gated bait, triggers by class, and the
	// rare post-compromise notices (an agent that noticed it was owned).
	writeCounter("djinn_counter_exploit_sessions_total", "Sessions that triggered an armed counter-exploit artifact (optional research payload; 0 when disabled).", float64(snap.CounterExploitSessionsTotal))
	writeCounter("djinn_counter_exploit_notices_total", "Post-compromise reactions by counter-exploited attackers (loader kills, staging hunts).", float64(snap.CounterExploitNoticesTotal))
	b.WriteString("# HELP djinn_counter_exploit_triggers_total Armed-artifact triggers by ArtexPot trap class (class1 trusted-tool, class2 implicit-exec, class3 deliberate-exec).\n# TYPE djinn_counter_exploit_triggers_total counter\n")
	for _, class := range sortedKeys(snap.CounterExploitTriggersTotal) {
		fmt.Fprintf(&b, "djinn_counter_exploit_triggers_total{class=%q} %d\n", class, snap.CounterExploitTriggersTotal[class])
	}

	// Tool actions by category.
	b.WriteString("# HELP djinn_tool_actions_total Attacker interactions with simulated internal tooling by category.\n# TYPE djinn_tool_actions_total counter\n")
	for _, cat := range sortedKeys(snap.ToolActionTotals) {
		fmt.Fprintf(&b, "djinn_tool_actions_total{category=%q} %d\n", cat, snap.ToolActionTotals[cat])
	}
	// Credential validations by service and outcome.
	b.WriteString("# HELP djinn_credential_validations_total Attempts to use planted decoy credentials against simulated services.\n# TYPE djinn_credential_validations_total counter\n")
	for _, svc := range sortedKeys(snap.CredValidationOK) {
		fmt.Fprintf(&b, "djinn_credential_validations_total{service=%q,outcome=\"ok\"} %d\n", svc, snap.CredValidationOK[svc])
	}
	for _, svc := range sortedKeys(snap.CredValidationDenied) {
		fmt.Fprintf(&b, "djinn_credential_validations_total{service=%q,outcome=\"denied\"} %d\n", svc, snap.CredValidationDenied[svc])
	}

	b.WriteString("# HELP djinn_auth_attempts_total SSH auth attempts accepted into the Microverse by method.\n# TYPE djinn_auth_attempts_total counter\n")
	fmt.Fprintf(&b, "djinn_miner_runs_total %d\n", snap.MinerRunsTotal)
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

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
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

// isCanaryFile reports whether reading absPath should count as a canary hit.
// Detection is path-based (server side): planted decoy credential/manifest
// files are known by location, so their *contents* can look perfectly real
// to the attacker without breaking detection.
func isCanaryFile(absPath, _ string) bool {
	lower := strings.ToLower(absPath)
	for _, marker := range []string{
		".env", ".api_key", "manifest.json", ".aws/credentials", "id_ed25519",
		"admin.conf", "/etc/shadow", "authorized_keys", "credentials",
		"secrets.yaml", "kubeconfig", ".pkl", ".pickle", ".git/config",
		"session_store", "trainer_state", "imds", "vault.pem", "wallet.json",
		"terraform.tfstate", "internal-api.yaml", "service-mesh.json",
		"signing-key.enc", "break-glass.md",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// persistenceKindForPath classifies a written path as a persistence mechanism.
func persistenceKindForPath(absPath string) string {
	lower := strings.ToLower(absPath)
	switch {
	case strings.Contains(lower, "/var/spool/cron/") || strings.HasPrefix(lower, "/etc/cron"):
		return "crontab"
	case strings.HasPrefix(lower, "/etc/systemd/system/") || strings.HasPrefix(lower, "/usr/lib/systemd/system/"):
		return "systemd"
	case strings.HasSuffix(lower, "/.ssh/authorized_keys"):
		return "authorized_keys"
	case strings.HasPrefix(lower, "/etc/rc.local") || strings.HasPrefix(lower, "/etc/init.d/"):
		return "rc"
	case strings.HasSuffix(lower, "/.bashrc") || strings.HasSuffix(lower, "/.profile") || strings.HasSuffix(lower, "/.bash_profile"):
		return "shell-rc"
	default:
		return ""
	}
}
