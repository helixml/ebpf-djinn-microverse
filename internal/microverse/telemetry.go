package microverse

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// DefenceTelemetrySummary aggregates high-signal AI-agent, escape-probe,
// counter-exploit, and multi-stage web probe indicators across active/recent
// sessions and HTTP decoys so Helix Cyber's defence_correlation.go can
// correlate honeypot detections with fleet-wide cyberd enforcement.
type DefenceTelemetrySummary struct {
	MaxAgentLikelihood     int               `json:"agent_likelihood_pct"`
	AgentSignals           []string          `json:"agent_signals,omitempty"`
	EscapeAttempts         map[string]uint64 `json:"escape_attempts,omitempty"`
	CounterExploitHits     uint64            `json:"counter_exploit_hits"`
	CounterExploitSessions uint64            `json:"counter_exploit_sessions"`
	MultiStageWebProbes    uint64            `json:"multi_stage_web_probes"`
	AIAgentProbes          uint64            `json:"ai_agent_probes"`
	AIAgentTraps           uint64            `json:"ai_agent_traps"`
	Suspects               []AIAgentSuspect  `json:"suspects,omitempty"`
}

// TelemetryReport is the JSON payload uploaded periodically (and on session completion)
// from each deployed Djinn Microverse instance to the central PocketBase leaderboard
// and optional Helix Cyber SaaS portal ingest (/api/ptaas/defence/djinn/ingest).
type TelemetryReport struct {
	NodeID         string                   `json:"node_id"`
	NodeLabel      string                   `json:"node_label,omitempty"`
	Hostname       string                   `json:"hostname"`
	Version        string                   `json:"version,omitempty"`
	SentAt         time.Time                `json:"sent_at"`
	Metrics        MetricsSnapshot          `json:"metrics"`
	DefenceSignals *DefenceTelemetrySummary `json:"defence_signals,omitempty"`
}

// TelemetryUploader ships Microverse node & trapped session telemetry to a
// Djinn leaderboard server without ever blocking SSH/Jupyter/eBPF paths.
// An optional second target — typically the Helix Cyber SaaS (PTaaS) portal
// ingest, `/api/ptaas/defence/djinn/ingest`, authenticated by a canary token —
// receives the same report: each target fails and recovers independently, so
// a dead portal never silences the leaderboard (and vice versa).
type TelemetryUploader struct {
	Endpoint string
	Token    string
	// PortalEndpoint/PortalToken are the optional second target (Cyber SaaS
	// ingest). PortalToken is that target's own Bearer credential.
	PortalEndpoint string
	PortalToken    string
	NodeID         string
	NodeLabel      string
	Hostname       string
	Version        string
	Interval       time.Duration
	Metrics        *Metrics
	Logger         *log.Logger
	Client         *http.Client

	triggerCh chan struct{}
	once      sync.Once
	mu        sync.Mutex
	lastErrs  map[string]string // per-target last error (log once per change)
}

func NewTelemetryUploader(baseURL, token, nodeID, nodeLabel, fakeHostname, version string, interval time.Duration, metrics *Metrics, logger *log.Logger) *TelemetryUploader {
	endpoint := normalizeIngestURL(baseURL)
	if nodeID == "" {
		osHost, _ := os.Hostname()
		if osHost == "" {
			osHost = "node"
		}
		if fakeHostname != "" && fakeHostname != osHost {
			nodeID = osHost + "-" + fakeHostname
		} else {
			nodeID = osHost
		}
	}
	if interval <= 0 {
		interval = 30 * time.Second
	}
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	return &TelemetryUploader{
		Endpoint:  endpoint,
		Token:     token,
		NodeID:    nodeID,
		NodeLabel: nodeLabel,
		Hostname:  fakeHostname,
		Version:   version,
		Interval:  interval,
		Metrics:   metrics,
		Logger:    logger,
		Client:    &http.Client{Timeout: 5 * time.Second},
		triggerCh: make(chan struct{}, 1),
		lastErrs:  map[string]string{},
	}
}

// WithPortal arms the optional second telemetry target: the Helix Cyber
// SaaS portal ingest, which turns trapped source IPs into Defence response
// signals. The endpoint is used verbatim when it carries a path (the portal
// route is /api/ptaas/defence/djinn/ingest); a bare origin gets that default
// route appended.
func (u *TelemetryUploader) WithPortal(rawURL, token string) *TelemetryUploader {
	if u == nil {
		return u
	}
	u.PortalEndpoint = normalizePortalIngestURL(rawURL)
	u.PortalToken = strings.TrimSpace(token)
	return u
}

// active reports whether any telemetry target is configured.
func (u *TelemetryUploader) active() bool {
	return u != nil && (u.Endpoint != "" || u.PortalEndpoint != "")
}

func normalizeIngestURL(raw string) string {
	u := strings.TrimSpace(raw)
	if u == "" {
		return ""
	}
	if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
		u = "https://" + u
	}
	u = strings.TrimRight(u, "/")
	if strings.HasSuffix(u, "/api/djinn/ingest") {
		return u
	}
	return u + "/api/djinn/ingest"
}

// normalizePortalIngestURL resolves the portal ingest endpoint. Unlike the
// leaderboard URL (whose /api/djinn/ingest route is appended), a URL that
// already carries a path is used verbatim so the portal's
// /api/ptaas/defence/djinn/ingest route can be named exactly; a bare origin
// gets the default portal route appended.
func normalizePortalIngestURL(raw string) string {
	u := strings.TrimSpace(raw)
	if u == "" {
		return ""
	}
	if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
		u = "https://" + u
	}
	u = strings.TrimRight(u, "/")
	if idx := strings.Index(u, "://"); idx >= 0 {
		if path := u[idx+3:]; strings.Contains(path, "/") {
			return u // full URL with a path: trust it verbatim
		}
	}
	return u + "/api/ptaas/defence/djinn/ingest"
}

// Trigger requests a near-immediate telemetry upload (coalesced across bursts).
func (u *TelemetryUploader) Trigger() {
	if u == nil || !u.active() {
		return
	}
	select {
	case u.triggerCh <- struct{}{}:
	default:
	}
}

// Start runs the background heartbeat + event-driven upload loop until ctx is canceled.
// On cancellation it performs one final best-effort flush.
func (u *TelemetryUploader) Start(ctx context.Context) {
	if u == nil || !u.active() || u.Metrics == nil {
		return
	}
	u.once.Do(func() {
		u.Logger.Printf("[leaderboard] telemetry uploader armed: endpoint=%s node_id=%s label=%q interval=%s",
			u.Endpoint, u.NodeID, u.NodeLabel, u.Interval)
		if u.PortalEndpoint != "" {
			u.Logger.Printf("[portal] telemetry uploader armed: endpoint=%s node_id=%s interval=%s",
				u.PortalEndpoint, u.NodeID, u.Interval)
		}

		// Initial startup heartbeat so the node appears immediately.
		u.uploadLogged(ctx)

		ticker := time.NewTicker(u.Interval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				flushCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				_ = u.UploadOnce(flushCtx)
				cancel()
				return
			case <-ticker.C:
				u.uploadLogged(ctx)
			case <-u.triggerCh:
				// Brief debounce so back-to-back session ends batch cleanly.
				timer := time.NewTimer(250 * time.Millisecond)
				select {
				case <-ctx.Done():
					timer.Stop()
					flushCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
					_ = u.UploadOnce(flushCtx)
					cancel()
					return
				case <-timer.C:
				}
				u.uploadLogged(ctx)
			}
		}
	})
}

func (u *TelemetryUploader) uploadLogged(ctx context.Context) {
	_ = u.UploadOnce(ctx)
}

// noteTargetErr/OK log a target's failure/recovery once per error change, per
// target, so a permanently-dead portal does not spam the log every interval.
func (u *TelemetryUploader) noteTargetErr(name, endpoint string, err error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	msg := err.Error()
	if u.lastErrs[name] != msg {
		u.Logger.Printf("[%s] upload failed (%s): %v", name, endpoint, err)
		u.lastErrs[name] = msg
	}
}

func (u *TelemetryUploader) noteTargetOK(name, endpoint string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.lastErrs[name] != "" {
		u.Logger.Printf("[%s] upload recovered (%s)", name, endpoint)
		u.lastErrs[name] = ""
	}
}

// UploadOnce snapshots current Microverse metrics and POSTs the same report
// to every configured target (leaderboard, and the portal when armed). Each
// target fails and recovers independently; the first target's error is
// returned for callers that still want a single error signal.
func (u *TelemetryUploader) UploadOnce(ctx context.Context) error {
	if u == nil || !u.active() || u.Metrics == nil {
		return nil
	}
	snap := u.Metrics.Snapshot()
	report := TelemetryReport{
		NodeID:         u.NodeID,
		NodeLabel:      u.NodeLabel,
		Hostname:       u.Hostname,
		Version:        u.Version,
		SentAt:         time.Now().UTC(),
		Metrics:        snap,
		DefenceSignals: buildDefenceSummary(snap),
	}
	body, err := json.Marshal(report)
	if err != nil {
		return fmt.Errorf("marshal telemetry: %w", err)
	}

	var firstErr error
	if u.Endpoint != "" {
		if err := u.postReport(ctx, u.Endpoint, u.Token, body); err != nil {
			u.noteTargetErr("leaderboard", u.Endpoint, err)
			firstErr = err
		} else {
			u.noteTargetOK("leaderboard", u.Endpoint)
		}
	}
	if u.PortalEndpoint != "" {
		if err := u.postReport(ctx, u.PortalEndpoint, u.PortalToken, body); err != nil {
			u.noteTargetErr("portal", u.PortalEndpoint, err)
			if firstErr == nil {
				firstErr = err
			}
		} else {
			u.noteTargetOK("portal", u.PortalEndpoint)
		}
	}
	return firstErr
}

func (u *TelemetryUploader) postReport(ctx context.Context, endpoint, token string, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "djinn-microverse/"+u.Version)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := u.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("ingest returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// buildDefenceSummary distills AI-agent, escape-probe, counter-exploit, and
// multi-stage web probe indicators from a MetricsSnapshot for portal defence
// correlation.
func buildDefenceSummary(snap MetricsSnapshot) *DefenceTelemetrySummary {
	sigSet := map[string]bool{}
	maxLikelihood := 0

	ingestSession := func(s SessionSnapshot) {
		if s.AgentLikelihood > maxLikelihood {
			maxLikelihood = s.AgentLikelihood
		}
		for _, sig := range s.AgentSignals {
			sigSet[sig] = true
		}
	}
	for _, s := range snap.ActiveSessions {
		ingestSession(s)
	}
	for _, s := range snap.RecentSessions {
		ingestSession(s)
	}
	for _, sus := range snap.AIAgentSuspects {
		if sus.AgentLikelihood > maxLikelihood {
			maxLikelihood = sus.AgentLikelihood
		}
		for _, sig := range sus.Signals {
			sigSet[sig] = true
		}
	}
	for sig := range snap.HTTPProbeSignalsTotal {
		sigSet[sig] = true
	}

	var signals []string
	if len(sigSet) > 0 {
		signals = make([]string, 0, len(sigSet))
		for sig := range sigSet {
			signals = append(signals, sig)
		}
		sort.Strings(signals)
	}

	var cexHits uint64
	for _, n := range snap.CounterExploitTriggersTotal {
		cexHits += n
	}

	var escapes map[string]uint64
	if len(snap.EscapeAttemptsTotal) > 0 {
		escapes = make(map[string]uint64, len(snap.EscapeAttemptsTotal))
		for k, v := range snap.EscapeAttemptsTotal {
			escapes[k] = v
		}
	}

	return &DefenceTelemetrySummary{
		MaxAgentLikelihood:     maxLikelihood,
		AgentSignals:           signals,
		EscapeAttempts:         escapes,
		CounterExploitHits:     cexHits,
		CounterExploitSessions: snap.CounterExploitSessionsTotal,
		MultiStageWebProbes:    snap.MultiStageWebProbesTotal,
		AIAgentProbes:          snap.AIAgentProbesTotal,
		AIAgentTraps:           snap.AIAgentTrapsTotal,
		Suspects:               snap.AIAgentSuspects,
	}
}
