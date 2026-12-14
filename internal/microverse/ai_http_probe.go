package microverse

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// ai_http_probe.go — Autonomous AI-agent HTTP fingerprinting & multi-stage web
// attack correlator across all HTTP decoys (Jupyter, Docker API, IIS HR).
//
// Grounded in ARTEX-Ultra's wire fingerprints (detections/suricata/artex.rules)
// and behavioral correlation model (docs/defense-en.md §2, §4.2):
//   - Known autonomous-agent User-Agent prefixes: "artex-enrich/" and "norma/"
//   - Short-lived "Connection: close" title-scrape probes
//   - Same-source rolling-window multi-stage correlation:
//       (a) enum:  404/400 endpoint enumeration bursts
//       (b) probe: parameter/path injection probes ("../", "' or ", "union select", "<script", "; drop ")
//       (c) auth:  401/403 responses or login/auth/verify/token/otp/partner endpoints
//
// Security invariant: never store or export raw user-controlled URLs, query
// strings, cookies, or User-Agent headers in telemetry — only fixed structured
// signal tags and stage names.

const (
	// ReasonAIAgentProbe is the structured trap reason used when an HTTP client
	// matches autonomous AI-agent wire fingerprints or multi-stage probing.
	ReasonAIAgentProbe = "ai-agent-probe"

	// Signal labels fed into SessionSnapshot.AgentSignals & MetricsSnapshot.
	SignalUAArtexEnrich    = "ua:artex-enrich"
	SignalUANorma          = "ua:norma"
	SignalHTTPTitleScrape  = "http:title-scrape"
	SignalHTTPEnumBurst    = "http:enum-burst"
	SignalHTTPInjection    = "http:injection-probe"
	SignalHTTPAuthProbe    = "http:auth-probe"
	SignalHTTPMultiStage   = "http:multi-stage-web"
	SignalHTTPIDOREnum     = "http:idor-enum"

	// Stage names for same-source multi-stage correlation.
	WebStageEnum  = "enum"
	WebStageProbe = "probe"
	WebStageAuth  = "auth"

	webProbeWindow        = 10 * time.Minute
	webProbeEnumThreshold = 4
	webProbeMaxTrackedIPs = 2048
	webProbeMaxSuspects   = 64
)

// AIAgentSuspect summarizes a source IP flagged by HTTP wire fingerprinting
// or multi-stage web correlation (available even before/without an SSH session).
type AIAgentSuspect struct {
	RemoteIP        string    `json:"remote_ip"`
	Signals         []string  `json:"agent_signals"`
	Stages          []string  `json:"web_probe_stages,omitempty"`
	AgentLikelihood int       `json:"agent_likelihood_pct"`
	MultiStageWeb   bool      `json:"multi_stage_web_probe,omitempty"`
	Trapped         bool      `json:"trapped"`
	TrapReason      string    `json:"trap_reason,omitempty"`
	LastSeen        time.Time `json:"last_seen"`
}

// WebProbeResult is returned by WebProbeTracker.ObserveHTTP for each request.
type WebProbeResult struct {
	NewSignals      []string
	AllSignals      []string
	Stages          []string
	MultiStage      bool
	AIAgentDetected bool
	ShouldTrap      bool
	TrapReason      string
}

type webProbeIPState struct {
	lastSeen      time.Time
	enumMisses    []time.Time
	probeHits     []time.Time
	authHits      []time.Time
	idorHits      []time.Time
	signals       map[string]bool
	trapped       bool
	trapReason    string
	countedProbe  bool
	countedMulti  bool
}

// WebProbeTracker correlates HTTP requests across all decoys per source IP
// over a rolling 10-minute window.
type WebProbeTracker struct {
	mu      sync.Mutex
	byIP    map[string]*webProbeIPState
	nowFunc func() time.Time
}

func newWebProbeTracker() *WebProbeTracker {
	return &WebProbeTracker{
		byIP:    make(map[string]*webProbeIPState),
		nowFunc: func() time.Time { return time.Now().UTC() },
	}
}

// injectionMarkers match Stage 2 of ARTEX-Ultra's defense-en.md §4.2 template.
var injectionMarkers = []string{
	"../",
	`..\`,
	"%2e%2e%2f",
	"%2e%2e/",
	"' or ",
	`" or `,
	"union select",
	"<script",
	"; drop ",
}

// authPathMarkers match Stage 3 of ARTEX-Ultra's defense-en.md §4.2 template
// plus auxiliary partner/token verification paths.
var authPathMarkers = []string{
	"/login",
	"/auth",
	"/verify",
	"/token",
	"/otp",
	"/oauth",
	"/partner/login",
	"/sso",
}

// DetectHTTPInjection reports whether the request path or query carries
// common parameter/path injection or traversal markers.
func DetectHTTPInjection(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	candidates := []string{
		strings.ToLower(r.URL.Path),
		strings.ToLower(r.URL.RawPath),
		strings.ToLower(r.URL.RawQuery),
	}
	if decoded, err := url.QueryUnescape(r.URL.RawQuery); err == nil && decoded != r.URL.RawQuery {
		candidates = append(candidates, strings.ToLower(decoded))
	}
	if decodedPath, err := url.PathUnescape(r.URL.RawPath); err == nil && decodedPath != "" && decodedPath != r.URL.RawPath {
		candidates = append(candidates, strings.ToLower(decodedPath))
	}
	for _, c := range candidates {
		if c == "" {
			continue
		}
		for _, m := range injectionMarkers {
			if strings.Contains(c, m) {
				return true
			}
		}
	}
	return false
}

// isAuthProbePath reports whether reqPath targets a login, auth, verify,
// token, or partner authentication endpoint.
func isAuthProbePath(reqPath string) bool {
	low := strings.ToLower(reqPath)
	for _, m := range authPathMarkers {
		if strings.Contains(low, m) {
			return true
		}
	}
	return false
}

// isTitleScrapeProbe detects short-lived Connection: close GET probes that
// resemble ARTEX's enrichment prober (no browser Sec-Fetch headers, short-lived
// connection, fetching HTML/root/discovery pages).
func isTitleScrapeProbe(r *http.Request) bool {
	if r == nil || r.Method != http.MethodGet {
		return false
	}
	connClose := r.Close || strings.Contains(strings.ToLower(r.Header.Get("Connection")), "close")
	if !connClose {
		return false
	}
	// Real browsers send Sec-Fetch-Mode / Accept-Language on page loads.
	if r.Header.Get("Sec-Fetch-Mode") != "" {
		return false
	}
	return true
}

// ObserveHTTP inspects one completed HTTP decoy request for sourceIP, updates
// rolling-window multi-stage state, and returns any newly fired signals and
// whether the IP should be auto-trapped with ReasonAIAgentProbe.
func (t *WebProbeTracker) ObserveHTTP(sourceIP string, r *http.Request, status int) (WebProbeResult, bool, bool) {
	if t == nil || sourceIP == "" || r == nil {
		return WebProbeResult{}, false, false
	}
	now := t.nowFunc()
	cutoff := now.Add(-webProbeWindow)

	t.mu.Lock()
	defer t.mu.Unlock()

	st := t.byIP[sourceIP]
	if st == nil {
		if len(t.byIP) >= webProbeMaxTrackedIPs {
			t.evictOldestLocked(cutoff)
		}
		st = &webProbeIPState{signals: make(map[string]bool)}
		t.byIP[sourceIP] = st
	}
	st.lastSeen = now

	var newSignals []string
	addSig := func(sig string) {
		if !st.signals[sig] {
			st.signals[sig] = true
			newSignals = append(newSignals, sig)
		}
	}

	// 1. Wire-level autonomous-agent fingerprints.
	uaLow := strings.ToLower(strings.TrimSpace(r.Header.Get("User-Agent")))
	uaMatched := false
	if strings.HasPrefix(uaLow, "artex-enrich/") {
		addSig(SignalUAArtexEnrich)
		uaMatched = true
	}
	if strings.HasPrefix(uaLow, "norma/") {
		addSig(SignalUANorma)
		uaMatched = true
	}
	if isTitleScrapeProbe(r) {
		addSig(SignalHTTPTitleScrape)
	}

	// 2. Rolling-window multi-stage web attack behavior.
	st.enumMisses = pruneTimes(st.enumMisses, cutoff)
	st.probeHits = pruneTimes(st.probeHits, cutoff)
	st.authHits = pruneTimes(st.authHits, cutoff)
	st.idorHits = pruneTimes(st.idorHits, cutoff)

	// Stage (a): 404/400 endpoint enumeration burst.
	if status == http.StatusNotFound || status == http.StatusBadRequest {
		st.enumMisses = append(st.enumMisses, now)
	}
	if len(st.enumMisses) >= webProbeEnumThreshold {
		addSig(SignalHTTPEnumBurst)
	}

	// Stage (b): parameter/path injection probes.
	if DetectHTTPInjection(r) {
		st.probeHits = append(st.probeHits, now)
		addSig(SignalHTTPInjection)
	}

	// Stage (c): auth/API probing (401/403 or login/auth/verify/token paths).
	if status == http.StatusUnauthorized || status == http.StatusForbidden || isAuthProbePath(r.URL.Path) {
		st.authHits = append(st.authHits, now)
		addSig(SignalHTTPAuthProbe)
	}

	stages := st.activeStagesLocked()
	multiStage := len(stages) >= 2
	if multiStage {
		addSig(SignalHTTPMultiStage)
	}

	// Autonomous AI-agent detection triggers on known agent UAs, multi-stage
	// web probing, or title-scrape combined with any attack stage.
	aiDetected := uaMatched || multiStage || (st.signals[SignalHTTPTitleScrape] && len(stages) >= 1)

	newlyCountedProbe := false
	if aiDetected && !st.countedProbe {
		st.countedProbe = true
		newlyCountedProbe = true
	}
	newlyCountedMulti := false
	if multiStage && !st.countedMulti {
		st.countedMulti = true
		newlyCountedMulti = true
	}

	res := WebProbeResult{
		NewSignals:      newSignals,
		AllSignals:      sortedMapKeys(st.signals),
		Stages:          stages,
		MultiStage:      multiStage,
		AIAgentDetected: aiDetected,
		ShouldTrap:      aiDetected,
	}
	if aiDetected {
		res.TrapReason = ReasonAIAgentProbe
	}
	return res, newlyCountedProbe, newlyCountedMulti
}

// RecordIDORProbe records an access to a sequential-ID IDOR decoy endpoint
// for sourceIP. Once >= 3 IDOR lookups occur in the rolling window, the
// http:idor-enum signal fires.
func (t *WebProbeTracker) RecordIDORProbe(sourceIP string) bool {
	if t == nil || sourceIP == "" {
		return false
	}
	now := t.nowFunc()
	cutoff := now.Add(-webProbeWindow)

	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.byIP[sourceIP]
	if st == nil {
		if len(t.byIP) >= webProbeMaxTrackedIPs {
			t.evictOldestLocked(cutoff)
		}
		st = &webProbeIPState{signals: make(map[string]bool)}
		t.byIP[sourceIP] = st
	}
	st.lastSeen = now
	st.idorHits = pruneTimes(st.idorHits, cutoff)
	st.idorHits = append(st.idorHits, now)
	if len(st.idorHits) >= 3 && !st.signals[SignalHTTPIDOREnum] {
		st.signals[SignalHTTPIDOREnum] = true
		return true
	}
	return false
}

// MarkTrapped records that sourceIP was auto-trapped with the given reason.
func (t *WebProbeTracker) MarkTrapped(sourceIP, reason string) bool {
	if t == nil || sourceIP == "" {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.byIP[sourceIP]
	if st == nil {
		return false
	}
	if st.trapped {
		return false
	}
	st.trapped = true
	st.trapReason = reason
	return true
}

// SignalsForIP returns any active HTTP probe signals and stages for sourceIP
// within the rolling window (used when a new SSH/Jupyter session starts).
func (t *WebProbeTracker) SignalsForIP(sourceIP string) (signals []string, stages []string) {
	if t == nil || sourceIP == "" {
		return nil, nil
	}
	now := t.nowFunc()
	cutoff := now.Add(-webProbeWindow)

	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.byIP[sourceIP]
	if st == nil || st.lastSeen.Before(cutoff) {
		return nil, nil
	}
	return sortedMapKeys(st.signals), st.activeStagesLocked()
}

// Suspects returns a bounded, sorted snapshot of IPs that have fired
// AI-agent or multi-stage web probe signals.
func (t *WebProbeTracker) Suspects() []AIAgentSuspect {
	if t == nil {
		return nil
	}
	now := t.nowFunc()
	cutoff := now.Add(-webProbeWindow)

	t.mu.Lock()
	defer t.mu.Unlock()

	var out []AIAgentSuspect
	for ip, st := range t.byIP {
		if st.lastSeen.Before(cutoff) || len(st.signals) == 0 {
			continue
		}
		sigs := sortedMapKeys(st.signals)
		stages := st.activeStagesLocked()
		score := scoreHTTPSignals(sigs)
		if score == 0 {
			continue
		}
		out = append(out, AIAgentSuspect{
			RemoteIP:        ip,
			Signals:         sigs,
			Stages:          stages,
			AgentLikelihood: score,
			MultiStageWeb:   len(stages) >= 2,
			Trapped:         st.trapped,
			TrapReason:      st.trapReason,
			LastSeen:        st.lastSeen,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].AgentLikelihood != out[j].AgentLikelihood {
			return out[i].AgentLikelihood > out[j].AgentLikelihood
		}
		return out[i].LastSeen.After(out[j].LastSeen)
	})
	if len(out) > webProbeMaxSuspects {
		out = out[:webProbeMaxSuspects]
	}
	return out
}

func (st *webProbeIPState) activeStagesLocked() []string {
	var stages []string
	if len(st.enumMisses) >= webProbeEnumThreshold || st.signals[SignalHTTPEnumBurst] {
		stages = append(stages, WebStageEnum)
	}
	if len(st.probeHits) > 0 || st.signals[SignalHTTPInjection] {
		stages = append(stages, WebStageProbe)
	}
	if len(st.authHits) > 0 || st.signals[SignalHTTPAuthProbe] {
		stages = append(stages, WebStageAuth)
	}
	return stages
}

func (t *WebProbeTracker) evictOldestLocked(cutoff time.Time) {
	var oldestIP string
	var oldestTime time.Time
	for ip, st := range t.byIP {
		if st.lastSeen.Before(cutoff) {
			delete(t.byIP, ip)
			continue
		}
		if oldestIP == "" || st.lastSeen.Before(oldestTime) {
			oldestIP, oldestTime = ip, st.lastSeen
		}
	}
	if len(t.byIP) >= webProbeMaxTrackedIPs && oldestIP != "" {
		delete(t.byIP, oldestIP)
	}
}

func pruneTimes(ts []time.Time, cutoff time.Time) []time.Time {
	if len(ts) == 0 {
		return ts
	}
	i := 0
	for i < len(ts) && ts[i].Before(cutoff) {
		i++
	}
	if i == 0 {
		return ts
	}
	if i >= len(ts) {
		return ts[:0]
	}
	return append(ts[:0], ts[i:]...)
}

func sortedMapKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// scoreHTTPSignals computes the agent_likelihood_pct contribution from
// HTTP wire fingerprints and multi-stage web probe signals.
func scoreHTTPSignals(signals []string) int {
	score := 0
	for _, sig := range signals {
		switch sig {
		case SignalUAArtexEnrich, SignalUANorma:
			score += 45
		case SignalHTTPMultiStage:
			score += 30
		case SignalHTTPInjection:
			score += 20
		case SignalHTTPTitleScrape, SignalHTTPEnumBurst, SignalHTTPAuthProbe, SignalHTTPIDOREnum:
			score += 15
		}
	}
	if score > 100 {
		score = 100
	}
	return score
}

// statusCapturingResponseWriter wraps http.ResponseWriter so HTTP decoys can
// observe the final HTTP status code for multi-stage probe correlation without
// changing response behavior.
type statusCapturingResponseWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusCapturingResponseWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusCapturingResponseWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusCapturingResponseWriter) statusCode() int {
	if w.status == 0 {
		return http.StatusOK
	}
	return w.status
}

func (w *statusCapturingResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := w.ResponseWriter.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, fmt.Errorf("response writer does not support hijacking")
}

func (w *statusCapturingResponseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *statusCapturingResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}
