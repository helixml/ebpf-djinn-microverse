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
	"strings"
	"sync"
	"time"
)

// TelemetryReport is the JSON payload uploaded periodically (and on session completion)
// from each deployed Djinn Microverse instance to the central PocketBase leaderboard.
type TelemetryReport struct {
	NodeID    string          `json:"node_id"`
	NodeLabel string          `json:"node_label,omitempty"`
	Hostname  string          `json:"hostname"`
	Version   string          `json:"version,omitempty"`
	SentAt    time.Time       `json:"sent_at"`
	Metrics   MetricsSnapshot `json:"metrics"`
}

// TelemetryUploader ships Microverse node & trapped session telemetry to a
// Djinn leaderboard server without ever blocking SSH/Jupyter/eBPF paths.
type TelemetryUploader struct {
	Endpoint  string
	Token     string
	NodeID    string
	NodeLabel string
	Hostname  string
	Version   string
	Interval  time.Duration
	Metrics   *Metrics
	Logger    *log.Logger
	Client    *http.Client

	triggerCh chan struct{}
	once      sync.Once
	mu        sync.Mutex
	lastErr   string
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
	}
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

// Trigger requests a near-immediate telemetry upload (coalesced across bursts).
func (u *TelemetryUploader) Trigger() {
	if u == nil || u.Endpoint == "" {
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
	if u == nil || u.Endpoint == "" || u.Metrics == nil {
		return
	}
	u.once.Do(func() {
		u.Logger.Printf("[leaderboard] telemetry uploader armed: endpoint=%s node_id=%s label=%q interval=%s",
			u.Endpoint, u.NodeID, u.NodeLabel, u.Interval)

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
	err := u.UploadOnce(ctx)
	u.mu.Lock()
	defer u.mu.Unlock()
	if err != nil {
		msg := err.Error()
		if msg != u.lastErr {
			u.Logger.Printf("[leaderboard] upload failed (%s): %v", u.Endpoint, err)
			u.lastErr = msg
		}
		return
	}
	if u.lastErr != "" {
		u.Logger.Printf("[leaderboard] upload recovered (%s)", u.Endpoint)
		u.lastErr = ""
	}
}

// UploadOnce snapshots current Microverse metrics and POSTs them to the leaderboard.
func (u *TelemetryUploader) UploadOnce(ctx context.Context) error {
	if u == nil || u.Endpoint == "" || u.Metrics == nil {
		return nil
	}
	report := TelemetryReport{
		NodeID:    u.NodeID,
		NodeLabel: u.NodeLabel,
		Hostname:  u.Hostname,
		Version:   u.Version,
		SentAt:    time.Now().UTC(),
		Metrics:   u.Metrics.Snapshot(),
	}
	body, err := json.Marshal(report)
	if err != nil {
		return fmt.Errorf("marshal telemetry: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.Endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "djinn-microverse/"+u.Version)
	if u.Token != "" {
		req.Header.Set("Authorization", "Bearer "+u.Token)
	}

	resp, err := u.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("leaderboard returned HTTP %d", resp.StatusCode)
	}
	return nil
}
