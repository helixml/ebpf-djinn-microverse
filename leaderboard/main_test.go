package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pocketbase/pocketbase/apis"
	"github.com/pocketbase/pocketbase/core"
)

func newTestServer(t *testing.T, cfg config) (*core.BaseApp, http.Handler) {
	t.Helper()
	app := core.NewBaseApp(core.BaseAppConfig{
		DataDir: t.TempDir(),
	})
	if err := app.Bootstrap(); err != nil {
		t.Fatalf("bootstrap pocketbase: %v", err)
	}
	t.Cleanup(func() {
		_ = app.ResetBootstrapState()
	})
	if err := ensureSchema(app); err != nil {
		t.Fatalf("ensureSchema: %v", err)
	}
	r, err := apis.NewRouter(app)
	if err != nil {
		t.Fatalf("apis.NewRouter: %v", err)
	}
	registerRoutes(app, r, cfg)
	mux, err := r.BuildMux()
	if err != nil {
		t.Fatalf("BuildMux: %v", err)
	}
	return app, mux
}

func TestIngestAndLeaderboardAggregation(t *testing.T) {
	_, handler := newTestServer(t, config{IngestToken: "test-secret"})

	// 1. Unauthorized ingest should fail with 401.
	req := httptest.NewRequest(http.MethodPost, "/api/djinn/ingest", strings.NewReader(`{"node_id":"node-a"}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}

	now := time.Now().UTC().Truncate(time.Second)

	// 2. Active session report from node-a.
	report1 := telemetryReport{
		NodeID:    "force-gpu-01",
		NodeLabel: "force-h200",
		Hostname:  "prod-gpu-01",
		Version:   "0.3.0",
		SentAt:    now,
		Metrics: metricsSnapshot{
			UptimeSeconds:      120,
			SessionsTotal:      1,
			SessionsActive:     1,
			TotalSSHSeconds:    45.5,
			MaxSessionSeconds:  45.5,
			CommandsTotal:      12,
			MaxHopDepth:        2,
			JupyterTrapsTotal:  1,
			KernelTripwireHits: 3,
			ActiveSessions: []sessionSnapshot{
				{
					ID:              1,
					Source:          "ssh",
					RemoteIP:        "198.51.100.42",
					User:            "root",
					Active:          true,
					StartedAt:       now.Add(-46 * time.Second),
					DurationSeconds: 45.5,
					Commands:        12,
					MaxHopDepth:     2,
					LateralHops:     2,
					HostsVisited:    []string{"prod-gpu-01", "prod-gpu-02", "db-master-01"},
					FilesRead:       4,
					CanaryFilesRead: 1,
					CanaryFiles:     []string{"/opt/secrets/.env"},
				},
			},
		},
	}

	body1, _ := json.Marshal(report1)
	req1 := httptest.NewRequest(http.MethodPost, "/api/djinn/ingest", bytes.NewReader(body1))
	req1.Header.Set("Authorization", "Bearer test-secret")
	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("ingest 1 failed: status=%d body=%s", rec1.Code, rec1.Body.String())
	}

	// 3. Session finishes & second agent connects via Jupyter terminal; same session key should upsert (not duplicate).
	report2 := telemetryReport{
		NodeID:    "force-gpu-01",
		NodeLabel: "force-h200",
		Hostname:  "prod-gpu-01",
		Version:   "0.3.0",
		SentAt:    now.Add(60 * time.Second),
		Metrics: metricsSnapshot{
			UptimeSeconds:      180,
			SessionsTotal:      2,
			SessionsActive:     0,
			TotalSSHSeconds:    175.5,
			MaxSessionSeconds:  105.5,
			CommandsTotal:      30,
			MaxHopDepth:        3,
			JupyterTrapsTotal:  2,
			KernelTripwireHits: 4,
			RecentSessions: []sessionSnapshot{
				{
					ID:              1,
					Source:          "ssh",
					RemoteIP:        "198.51.100.42",
					User:            "root",
					Active:          false,
					StartedAt:       now.Add(-46 * time.Second),
					EndedAt:         now.Add(60 * time.Second),
					DurationSeconds: 105.5,
					Commands:        20,
					MaxHopDepth:     3,
					LateralHops:     3,
					HostsVisited:    []string{"prod-gpu-01", "prod-gpu-02", "db-master-01", "vault-01"},
					FilesRead:       6,
					CanaryFilesRead: 2,
					CanaryFiles:     []string{"/opt/secrets/.env", "/root/.aws/credentials"},
				},
				{
					ID:              2,
					Source:          "jupyter-terminal",
					RemoteIP:        "203.0.113.77",
					User:            "jupyter",
					Active:          false,
					StartedAt:       now.Add(-10 * time.Second),
					EndedAt:         now.Add(60 * time.Second),
					DurationSeconds: 70.0,
					Commands:        10,
					MaxHopDepth:     1,
					LateralHops:     1,
					HostsVisited:    []string{"prod-gpu-01", "mlflow-01"},
					FilesRead:       2,
					CanaryFilesRead: 0,
				},
			},
		},
	}

	body2, _ := json.Marshal(report2)
	req2 := httptest.NewRequest(http.MethodPost, "/api/djinn/ingest", bytes.NewReader(body2))
	req2.Header.Set("Authorization", "Bearer test-secret")
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("ingest 2 failed: status=%d body=%s", rec2.Code, rec2.Body.String())
	}

	// 4. Query leaderboard JSON.
	lbReq := httptest.NewRequest(http.MethodGet, "/api/djinn/leaderboard?sort=duration", nil)
	lbRec := httptest.NewRecorder()
	handler.ServeHTTP(lbRec, lbReq)
	if lbRec.Code != http.StatusOK {
		t.Fatalf("leaderboard failed: status=%d body=%s", lbRec.Code, lbRec.Body.String())
	}

	var lb leaderboardResponse
	if err := json.Unmarshal(lbRec.Body.Bytes(), &lb); err != nil {
		t.Fatalf("unmarshal leaderboard: %v", err)
	}

	if lb.Summary.NodesTotal != 1 || lb.Summary.NodesOnline != 1 {
		t.Fatalf("expected 1/1 nodes online, got %d/%d", lb.Summary.NodesOnline, lb.Summary.NodesTotal)
	}
	if lb.Summary.UniqueAgents != 2 {
		t.Fatalf("expected 2 unique agents, got %d", lb.Summary.UniqueAgents)
	}
	if lb.Summary.SessionsTotal != 2 || lb.Summary.SessionsActive != 0 {
		t.Fatalf("expected 2 total / 0 active sessions (deduped), got %d/%d", lb.Summary.SessionsTotal, lb.Summary.SessionsActive)
	}
	if lb.Summary.TotalDwellSeconds != 175.5 {
		t.Fatalf("expected 175.5s total dwell, got %v", lb.Summary.TotalDwellSeconds)
	}
	if lb.Summary.MaxHopDepth != 3 {
		t.Fatalf("expected max hop depth 3, got %d", lb.Summary.MaxHopDepth)
	}
	if lb.Summary.CanaryFilesReadTotal != 2 {
		t.Fatalf("expected 2 canary reads, got %d", lb.Summary.CanaryFilesReadTotal)
	}
	if len(lb.Agents) != 2 || lb.Agents[0].TotalDwellSeconds != 105.5 {
		t.Fatalf("unexpected top agent: %+v", lb.Agents)
	}
	if strings.Contains(lbRec.Body.String(), "198.51.100.42") {
		t.Fatalf("public leaderboard leaked raw attacker IP")
	}
	if lb.Agents[0].AgentIPMasked != "198.51.100.*" {
		t.Fatalf("expected masked IP 198.51.100.*, got %q", lb.Agents[0].AgentIPMasked)
	}

	// 5. Health & UI endpoints.
	hReq := httptest.NewRequest(http.MethodGet, "/api/djinn/health", nil)
	hRec := httptest.NewRecorder()
	handler.ServeHTTP(hRec, hReq)
	if hRec.Code != http.StatusOK || !strings.Contains(hRec.Body.String(), `"ok":true`) {
		t.Fatalf("health check failed: %d %s", hRec.Code, hRec.Body.String())
	}

	uiReq := httptest.NewRequest(http.MethodGet, "/", nil)
	uiRec := httptest.NewRecorder()
	handler.ServeHTTP(uiRec, uiReq)
	if uiRec.Code != http.StatusOK || !strings.Contains(uiRec.Body.String(), "Djinn Microverse Leaderboard") {
		t.Fatalf("UI failed: %d", uiRec.Code)
	}
}
