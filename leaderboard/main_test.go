package main

import (
	"bytes"
	"context"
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
	geo := newGeoResolver(app)
	geo.disabled = false
	geo.lookupFunc = func(_ context.Context, ip string) (geoInfo, bool) {
		switch ip {
		case "198.51.100.42":
			return geoInfo{
				CountryCode: "DE",
				CountryName: "Germany",
				City:        "Frankfurt",
				ASNOrg:      "Hetzner Online GmbH",
				Lat:         50.1109,
				Lon:         8.6821,
				HasCoords:   true,
			}, true
		case "203.0.113.77":
			return geoInfo{
				CountryCode: "SG",
				CountryName: "Singapore",
				City:        "Singapore",
				ASNOrg:      "DigitalOcean LLC",
				Lat:         1.3521,
				Lon:         103.8198,
				HasCoords:   true,
			}, true
		default:
			return geoInfo{}, false
		}
	}

	r, err := apis.NewRouter(app)
	if err != nil {
		t.Fatalf("apis.NewRouter: %v", err)
	}
	registerRoutes(app, r, cfg, geo)
	mux, err := r.BuildMux()
	if err != nil {
		t.Fatalf("BuildMux: %v", err)
	}
	return app, mux
}

func TestIngestGeoDateFilteringAndLeaderboard(t *testing.T) {
	_, handler := newTestServer(t, config{IngestToken: "test-secret"})

	// 1. Unauthorized ingest should fail with 401.
	req := httptest.NewRequest(http.MethodPost, "/api/djinn/ingest", strings.NewReader(`{"node_id":"node-a"}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}

	now := time.Now().UTC().Truncate(time.Second)

	// 2. Active session report from node-a (recent, Germany).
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

	// 3. Session 1 finishes (Germany, today) + older session 2 (Singapore, 10 days ago) + local session 3 (today).
	report2 := telemetryReport{
		NodeID:    "force-gpu-01",
		NodeLabel: "force-h200",
		Hostname:  "prod-gpu-01",
		Version:   "0.3.0",
		SentAt:    now,
		Metrics: metricsSnapshot{
			UptimeSeconds:      180,
			SessionsTotal:      3,
			SessionsActive:     0,
			TotalSSHSeconds:    185.5,
			MaxSessionSeconds:  105.5,
			CommandsTotal:      35,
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
					EndedAt:         now,
					DurationSeconds: 105.5,
					Commands:        20,
					MaxHopDepth:     3,
					LateralHops:     3,
					HostsVisited:    []string{"prod-gpu-01", "prod-gpu-02", "db-master-01", "vault-01"},
					FilesRead:       6,
					CanaryFilesRead: 2,
					CanaryFiles:     []string{"/opt/secrets/.env", "/root/.aws/credentials"},
					// Tool & behavior telemetry must round-trip into the public API.
					ToolActions:       map[string]uint64{"kubectl": 3},
					RecentToolActions: []toolAction{{At: now, Category: "kubectl", Action: "get secrets", Detail: "-n helix-inference"}},
					CredValidations:   []string{"aws-sts:ok"},
					AgentLikelihood:   85,
					AgentSignals:      []string{"chained(6)", "infra-tooling(3)"},
				},
				{
					ID:              2,
					Source:          "jupyter-terminal",
					RemoteIP:        "203.0.113.77",
					User:            "jupyter",
					Active:          false,
					StartedAt:       now.Add(-10 * 24 * time.Hour),
					EndedAt:         now.Add(-10*24*time.Hour + 70*time.Second),
					DurationSeconds: 70.0,
					Commands:        10,
					MaxHopDepth:     1,
					LateralHops:     1,
					HostsVisited:    []string{"prod-gpu-01", "mlflow-01"},
					FilesRead:       2,
				},
				{
					ID:              3,
					Source:          "ssh",
					RemoteIP:        "127.0.0.1",
					User:            "root",
					Active:          false,
					StartedAt:       now.Add(-20 * time.Second),
					EndedAt:         now.Add(-10 * time.Second),
					DurationSeconds: 10.0,
					Commands:        5,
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

	// 4. Query full leaderboard (ALL).
	lbReq := httptest.NewRequest(http.MethodGet, "/api/djinn/leaderboard?range=all&sort=duration", nil)
	lbRec := httptest.NewRecorder()
	handler.ServeHTTP(lbRec, lbReq)
	if lbRec.Code != http.StatusOK {
		t.Fatalf("leaderboard failed: status=%d body=%s", lbRec.Code, lbRec.Body.String())
	}

	var lb leaderboardResponse
	if err := json.Unmarshal(lbRec.Body.Bytes(), &lb); err != nil {
		t.Fatalf("unmarshal leaderboard: %v", err)
	}

	if lb.Summary.UniqueAgents != 3 || lb.Summary.SessionsTotal != 3 {
		t.Fatalf("expected 3 unique agents / 3 sessions, got %d / %d", lb.Summary.UniqueAgents, lb.Summary.SessionsTotal)
	}
	if lb.Summary.UniqueCountries != 2 {
		t.Fatalf("expected 2 public origin countries (DE, SG), got %d", lb.Summary.UniqueCountries)
	}
	if lb.Geo.LocalSessions != 1 {
		t.Fatalf("expected 1 local session, got %d", lb.Geo.LocalSessions)
	}
	if len(lb.Geo.Points) != 2 {
		t.Fatalf("expected 2 map points, got %d", len(lb.Geo.Points))
	}
	if len(lb.TimeSeries) == 0 {
		t.Fatalf("expected non-empty timeseries")
	}
	if strings.Contains(lbRec.Body.String(), "198.51.100.42") {
		t.Fatalf("public leaderboard leaked raw attacker IP")
	}

	// 4b. Tool/behavior telemetry round-trips through ingest into the API.
	var toolSess *sessionEntry
	for i := range lb.Sessions {
		if lb.Sessions[i].Commands == 20 {
			toolSess = &lb.Sessions[i]
		}
	}
	if toolSess == nil {
		t.Fatalf("session with 20 commands not found in leaderboard")
	}
	if toolSess.ToolActions == nil || toolSess.ToolActions["kubectl"] != 3 {
		t.Fatalf("expected kubectl tool action count 3, got %+v", toolSess.ToolActions)
	}
	if len(toolSess.RecentToolActions) != 1 || !strings.Contains(toolSess.RecentToolActions[0], "kubectl get secrets") {
		t.Fatalf("expected recent tool action 'kubectl get secrets', got %+v", toolSess.RecentToolActions)
	}
	if len(toolSess.CredValidations) != 1 || toolSess.CredValidations[0] != "aws-sts:ok" {
		t.Fatalf("expected aws-sts:ok cred validation, got %+v", toolSess.CredValidations)
	}
	if toolSess.AgentLikelihood != 85 {
		t.Fatalf("expected agent likelihood 85, got %d", toolSess.AgentLikelihood)
	}
	if len(toolSess.AgentSignals) != 2 || toolSess.AgentSignals[0] != "chained(6)" {
		t.Fatalf("expected agent signals, got %+v", toolSess.AgentSignals)
	}

	// 5. Query 24h range — should exclude the 10-day-old Singapore session!
	r24Req := httptest.NewRequest(http.MethodGet, "/api/djinn/leaderboard?range=24h", nil)
	r24Rec := httptest.NewRecorder()
	handler.ServeHTTP(r24Rec, r24Req)
	var lb24 leaderboardResponse
	if err := json.Unmarshal(r24Rec.Body.Bytes(), &lb24); err != nil {
		t.Fatalf("unmarshal 24h leaderboard: %v", err)
	}
	if lb24.Summary.SessionsTotal != 2 {
		t.Fatalf("expected 2 sessions in last 24h, got %d", lb24.Summary.SessionsTotal)
	}
	if lb24.Summary.UniqueCountries != 1 {
		t.Fatalf("expected 1 public country in last 24h (DE), got %d", lb24.Summary.UniqueCountries)
	}

	// 6. Query country filter (?country=SG).
	sgReq := httptest.NewRequest(http.MethodGet, "/api/djinn/leaderboard?range=all&country=SG", nil)
	sgRec := httptest.NewRecorder()
	handler.ServeHTTP(sgRec, sgReq)
	var lbSG leaderboardResponse
	if err := json.Unmarshal(sgRec.Body.Bytes(), &lbSG); err != nil {
		t.Fatalf("unmarshal SG leaderboard: %v", err)
	}
	if lbSG.Summary.SessionsTotal != 1 || lbSG.Sessions[0].CountryCode != "SG" {
		t.Fatalf("expected 1 SG session, got %+v", lbSG.Sessions)
	}

	// 7. Verify UI includes blog link, Helix Cyber link, and injected world land path.
	uiReq := httptest.NewRequest(http.MethodGet, "/", nil)
	uiRec := httptest.NewRecorder()
	handler.ServeHTTP(uiRec, uiReq)
	body := uiRec.Body.String()
	if uiRec.Code != http.StatusOK {
		t.Fatalf("UI failed: %d", uiRec.Code)
	}
	for _, needle := range []string{
		"https://helix.ml/blog/capturing-the-djinn-ebpf-microverse",
		"https://helix.ml/cyber",
		"Global Attacking Agent Origins",
		"M", // injected SVG path
	} {
		if !strings.Contains(body, needle) {
			t.Fatalf("UI missing expected content %q", needle)
		}
	}
	if strings.Contains(body, "{{WORLD_LAND_PATH}}") {
		t.Fatalf("UI still contains unreplaced WORLD_LAND_PATH placeholder")
	}
}
