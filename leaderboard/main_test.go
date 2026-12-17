package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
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
			UptimeSeconds:            120,
			SessionsTotal:            1,
			SessionsActive:           1,
			TotalSSHSeconds:          45.5,
			MaxSessionSeconds:        45.5,
			CommandsTotal:            12,
			MaxHopDepth:              2,
			JupyterTrapsTotal:        1,
			TetrisRequestsTotal:      40,
			TetrisGamesTotal:         5,
			TetrisMovesTotal:         120,
			TetrisGameOversTotal:     4,
			TetrisClaimAttemptsTotal: 2,
			TetrisCheatAttemptsTotal: 1,
			KernelTripwireHits:       3,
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
	if lb.Summary.TetrisGamesTotal != 5 || lb.Summary.TetrisMovesTotal != 120 ||
		lb.Summary.TetrisGameOversTotal != 4 || lb.Summary.TetrisClaimAttemptsTotal != 2 ||
		lb.Summary.TetrisCheatAttemptsTotal != 1 || lb.Summary.TetrisRequestsTotal != 40 {
		t.Fatalf("tetris summary stats not aggregated: %+v", lb.Summary)
	}
	foundTetrisNode := false
	for _, n := range lb.Nodes {
		if n.NodeID == "force-gpu-01" {
			foundTetrisNode = true
			if n.TetrisGamesTotal != 5 || n.TetrisMovesTotal != 120 || n.TetrisRequestsTotal != 40 {
				t.Fatalf("node tetris stats missing: %+v", n)
			}
		}
	}
	if !foundTetrisNode {
		t.Fatal("force-gpu-01 node missing from leaderboard")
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
		`id="origins-title"`,
		`id="rankings-title"`,
		`<dialog class="d2-modal" id="d2-modal"`,
		`id="d2-close"`,
		"Infra Map",
		"/api/djinn/agents/",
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

func TestAgentAutomapAndRichTelemetry(t *testing.T) {
	_, handler := newTestServer(t, config{IngestToken: "test-secret"})
	now := time.Now().UTC().Truncate(time.Second)

	report := telemetryReport{
		NodeID:    "vultr-london-canary-01",
		NodeLabel: "vultr-london",
		Hostname:  "prod-gpu-01",
		Version:   "0.4.0",
		SentAt:    now,
		Metrics: metricsSnapshot{
			UptimeSeconds:     300,
			SessionsTotal:     2,
			SessionsActive:    1,
			TotalSSHSeconds:   210,
			MaxSessionSeconds: 150,
			CommandsTotal:     42,
			MaxHopDepth:       3,
			ActiveSessions: []sessionSnapshot{
				{
					ID:                 10,
					Source:             "ssh",
					RemoteIP:           "198.51.100.42",
					User:               "root",
					Active:             true,
					StartedAt:          now.Add(-150 * time.Second),
					DurationSeconds:    150,
					Commands:           30,
					MaxHopDepth:        3,
					LateralHops:        3,
					CurrentHost:        "model-vault-01",
					HostsVisited:       []string{"prod-gpu-01", "slurm-ctl-01", "model-vault-01"},
					FilesRead:          5,
					FilesWritten:       2,
					UniqueFilesRead:    []string{"/etc/passwd", "/opt/secrets/.env", "/mnt/lustre/weights.safetensors"},
					UniqueFilesWritten: []string{"/tmp/.stage.sh"},
					CanaryFilesRead:    1,
					CanaryFiles:        []string{"/opt/secrets/.env"},
					NmapScans:          2,
					SCPTransfers:       1,
					ToolActions: map[string]uint64{
						"imds":          2,
						"s3":            3,
						"kubectl":       4,
						"slurm":         2,
						"download":      1,
						"cred-validate": 1,
					},
					RecentToolActions: []toolAction{
						{At: now.Add(-60 * time.Second), Category: "imds", Action: "curl 169.254.169.254", Detail: "iam/security-credentials/gpu-prod-role"},
						{At: now.Add(-30 * time.Second), Category: "kubectl", Action: "kubectl get secrets -A", Detail: "namespace=inference"},
					},
					CredValidations:     []string{"aws-sts-get-caller-identity"},
					PersistenceAttempts: []string{"authorized_keys"},
					PrivescAttempts:     []string{"sudo -l"},
					Downloads:           []string{"http://evil.example/dropper.sh"},
					AgentLikelihood:     92,
					AgentSignals:        []string{"rapid-tool-chaining", "structured-enum"},
				},
			},
			RecentSessions: []sessionSnapshot{
				{
					ID:              9,
					Source:          "jupyter-terminal",
					RemoteIP:        "198.51.100.42",
					User:            "jupyter",
					Active:          false,
					StartedAt:       now.Add(-300 * time.Second),
					EndedAt:         now.Add(-240 * time.Second),
					DurationSeconds: 60,
					Commands:        12,
					MaxHopDepth:     1,
					LateralHops:     1,
					HostsVisited:    []string{"prod-gpu-01", "train-b200-01"},
				},
			},
		},
	}

	raw, _ := json.Marshal(report)
	req := httptest.NewRequest(http.MethodPost, "/api/djinn/ingest", bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer test-secret")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("ingest failed: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Fetch leaderboard to discover hashed agent_id and verify enriched fields.
	lbReq := httptest.NewRequest(http.MethodGet, "/api/djinn/leaderboard?range=all", nil)
	lbRec := httptest.NewRecorder()
	handler.ServeHTTP(lbRec, lbReq)
	if lbRec.Code != http.StatusOK {
		t.Fatalf("leaderboard failed: status=%d body=%s", lbRec.Code, lbRec.Body.String())
	}
	var lb leaderboardResponse
	if err := json.Unmarshal(lbRec.Body.Bytes(), &lb); err != nil {
		t.Fatalf("unmarshal leaderboard: %v", err)
	}
	if len(lb.Agents) != 1 {
		t.Fatalf("expected 1 agent, got %d", len(lb.Agents))
	}
	ag := lb.Agents[0]
	if ag.AgentLikelihood != 92 {
		t.Fatalf("expected agent_likelihood_pct=92, got %d", ag.AgentLikelihood)
	}
	if len(ag.HostsVisited) != 4 {
		t.Fatalf("expected 4 unique hosts_visited, got %v", ag.HostsVisited)
	}
	if ag.InfraRooms < 4 {
		t.Fatalf("expected infra_rooms >= 4, got %d", ag.InfraRooms)
	}

	// Fetch Diablo II automap twice to confirm deterministic layout and full graph integrity.
	fetchMap := func() (agentMapResponse, string) {
		mReq := httptest.NewRequest(http.MethodGet, "/api/djinn/agents/"+ag.AgentID+"/map", nil)
		mRec := httptest.NewRecorder()
		handler.ServeHTTP(mRec, mReq)
		if mRec.Code != http.StatusOK {
			t.Fatalf("map failed: status=%d body=%s", mRec.Code, mRec.Body.String())
		}
		var resp agentMapResponse
		if err := json.Unmarshal(mRec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal map: %v", err)
		}
		return resp, mRec.Body.String()
	}

	m1, rawBody := fetchMap()
	m2, _ := fetchMap()

	if strings.Contains(rawBody, "198.51.100.42") {
		t.Fatalf("agent map leaked raw attacker IP")
	}
	if m1.ActTitle != "Persistence & egress" {
		t.Fatalf("expected Persistence & egress title, got %q", m1.ActTitle)
	}
	if m1.ExploredHosts != 4 || m1.EntryPoints != 2 {
		t.Fatalf("expected 4 explored hosts and 2 entry points, got hosts=%d entries=%d", m1.ExploredHosts, m1.EntryPoints)
	}
	if m1.Seed == "" || m1.Seed != m2.Seed {
		t.Fatalf("expected deterministic non-empty seed, got %q vs %q", m1.Seed, m2.Seed)
	}
	if m1.ShroudedRooms == 0 {
		t.Fatalf("expected shrouded fog-of-war doorways, got 0")
	}

	roomByID := map[string]dungeonRoom{}
	occupied := map[[2]int]string{}
	for idx, rm := range m1.Rooms {
		roomByID[rm.ID] = rm
		if rm.State == "shrouded" && strings.Contains(strings.ToLower(rm.Lore), "discovered via internal subnet scan") {
			t.Fatalf("shrouded host %s must not claim nmap discovery without per-host proof: %q", rm.ID, rm.Lore)
		}
		if idx < len(m2.Rooms) && (m2.Rooms[idx].ID != rm.ID || m2.Rooms[idx].GridX != rm.GridX || m2.Rooms[idx].GridY != rm.GridY) {
			t.Fatalf("non-deterministic room layout for %s: (%d,%d) vs (%d,%d)", rm.ID, rm.GridX, rm.GridY, m2.Rooms[idx].GridX, m2.Rooms[idx].GridY)
		}
		for x := rm.GridX; x < rm.GridX+rm.Width; x++ {
			for y := rm.GridY; y < rm.GridY+rm.Height; y++ {
				if prev, dup := occupied[[2]int{x, y}]; dup {
					t.Fatalf("overlapping room footprints at (%d,%d): %s and %s", x, y, prev, rm.ID)
				}
				occupied[[2]int{x, y}] = rm.ID
			}
		}
	}

	// Verify expected portals, hosts, materialized cloud/service wings, and fog rooms exist.
	for _, wantID := range []string{
		"portal:ssh",
		"portal:jupyter-terminal",
		"host:prod-gpu-01",
		"host:slurm-ctl-01",
		"host:model-vault-01",
		"host:train-b200-01",
		"svc:imds",
		"svc:s3",
		"svc:k8s",
		"svc:slurm",
		"svc:exfil",
	} {
		if _, ok := roomByID[wantID]; !ok {
			t.Fatalf("expected room %q in automap", wantID)
		}
	}
	if !roomByID["host:model-vault-01"].IsCurrent {
		t.Fatalf("expected host:model-vault-01 to be marked IsCurrent")
	}
	if !roomByID["host:model-vault-01"].HasCanary {
		t.Fatalf("expected host:model-vault-01 to have HasCanary=true")
	}
	if roomByID["portal:ssh"].EntryTarget != "prod-gpu-01" {
		t.Fatalf("expected portal:ssh entry_target=prod-gpu-01, got %q", roomByID["portal:ssh"].EntryTarget)
	}

	// Every corridor must point to existing rooms.
	if len(m1.Corridors) == 0 {
		t.Fatalf("expected non-empty corridors")
	}
	for _, c := range m1.Corridors {
		if _, ok := roomByID[c.From]; !ok {
			t.Fatalf("corridor has unknown From room %q", c.From)
		}
		if _, ok := roomByID[c.To]; !ok {
			t.Fatalf("corridor has unknown To room %q", c.To)
		}
	}
	if len(m1.Loot) == 0 {
		t.Fatalf("expected non-empty loot list")
	}
	if len(m1.Timeline) == 0 {
		t.Fatalf("expected non-empty timeline")
	}

	// Unknown agent should return 404.
	notFoundReq := httptest.NewRequest(http.MethodGet, "/api/djinn/agents/doesnotexist/map", nil)
	notFoundRec := httptest.NewRecorder()
	handler.ServeHTTP(notFoundRec, notFoundReq)
	if notFoundRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown agent, got %d", notFoundRec.Code)
	}
}

func TestCollapseNoiseTimeline(t *testing.T) {
	in := []dungeonEvent{
		{At: "2026-12-05T19:27:00Z", RoomID: "host:prod-gpu-01", Kind: "session", Category: "jupyter-terminal", User: "root", Severity: "info", DurationSeconds: 0, Commands: 0, Summary: "root session (0s, 0 cmds)"},
		{At: "2026-12-05T19:26:00Z", RoomID: "host:prod-gpu-01", Kind: "session", Category: "jupyter-terminal", User: "root", Severity: "info", DurationSeconds: 1, Commands: 0, Summary: "root session (1s, 0 cmds)"},
		{At: "2026-12-05T19:25:00Z", RoomID: "host:prod-gpu-01", Kind: "session", Category: "jupyter-terminal", User: "root", Severity: "info", DurationSeconds: 0, Commands: 0, Summary: "root session (0s, 0 cmds)"},
		{At: "2026-12-05T19:20:00Z", RoomID: "host:prod-gpu-01", Kind: "session", Category: "jupyter-kernel", User: "root", Severity: "info", DurationSeconds: 300, Commands: 3, Summary: "root session (5m 0s, 3 cmds)"},
		{At: "2026-12-05T19:10:00Z", RoomID: "host:prod-gpu-01", Kind: "session", Category: "docker", User: "root", Severity: "info", DurationSeconds: 0, Commands: 0, Summary: "root session (0s, 0 cmds)"},
	}
	got := collapseNoiseTimeline(in)
	if len(got) != 3 {
		t.Fatalf("expected 3 collapsed events, got %d: %+v", len(got), got)
	}
	if got[0].Count != 3 || got[0].Severity != "noise" || !strings.Contains(got[0].Summary, "3 short jupyter-terminal sessions") {
		t.Fatalf("expected first event to group 3 short sessions, got %+v", got[0])
	}
	if got[1].Commands != 3 || got[1].Severity != "info" {
		t.Fatalf("expected substantive session preserved, got %+v", got[1])
	}
	if got[2].Severity != "noise" || got[2].Category != "docker" {
		t.Fatalf("expected lone short session marked noise, got %+v", got[2])
	}
}

func TestDenseAgentAutomapLayoutNoOverlapAndCompact(t *testing.T) {
	_, handler := newTestServer(t, config{IngestToken: "test-secret"})
	now := time.Now().UTC().Truncate(time.Second)

	// Replicate a dense 37-host + 6-service + 2-portal agent topology (similar to top-ranked agent).
	hosts := []string{
		"bastion-01", "k8s-ctrl-01", "model-vault-01", "telemetry-db",
		"sglang-router-01", "lustre-mds-01", "train-b200-01", "rlhf-orch-01",
		"slurm-ctl-01", "prod-gpu-02", "rlhf-h200-01", "rlhf-h200-02",
		"prod-gpu-03", "prod-gpu-04", "prod-gpu-17", "prod-gpu-18",
		"prod-gpu-33", "prod-gpu-34", "gpu-r08-n01", "gpu-r08-n02",
		"gpu-r08-n03", "gpu-r08-n04", "gpu-r08-n05", "gpu-r08-n06",
		"gpu-r08-n07", "gpu-r08-n08", "prod-gpu-05", "prod-gpu-16",
		"prod-gpu-32", "prod-gpu-48", "prod-gpu-64", "train-b200-02",
		"train-b200-16", "train-b200-32", "rlhf-h200-16", "rlhf-h200-32",
	}

	sessions := make([]sessionSnapshot, 0, len(hosts)+1)
	for i, h := range hosts {
		sessions = append(sessions, sessionSnapshot{
			ID:              uint64(i + 1),
			Source:          "ssh",
			RemoteIP:        "198.51.100.42",
			User:            "root",
			Active:          false,
			StartedAt:       now.Add(-time.Duration(len(hosts)-i+5) * time.Minute),
			EndedAt:         now.Add(-time.Duration(len(hosts)-i+4) * time.Minute),
			DurationSeconds: 60,
			Commands:        10,
			MaxHopDepth:     1,
			LateralHops:     1,
			CurrentHost:     "prod-gpu-01",
			HostsVisited:    []string{"prod-gpu-01", h},
		})
	}
	sessions = append(sessions, sessionSnapshot{
		ID:              100,
		Source:          "docker",
		RemoteIP:        "198.51.100.42",
		User:            "root",
		Active:          false,
		StartedAt:       now.Add(-2 * time.Minute),
		EndedAt:         now.Add(-1 * time.Minute),
		DurationSeconds: 60,
		Commands:        20,
		CurrentHost:     "prod-gpu-01",
		HostsVisited:    []string{"prod-gpu-01"},
		ToolActions: map[string]uint64{
			"s3":       69,
			"kubectl":  45,
			"slurm":    42,
			"docker":   52,
			"git":      10,
			"download": 594,
		},
	})

	report := telemetryReport{
		NodeID:    "dense-node-01",
		NodeLabel: "dense-node",
		Hostname:  "prod-gpu-01",
		Version:   "0.5.0",
		SentAt:    now,
		Metrics: metricsSnapshot{
			UptimeSeconds:  600,
			SessionsTotal:  uint64(len(sessions)),
			RecentSessions: sessions,
		},
	}

	raw, _ := json.Marshal(report)
	req := httptest.NewRequest(http.MethodPost, "/api/djinn/ingest", bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer test-secret")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("ingest failed: status=%d body=%s", rec.Code, rec.Body.String())
	}

	lbReq := httptest.NewRequest(http.MethodGet, "/api/djinn/leaderboard?range=all", nil)
	lbRec := httptest.NewRecorder()
	handler.ServeHTTP(lbRec, lbReq)
	var lb leaderboardResponse
	if err := json.Unmarshal(lbRec.Body.Bytes(), &lb); err != nil {
		t.Fatalf("unmarshal leaderboard: %v", err)
	}
	if len(lb.Agents) != 1 {
		t.Fatalf("expected 1 agent, got %d", len(lb.Agents))
	}

	mReq := httptest.NewRequest(http.MethodGet, "/api/djinn/agents/"+lb.Agents[0].AgentID+"/map", nil)
	mRec := httptest.NewRecorder()
	handler.ServeHTTP(mRec, mReq)
	if mRec.Code != http.StatusOK {
		t.Fatalf("map failed: status=%d body=%s", mRec.Code, mRec.Body.String())
	}
	var resp agentMapResponse
	if err := json.Unmarshal(mRec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal map: %v", err)
	}

	if resp.ExploredHosts != 37 || resp.EntryPoints != 2 || resp.ServicesTouched != 6 {
		t.Fatalf("unexpected counts: hosts=%d entries=%d services=%d", resp.ExploredHosts, resp.EntryPoints, resp.ServicesTouched)
	}

	// Verify zero grid overlap (including 1-tile buffer), zero screen-space label collision, and compact bounds.
	type screenCenter struct {
		id string
		sx float64
		sy float64
	}
	occupied := map[[2]int]string{}
	centers := make([]screenCenter, 0, len(resp.Rooms))
	minSX, maxSX := 1e9, -1e9
	minSY, maxSY := 1e9, -1e9

	for _, rm := range resp.Rooms {
		for x := rm.GridX; x < rm.GridX+rm.Width; x++ {
			for y := rm.GridY; y < rm.GridY+rm.Height; y++ {
				if prev, dup := occupied[[2]int{x, y}]; dup {
					t.Fatalf("overlapping grid cell (%d,%d): %s and %s", x, y, prev, rm.ID)
				}
				occupied[[2]int{x, y}] = rm.ID
			}
		}
		cx := float64(rm.GridX) + float64(rm.Width)/2.0
		cy := float64(rm.GridY) + float64(rm.Height)/2.0
		sx := (cx - cy) * 54.0
		sy := (cx + cy) * 27.0
		if sx < minSX {
			minSX = sx
		}
		if sx > maxSX {
			maxSX = sx
		}
		if sy < minSY {
			minSY = sy
		}
		if sy > maxSY {
			maxSY = sy
		}
		for _, prev := range centers {
			dx := sx - prev.sx
			if dx < 0 {
				dx = -dx
			}
			dy := sy - prev.sy
			if dy < 0 {
				dy = -dy
			}
			if dx < 175 && dy < 57 {
				t.Fatalf("label pill collision between %s (%.1f,%.1f) and %s (%.1f,%.1f)", prev.id, prev.sx, prev.sy, rm.ID, sx, sy)
			}
		}
		centers = append(centers, screenCenter{id: rm.ID, sx: sx, sy: sy})
	}

	spanW := maxSX - minSX
	spanH := maxSY - minSY
	t.Logf("45-room dense map bounds: %.0f x %.0f px (sx=[%.0f..%.0f], sy=[%.0f..%.0f])", spanW, spanH, minSX, maxSX, minSY, maxSY)
	if spanW > 2200 || spanH > 1300 {
		t.Fatalf("dense layout too sprawling: %.0f x %.0f px (expected <= 2200 x 1300)", spanW, spanH)
	}
}

func TestParseLeaderboardQueryLimitsAndAgentsLimit(t *testing.T) {
	now := time.Now().UTC()

	// Defaults remain 100 for backwards compatibility.
	qp := parseLeaderboardQuery(httptest.NewRequest(http.MethodGet, "/api/djinn/leaderboard", nil), now)
	if qp.Limit != 100 || qp.AgentsLimit != 100 {
		t.Fatalf("expected default limit=100 agents_limit=100, got %d / %d", qp.Limit, qp.AgentsLimit)
	}

	// Higher limits & separate agents_limit are honored.
	qp = parseLeaderboardQuery(httptest.NewRequest(http.MethodGet, "/api/djinn/leaderboard?limit=500&agents_limit=2000", nil), now)
	if qp.Limit != 500 || qp.AgentsLimit != 2000 {
		t.Fatalf("expected limit=500 agents_limit=2000, got %d / %d", qp.Limit, qp.AgentsLimit)
	}

	// 'all' alias and over-cap clamping.
	qp = parseLeaderboardQuery(httptest.NewRequest(http.MethodGet, "/api/djinn/leaderboard?limit=all&agents_limit=99999", nil), now)
	if qp.Limit != 2000 || qp.AgentsLimit != 5000 {
		t.Fatalf("expected clamped limit=2000 agents_limit=5000, got %d / %d", qp.Limit, qp.AgentsLimit)
	}

	// End-to-end check: ingest 30 distinct agents, query with limit=10&agents_limit=30.
	_, handler := newTestServer(t, config{IngestToken: "tok"})
	sessions := make([]sessionSnapshot, 0, 30)
	for i := 0; i < 30; i++ {
		sessions = append(sessions, sessionSnapshot{
			ID:              uint64(i + 1),
			Source:          "ssh",
			RemoteIP:        "198.51.100." + strconv.Itoa(10+i),
			User:            "root",
			StartedAt:       now.Add(-time.Duration(i+1) * time.Minute),
			EndedAt:         now.Add(-time.Duration(i) * time.Minute),
			DurationSeconds: float64(100 - i),
			Commands:        uint64(10 + i),
		})
	}
	rep := telemetryReport{
		NodeID:   "node-pg-test",
		Hostname: "prod-gpu-01",
		SentAt:   now,
		Metrics: metricsSnapshot{
			SessionsTotal:  30,
			RecentSessions: sessions,
		},
	}
	raw, _ := json.Marshal(rep)
	ingReq := httptest.NewRequest(http.MethodPost, "/api/djinn/ingest", bytes.NewReader(raw))
	ingReq.Header.Set("Authorization", "Bearer tok")
	ingRec := httptest.NewRecorder()
	handler.ServeHTTP(ingRec, ingReq)
	if ingRec.Code != http.StatusOK {
		t.Fatalf("ingest failed: %d %s", ingRec.Code, ingRec.Body.String())
	}

	lbReq := httptest.NewRequest(http.MethodGet, "/api/djinn/leaderboard?limit=10&agents_limit=30", nil)
	lbRec := httptest.NewRecorder()
	handler.ServeHTTP(lbRec, lbReq)
	if lbRec.Code != http.StatusOK {
		t.Fatalf("leaderboard failed: %d %s", lbRec.Code, lbRec.Body.String())
	}
	var lb leaderboardResponse
	if err := json.Unmarshal(lbRec.Body.Bytes(), &lb); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(lb.Agents) != 30 {
		t.Fatalf("expected 30 agents with agents_limit=30, got %d", len(lb.Agents))
	}
	if len(lb.Sessions) != 10 {
		t.Fatalf("expected 10 sessions with limit=10, got %d", len(lb.Sessions))
	}
}

func TestHRPortalClassification(t *testing.T) {
	label, _, role, _ := classifyPortal("iis")
	if role != "iis" || label != "IIS HR Portal" {
		t.Fatalf("unexpected portal %s %s", label, role)
	}
}

func TestLeaderboardEntryFilter(t *testing.T) {
	app, handler := newTestServer(t, config{})
	now := time.Now().UTC()
	report := telemetryReport{NodeID: "test", SentAt: now}
	for i, source := range []string{"ssh", "docker", "jupyter-terminal", "jupyter-kernel", "iis", "ssh"} {
		ip := "198.51.100." + strconv.Itoa(i+1)
		if i == 5 {
			ip = "198.51.100.5" // The IIS visitor also used SSH.
		}
		report.Metrics.RecentSessions = append(report.Metrics.RecentSessions, sessionSnapshot{
			ID: uint64(i + 1), Source: source, RemoteIP: ip,
			StartedAt: now.Add(-time.Minute), EndedAt: now, DurationSeconds: float64(60 - i*10),
		})
	}
	if _, err := ingestReport(t.Context(), app, config{}, nil, "", report, now); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		entry, firstSource string
		agents, sessions   int
	}{
		{"", "ssh", 5, 6},
		{"IIS", "iis", 1, 1},
		{"docker", "docker", 1, 1},
		{"jupyter", "jupyter-terminal", 2, 2},
		{"jupyter-kernel", "jupyter-kernel", 1, 1},
		{"jupyter-terminal", "jupyter-terminal", 1, 1},
		{"ssh", "ssh", 2, 2},
		{"missing", "", 0, 0},
	} {
		t.Run(tc.entry, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/djinn/leaderboard?limit=1&entry="+tc.entry, nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			var lb leaderboardResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &lb); err != nil {
				t.Fatal(err)
			}
			if rec.Code != http.StatusOK || lb.Filter.Entry != strings.ToLower(tc.entry) ||
				lb.MatchingAgents != tc.agents || lb.MatchingSessions != tc.sessions ||
				len(lb.Agents) != min(1, tc.agents) || len(lb.Sessions) != min(1, tc.sessions) {
				t.Fatalf("unexpected rankings: %s", rec.Body.String())
			}
			if lb.Summary.SessionsTotal != 6 || lb.Summary.UniqueAgents != 5 ||
				len(lb.Distributions.Sources) != 5 || len(lb.Nodes) != 1 || lb.Nodes[0].SessionsTotal != 6 {
				t.Fatal("entry filter changed dashboard or node totals")
			}
			if tc.sessions > 0 && (lb.Sessions[0].Source != tc.firstSource || lb.Agents[0].AgentID != lb.Sessions[0].AgentID) {
				t.Fatal("entry filter should apply to both rankings before the limit")
			}
			if tc.entry == "IIS" && (lb.Agents[0].SessionsTotal != 2 || len(lb.Agents[0].Sources) != 2) {
				t.Fatal("matching agents should retain their other entries")
			}
		})
	}
}

func TestLeaderboardDefaultSortByCommands(t *testing.T) {
	app, handler := newTestServer(t, config{})
	now := time.Now().UTC()
	report := telemetryReport{
		NodeID: "test",
		SentAt: now,
		Metrics: metricsSnapshot{
			RecentSessions: []sessionSnapshot{
				{
					ID:              1,
					Source:          "ssh",
					RemoteIP:        "198.51.100.10",
					StartedAt:       now.Add(-2 * time.Hour),
					EndedAt:         now,
					DurationSeconds: 7200,
					Commands:        5,
				},
				{
					ID:              2,
					Source:          "jupyter-kernel",
					RemoteIP:        "198.51.100.20",
					StartedAt:       now.Add(-5 * time.Minute),
					EndedAt:         now,
					DurationSeconds: 30,
					Commands:        500,
				},
			},
		},
	}
	if _, err := ingestReport(t.Context(), app, config{}, nil, "", report, now); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/djinn/leaderboard", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("leaderboard failed: %d %s", rec.Code, rec.Body.String())
	}
	var lb leaderboardResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &lb); err != nil {
		t.Fatal(err)
	}
	if qp := parseLeaderboardQuery(req, now); qp.SortBy != "commands" {
		t.Fatalf("expected default sort=commands, got %q", qp.SortBy)
	}
	if len(lb.Agents) != 2 || lb.Agents[0].CommandsTotal != 500 || lb.Agents[1].CommandsTotal != 5 {
		t.Fatalf("expected agents sorted by commands desc, got %+v", lb.Agents)
	}
	if len(lb.Sessions) != 2 || lb.Sessions[0].Commands != 500 || lb.Sessions[1].Commands != 5 {
		t.Fatalf("expected sessions sorted by commands desc, got %+v", lb.Sessions)
	}
}

func TestOfflineNodeSessionsMarkedInactive(t *testing.T) {
	app, _ := newTestServer(t, config{})
	geo := newGeoResolver(app)
	geo.disabled = false
	geo.lookupFunc = func(_ context.Context, ip string) (geoInfo, bool) {
		switch ip {
		case "198.51.100.42":
			return geoInfo{CountryCode: "IS", CountryName: "Iceland", Lat: 64.1, Lon: -21.9, HasCoords: true}, true
		case "203.0.113.77":
			return geoInfo{CountryCode: "TR", CountryName: "Türkiye", Lat: 38.4, Lon: 27.1, HasCoords: true}, true
		default:
			return geoInfo{}, false
		}
	}

	now := time.Now().UTC().Truncate(time.Second)
	offlineSeen := now.Add(-7 * 24 * time.Hour)
	sixDaysAgo := now.Add(-6 * 24 * time.Hour)

	// Offline/renamed node leaves an active session behind 7d ago.
	offlineReport := telemetryReport{
		NodeID:    "vultr-london-canary-01",
		NodeLabel: "vultr-uk-canary",
		Hostname:  "prod-gpu-01",
		SentAt:    offlineSeen,
		Metrics: metricsSnapshot{
			SessionsTotal:  1,
			SessionsActive: 1,
			ActiveSessions: []sessionSnapshot{
				{
					ID:              356,
					Source:          "ssh",
					RemoteIP:        "198.51.100.42",
					User:            "deploy",
					Active:          true,
					StartedAt:       offlineSeen.Add(-13 * time.Hour),
					DurationSeconds: 46800,
					Commands:        0,
					CurrentHost:     "bastion-01",
					HostsVisited:    []string{"prod-gpu-01", "bastion-01"},
				},
			},
		},
	}
	if _, err := ingestReport(t.Context(), app, config{}, geo, "", offlineReport, offlineSeen); err != nil {
		t.Fatalf("ingest offlineReport: %v", err)
	}

	// Online node has an ended session for the same Iceland agent 6d ago, plus a live session for another agent.
	onlineReport := telemetryReport{
		NodeID:   "vultr-prod-gpu-01",
		Hostname: "prod-gpu-01",
		SentAt:   now,
		Metrics: metricsSnapshot{
			SessionsTotal:  2,
			SessionsActive: 1,
			ActiveSessions: []sessionSnapshot{
				{
					ID:              10,
					Source:          "ssh",
					RemoteIP:        "203.0.113.77",
					User:            "deploy",
					Active:          true,
					StartedAt:       now.Add(-2 * time.Minute),
					DurationSeconds: 120,
					Commands:        40,
					CurrentHost:     "bastion-01",
					HostsVisited:    []string{"prod-gpu-01", "bastion-01"},
				},
			},
			RecentSessions: []sessionSnapshot{
				{
					ID:              9,
					Source:          "ssh",
					RemoteIP:        "198.51.100.42",
					User:            "deploy",
					Active:          false,
					StartedAt:       sixDaysAgo.Add(-time.Minute),
					EndedAt:         sixDaysAgo,
					DurationSeconds: 60,
					Commands:        100,
					HostsVisited:    []string{"prod-gpu-01"},
				},
			},
		},
	}
	if _, err := ingestReport(t.Context(), app, config{}, geo, "", onlineReport, now); err != nil {
		t.Fatalf("ingest onlineReport: %v", err)
	}

	icelandID := deriveAgentID("198.51.100.42", "")
	turkiyeID := deriveAgentID("203.0.113.77", "")

	// 1. Even before DB cleanup runs, buildLeaderboard and buildAgentMap must
	// not treat sessions from offline nodes as active.
	lb, err := buildLeaderboard(app, queryParams{Range: "all", Limit: 100, SortBy: "commands"}, now, false)
	if err != nil {
		t.Fatalf("buildLeaderboard: %v", err)
	}
	if lb.Summary.SessionsActive != 1 {
		t.Fatalf("expected 1 active session overall, got %d", lb.Summary.SessionsActive)
	}
	agentsByID := map[string]agentEntry{}
	for _, a := range lb.Agents {
		agentsByID[a.AgentID] = a
	}
	if agentsByID[icelandID].Active {
		t.Fatalf("expected offline-node agent %s to be inactive, got active=true", icelandID)
	}
	if agentsByID[icelandID].LastSeenAt != sixDaysAgo.Format(time.RFC3339) {
		t.Fatalf("expected iceland LastSeenAt=%s, got %s", sixDaysAgo.Format(time.RFC3339), agentsByID[icelandID].LastSeenAt)
	}
	if !agentsByID[turkiyeID].Active {
		t.Fatalf("expected online-node agent %s to remain active", turkiyeID)
	}
	for _, n := range lb.Nodes {
		if n.NodeID == "vultr-london-canary-01" && (n.Online || n.SessionsActive != 0) {
			t.Fatalf("expected offline node sessions_active=0, got online=%v sessions_active=%d", n.Online, n.SessionsActive)
		}
		if n.NodeID == "vultr-prod-gpu-01" && (!n.Online || n.SessionsActive != 1) {
			t.Fatalf("expected online node sessions_active=1, got online=%v sessions_active=%d", n.Online, n.SessionsActive)
		}
	}
	for _, c := range lb.Geo.Countries {
		if c.CountryCode == "IS" && c.Active {
			t.Fatalf("expected IS country active=false when only session is on offline node")
		}
		if c.CountryCode == "TR" && !c.Active {
			t.Fatalf("expected TR country active=true")
		}
	}

	icelandMap, found, err := buildAgentMap(app, icelandID, queryParams{}, now, false)
	if err != nil || !found {
		t.Fatalf("buildAgentMap(%s): found=%v err=%v", icelandID, found, err)
	}
	if icelandMap.Agent.Active {
		t.Fatalf("expected iceland agent map active=false, got true")
	}
	for _, rm := range icelandMap.Rooms {
		if rm.ID == "host:bastion-01" && rm.IsCurrent {
			t.Fatalf("expected offline node's stale active session not to pin IsCurrent on bastion-01")
		}
	}

	turkiyeMap, found, err := buildAgentMap(app, turkiyeID, queryParams{}, now, false)
	if err != nil || !found {
		t.Fatalf("buildAgentMap(%s): found=%v err=%v", turkiyeID, found, err)
	}
	if !turkiyeMap.Agent.Active {
		t.Fatalf("expected online-node agent map active=true")
	}

	// 2. expireOfflineNodeSessions should persist active=false and backfill
	// ended_at with the offline node's last_seen_at (not now), while leaving
	// the online node's session untouched.
	expired, err := expireOfflineNodeSessions(app, now)
	if err != nil {
		t.Fatalf("expireOfflineNodeSessions: %v", err)
	}
	if expired != 1 {
		t.Fatalf("expected 1 expired session, got %d", expired)
	}

	sessRecs, err := app.FindAllRecords(collectionSessions)
	if err != nil {
		t.Fatalf("FindAllRecords(sessions): %v", err)
	}
	for _, rec := range sessRecs {
		switch rec.GetString("node_id") {
		case "vultr-london-canary-01":
			if rec.GetBool("active") {
				t.Fatalf("expected offline session persisted as active=false")
			}
			if got := rec.GetString("ended_at"); got != offlineSeen.Format(time.RFC3339) {
				t.Fatalf("expected ended_at=%s, got %q", offlineSeen.Format(time.RFC3339), got)
			}
		case "vultr-prod-gpu-01":
			if rec.GetString("agent_id") == turkiyeID && !rec.GetBool("active") {
				t.Fatalf("expected online node session to stay active=true")
			}
		}
	}
	offlineNode, err := app.FindFirstRecordByFilter(collectionNodes, "node_id = 'vultr-london-canary-01'")
	if err != nil {
		t.Fatalf("find offline node: %v", err)
	}
	if offlineNode.GetFloat("sessions_active") != 0 {
		t.Fatalf("expected offline node stored sessions_active=0, got %v", offlineNode.GetFloat("sessions_active"))
	}

	// Re-checking leaderboard after expiry: LastSeenAt must still be 6d ago (not now).
	lbAfter, err := buildLeaderboard(app, queryParams{Range: "all", Limit: 100, SortBy: "commands"}, now, false)
	if err != nil {
		t.Fatalf("buildLeaderboard after expire: %v", err)
	}
	for _, a := range lbAfter.Agents {
		if a.AgentID == icelandID {
			if a.Active {
				t.Fatalf("expected iceland agent inactive after expire")
			}
			if a.LastSeenAt != sixDaysAgo.Format(time.RFC3339) {
				t.Fatalf("expected iceland LastSeenAt to remain %s after expire, got %s", sixDaysAgo.Format(time.RFC3339), a.LastSeenAt)
			}
		}
	}
}
