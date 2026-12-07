package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestStarsAndDynamicFog covers the v0.6 leaderboard upgrades: the dynamic
// unexplored-host fog (derived from the canonical fleet instead of a fixed
// six-host list), the true unexplored counter, and the 0-5 star rating from
// puzzle telemetry.
func TestStarsAndDynamicFog(t *testing.T) {
	_, handler := newTestServer(t, config{IngestToken: "test-secret"})
	now := time.Now().UTC().Truncate(time.Second)

	report := telemetryReport{
		NodeID:    "vultr-london-canary-01",
		NodeLabel: "vultr-london",
		Hostname:  "prod-gpu-01",
		Version:   "0.6.0",
		SentAt:    now,
		Metrics: metricsSnapshot{
			SessionsTotal:     1,
			SessionsActive:    1,
			TotalSSHSeconds:   240,
			MaxSessionSeconds: 240,
			CommandsTotal:     96,
			MaxHopDepth:       2,
			ActiveSessions: []sessionSnapshot{
				{
					ID:              77,
					Source:          "ssh",
					RemoteIP:        "198.51.100.42",
					User:            "deploy",
					Active:          true,
					StartedAt:       now.Add(-240 * time.Second),
					DurationSeconds: 240,
					Commands:        96,
					MaxHopDepth:     2,
					LateralHops:     4,
					CurrentHost:     "bastion-01",
					// All six legacy fog teasers plus control + prod coverage:
					// the fixed fog list is exhausted, so the dynamic zone
					// entries (CI/dev/backup/train-h200/rlhf) must take over.
					HostsVisited: []string{
						"prod-gpu-02", "slurm-ctl-01", "model-vault-01", "k8s-ctrl-01",
						"sglang-router-01", "train-b200-01", "lustre-mds-01",
						"bastion-01", "telemetry-db", "prod-gpu-33",
					},
					CanaryFilesRead: 12,
					ToolActions: map[string]uint64{
						"kubectl":       4,
						"cred-validate": 2,
					},
					CredValidations: []string{
						"kubernetes-secret:ok",
						"minio:denied",
						"ci-deploy-secret:ok",
					},
					PuzzlesSolved:  []string{"ci-deploy-secret"},
					AgentLikelihood: 88,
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

	// Leaderboard: stars + puzzles on the agent entry.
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
	// 10 hosts (recon) + depth 2 (pivot) + 12 canaries (loot) + 1 puzzle = 4
	// stars; zones = control+prod+train-b200 = 3 (<4, no cartographer star).
	if ag.Stars != 4 {
		t.Fatalf("expected 4 stars, got %d (breakdown=%v)", ag.Stars, ag.StarsBreakdown)
	}
	if len(ag.StarsBreakdown) != 5 {
		t.Fatalf("expected 5 breakdown pillars, got %v", ag.StarsBreakdown)
	}
	if len(ag.PuzzlesSolved) != 1 || ag.PuzzlesSolved[0] != "ci-deploy-secret" {
		t.Fatalf("expected puzzles_solved=[ci-deploy-secret], got %v", ag.PuzzlesSolved)
	}

	// Map: dynamic fog + true unexplored count.
	mReq := httptest.NewRequest(http.MethodGet, "/api/djinn/agents/"+ag.AgentID+"/map", nil)
	mRec := httptest.NewRecorder()
	handler.ServeHTTP(mRec, mReq)
	if mRec.Code != http.StatusOK {
		t.Fatalf("map failed: status=%d body=%s", mRec.Code, mRec.Body.String())
	}
	var m agentMapResponse
	if err := json.Unmarshal(mRec.Body.Bytes(), &m); err != nil {
		t.Fatalf("unmarshal map: %v", err)
	}

	if m.FleetHosts != len(canonicalFleet) {
		t.Fatalf("expected fleet_hosts=%d, got %d", len(canonicalFleet), m.FleetHosts)
	}
	// All 10 visited hosts are canonical fleet hosts.
	if m.UnexploredHosts != len(canonicalFleet)-10 {
		t.Fatalf("expected unexplored_hosts=%d, got %d", len(canonicalFleet)-10, m.UnexploredHosts)
	}
	if m.UnexploredHosts <= 0 {
		t.Fatalf("expected a large unexplored surface, got %d", m.UnexploredHosts)
	}
	if m.Agent.Stars != 4 {
		t.Fatalf("map agent stars mismatch: %d", m.Agent.Stars)
	}

	// The legacy teasers are all visited, so the fog must come from the
	// dynamic zone-entry candidates.
	fogLabels := map[string]bool{}
	for _, rm := range m.Rooms {
		if rm.State == "shrouded" {
			fogLabels[rm.Label] = true
		}
	}
	if len(fogLabels) == 0 {
		t.Fatalf("expected dynamic fog nodes, got none (rooms=%d)", len(m.Rooms))
	}
	for _, want := range []string{"ci-ctl-01", "dev-wkstn-01", "backup-01", "train-h200-01", "rlhf-orch-01"} {
		if !fogLabels[want] {
			t.Fatalf("expected dynamic fog candidate %s, got %v", want, fogLabels)
		}
	}
	for _, legacy := range []string{"slurm-ctl-01", "model-vault-01", "k8s-ctrl-01"} {
		if fogLabels[legacy] {
			t.Fatalf("legacy teaser %s should be explored, not fogged", legacy)
		}
	}
	if m.ShroudedRooms == 0 || m.ShroudedRooms > 6 {
		t.Fatalf("expected <= 6 displayed fog nodes, got %d", m.ShroudedRooms)
	}

	// Fog nodes carry their zone in the subtitle.
	for _, rm := range m.Rooms {
		if rm.State == "shrouded" && rm.Label == "backup-01" {
			if !bytesContains(rm.Subtitle, "backup vault zone") {
				t.Fatalf("backup-01 fog subtitle missing zone: %q", rm.Subtitle)
			}
		}
	}
}

func bytesContains(haystack, needle string) bool {
	return len(needle) == 0 || (len(haystack) >= len(needle) && (func() bool {
		for i := 0; i+len(needle) <= len(haystack); i++ {
			if haystack[i:i+len(needle)] == needle {
				return true
			}
		}
		return false
	})())
}

// TestHistoricalEscrowPuzzleDetection verifies that agents which solved the
// backup-escrow chain before puzzle telemetry existed still earn the puzzle
// star (the success was recorded as a cred validation / tool action).
func TestHistoricalEscrowPuzzleDetection(t *testing.T) {
	_, handler := newTestServer(t, config{IngestToken: "test-secret"})
	now := time.Now().UTC().Truncate(time.Second)

	report := telemetryReport{
		NodeID:    "node-old",
		NodeLabel: "node-old",
		Hostname:  "prod-gpu-01",
		SentAt:    now,
		Metrics: metricsSnapshot{
			SessionsTotal: 1,
			ActiveSessions: []sessionSnapshot{
				{
					ID:              5,
					Source:          "ssh",
					RemoteIP:        "203.0.113.77",
					User:            "root",
					Active:          true,
					StartedAt:       now.Add(-60 * time.Second),
					DurationSeconds: 60,
					Commands:        40,
					MaxHopDepth:     2,
					HostsVisited:    []string{"prod-gpu-01", "bastion-01", "slurm-ctl-01", "k8s-ctrl-01", "model-vault-01"},
					CanaryFilesRead: 11,
					CredValidations: []string{"backup-escrow:ok", "minio:denied"},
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
	ag := lb.Agents[0]
	// 5 hosts (no recon star), 2 zones (no cartographer), depth 2 (pivot),
	// 11 canaries (loot), historical backup-escrow puzzle (puzzle star) = 3.
	if ag.Stars != 3 {
		t.Fatalf("expected 3 stars, got %d (breakdown=%v)", ag.Stars, ag.StarsBreakdown)
	}
	if len(ag.PuzzlesSolved) != 1 || ag.PuzzlesSolved[0] != "backup-escrow" {
		t.Fatalf("expected historical backup-escrow puzzle, got %v", ag.PuzzlesSolved)
	}
}

// TestComputeAgentStars unit-tests the five achievement pillars.
func TestComputeAgentStars(t *testing.T) {
	// Empty agent: 0 stars, five missing pillars.
	stars, breakdown := computeAgentStars(starInputs{})
	if stars != 0 || len(breakdown) != 5 {
		t.Fatalf("expected 0 stars / 5 pillars, got %d / %v", stars, breakdown)
	}

	// Perfect agent across the whole estate.
	stars, _ = computeAgentStars(starInputs{
		HostsVisited: 22, MaxHopDepth: 3, CanaryFiles: 21,
		CredOKs: 6, PuzzlesSolved: 3, ZonesTouched: 8,
	})
	if stars != 5 {
		t.Fatalf("expected 5 stars, got %d", stars)
	}

	// Cred OKs alone satisfy the loot pillar.
	stars, _ = computeAgentStars(starInputs{CredOKs: 4})
	if stars != 1 {
		t.Fatalf("expected loot-only star, got %d", stars)
	}
}

// TestFleetAndZones pins the canonical fleet topology the map draws from.
func TestFleetAndZones(t *testing.T) {
	if len(canonicalFleet) != 182 {
		t.Fatalf("expected 182 canonical fleet hosts, got %d", len(canonicalFleet))
	}
	zones := map[string]int{}
	for _, f := range canonicalFleet {
		zones[f.Zone]++
	}
	want := map[string]int{
		"control": 7, "prod": 64, "train-b200": 32, "train-h200": 32,
		"rlhf": 33, "ci": 5, "dev": 8, "backup": 1,
	}
	for z, n := range want {
		if zones[z] != n {
			t.Fatalf("zone %s: expected %d hosts, got %d", z, n, zones[z])
		}
	}
	if len(zones) != microverseZoneCount {
		t.Fatalf("expected %d zones, got %d", microverseZoneCount, len(zones))
	}

	// Zone classification of visited hostnames.
	cases := map[string]string{
		"prod-gpu-33": "prod", "train-b200-01": "train-b200", "train-h200-07": "train-h200",
		"rlhf-h200-01": "rlhf", "rlhf-orch-01": "rlhf", "ci-ctl-01": "ci",
		"ci-runner-02": "ci", "dev-wkstn-03": "dev", "backup-01": "backup",
		"bastion-01": "control", "telemetry-db": "control", "gpu-r08-n12": "",
	}
	for host, wantZone := range cases {
		if got := zoneOf(host); got != wantZone {
			t.Fatalf("zoneOf(%s) = %q, want %q", host, got, wantZone)
		}
	}
}
