package microverse

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestTelemetryUploaderTriggersOnSessionEnd(t *testing.T) {
	var mu sync.Mutex
	var reports []TelemetryReport
	var gotAuth string

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/djinn/ingest" {
			http.Error(w, "wrong path", http.StatusNotFound)
			return
		}
		var rep TelemetryReport
		if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		gotAuth = r.Header.Get("Authorization")
		reports = append(reports, rep)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer ts.Close()

	m := NewMetrics()
	u := NewTelemetryUploader(ts.URL, "secret-tok", "force-prod-gpu-01", "force-lab", "prod-gpu-01", "1.0.0", time.Hour, m, nil)
	m.SetOnSessionEnd(func(SessionSnapshot) {
		u.Trigger()
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		u.Start(ctx)
	}()

	// Wait for startup heartbeat.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(reports)
		mu.Unlock()
		if n >= 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Simulate a trapped session ending -> triggers immediate upload.
	st := m.StartSession("198.51.100.77:51234", "198.51.100.77", "root", "prod-gpu-01")
	st.RecordCommand()
	st.RecordHop("slurm-ctl-01", 1)
	st.RecordFileRead("prod-gpu-01", "/srv/inference/.env", "AKIAIOSFODNN7CANARY0")
	m.EndSession(st)

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(reports)
		mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	cancel()
	<-done

	mu.Lock()
	defer mu.Unlock()
	if gotAuth != "Bearer secret-tok" {
		t.Fatalf("unexpected auth header: %q", gotAuth)
	}
	if len(reports) < 2 {
		t.Fatalf("expected >= 2 telemetry reports (startup + session end), got %d", len(reports))
	}
	last := reports[len(reports)-1]
	if last.NodeID != "force-prod-gpu-01" || last.NodeLabel != "force-lab" {
		t.Fatalf("unexpected node metadata: %+v", last)
	}
	if last.Metrics.SessionsTotal != 1 || last.Metrics.MaxHopDepth != 1 || last.Metrics.CanaryFilesReadTotal != 1 {
		t.Fatalf("unexpected uploaded metrics: %+v", last.Metrics)
	}
}

func TestTelemetryUploaderDualEndpoints(t *testing.T) {
	type capture struct {
		auth  string
		paths []string
	}
	var mu sync.Mutex
	var lb, portal capture

	lbSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		lb.auth = r.Header.Get("Authorization")
		lb.paths = append(lb.paths, r.URL.Path)
		mu.Unlock()
		if r.URL.Path != "/api/djinn/ingest" {
			http.Error(w, "wrong path", http.StatusNotFound)
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer lbSrv.Close()

	portalSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		portal.auth = r.Header.Get("Authorization")
		portal.paths = append(portal.paths, r.URL.Path)
		mu.Unlock()
		_, _ = io.Copy(io.Discard, r.Body)
		http.Error(w, "boom", http.StatusInternalServerError) // portal is down
	}))
	defer portalSrv.Close()

	m := NewMetrics()
	st := m.StartSession("203.0.113.9:53422", "203.0.113.9", "root", "")
	_ = st
	u := NewTelemetryUploader(lbSrv.URL, "lb-tok", "node-x", "", "prod-gpu-01", "test", time.Hour, m, nil).
		WithPortal(portalSrv.URL+"/api/ptaas/defence/djinn/ingest", "cw-tok")

	// The leaderboard target succeeds even while the portal target 500s.
	if err := u.UploadOnce(context.Background()); err == nil {
		t.Fatal("expected the failing portal target to surface an error")
	}
	mu.Lock()
	lbPaths := append([]string(nil), lb.paths...)
	lbAuth := lb.auth
	portalPaths := append([]string(nil), portal.paths...)
	portalAuth := portal.auth
	mu.Unlock()
	if len(lbPaths) != 1 || lbPaths[0] != "/api/djinn/ingest" {
		t.Fatalf("leaderboard did not receive the report: %v", lbPaths)
	}
	if lbAuth != "Bearer lb-tok" {
		t.Fatalf("leaderboard auth = %q", lbAuth)
	}
	if len(portalPaths) != 1 || portalPaths[0] != "/api/ptaas/defence/djinn/ingest" {
		t.Fatalf("portal did not receive the report: %v", portalPaths)
	}
	if portalAuth != "Bearer cw-tok" {
		t.Fatalf("portal auth = %q", portalAuth)
	}

	// A dead leaderboard must not block the portal either.
	u.Endpoint = lbSrv.URL + "/wrong-path"
	if err := u.UploadOnce(context.Background()); err == nil {
		t.Fatal("expected the failing leaderboard target to surface an error")
	}
	mu.Lock()
	nPortal := len(portal.paths)
	mu.Unlock()
	if nPortal != 2 {
		t.Fatalf("portal uploads blocked by leaderboard failure: %d", nPortal)
	}

	// Portal-only mode (leaderboard off) still ships.
	u2 := NewTelemetryUploader("", "", "node-x", "", "prod-gpu-01", "test", time.Hour, m, nil).
		WithPortal(portalSrv.URL+"/api/ptaas/defence/djinn/ingest", "cw-tok")
	if !u2.active() {
		t.Fatal("portal-only uploader must be active")
	}
	if err := u2.UploadOnce(context.Background()); err == nil {
		t.Fatal("portal still failing, expected error")
	}
	mu.Lock()
	nPortal2 := len(portal.paths)
	mu.Unlock()
	if nPortal2 != 3 {
		t.Fatalf("portal-only upload missing: %d", nPortal2)
	}
}

func TestNormalizePortalIngestURL(t *testing.T) {
	cases := map[string]string{
		"":                        "",
		"https://cyber.helix.ml":  "https://cyber.helix.ml/api/ptaas/defence/djinn/ingest",
		"https://cyber.helix.ml/": "https://cyber.helix.ml/api/ptaas/defence/djinn/ingest",
		"cyber.helix.ml":          "https://cyber.helix.ml/api/ptaas/defence/djinn/ingest",
		"https://cyber.helix.ml/api/ptaas/defence/djinn/ingest": "https://cyber.helix.ml/api/ptaas/defence/djinn/ingest",
		"https://cyber.helix.ml/api/ptaas/canary-agent/djinn":   "https://cyber.helix.ml/api/ptaas/canary-agent/djinn",
	}
	for in, want := range cases {
		if got := normalizePortalIngestURL(in); got != want {
			t.Fatalf("normalizePortalIngestURL(%q) = %q, want %q", in, got, want)
		}
	}
}
