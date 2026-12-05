package microverse

import (
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestDockerAPISessionIdleSweep verifies that idle per-IP Docker API decoy
// sessions are ended (so one-shot :2375 scanners do not linger as
// permanently-active leaderboard sessions).
func TestDockerAPISessionIdleSweep(t *testing.T) {
	m := NewMetrics()
	d := NewDockerAPIServer("prod-gpu-01", m, log.New(&strings.Builder{}, "", 0), nil)

	c1 := d.client("203.0.113.10")
	if c1 == nil {
		t.Fatal("expected client for first request")
	}
	if got := m.Snapshot().SessionsActive; got != 1 {
		t.Fatalf("expected 1 active session, got %d", got)
	}

	// Simulate the IP going silent past the idle timeout.
	d.mu.Lock()
	c1.lastSeen = time.Now().UTC().Add(-dockerIdleSessionTimeout - time.Second)
	d.sweepIdleLocked(time.Now().UTC())
	d.mu.Unlock()

	snap := m.Snapshot()
	if got := snap.SessionsActive; got != 0 {
		t.Fatalf("expected 0 active sessions after idle sweep, got %d", got)
	}
	if len(snap.RecentSessions) != 1 || snap.RecentSessions[0].Source != "docker" {
		t.Fatalf("expected ended docker session in recent sessions, got %+v", snap.RecentSessions)
	}
	d.mu.Lock()
	if len(d.clients) != 0 {
		t.Fatalf("expected client table empty after sweep, got %d", len(d.clients))
	}
	d.mu.Unlock()

	// A returning IP starts a fresh session.
	_ = d.client("203.0.113.10")
	if got := m.Snapshot().SessionsActive; got != 1 {
		t.Fatalf("expected 1 active session after return, got %d", got)
	}
}

// TestDockerAPIRequestLogging verifies every Docker API request is logged
// (method + path + User-Agent), including /auth attempts.
func TestDockerAPIRequestLogging(t *testing.T) {
	m := NewMetrics()
	var logs strings.Builder
	logger := log.New(&logs, "", 0)
	d := NewDockerAPIServer("prod-gpu-01", m, logger, nil)

	srv := httptest.NewServer(d.Handler())
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/version", nil)
	req.Header.Set("User-Agent", "Docker-Client/27.3.1 (linux)")
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("GET /version: %v", err)
	}
	resp.Body.Close()

	resp, err = srv.Client().Post(srv.URL+"/auth", "application/json", strings.NewReader(`{"username":"ops","password":"wrong","serveraddress":"registry.helix.ml"}`))
	if err != nil {
		t.Fatalf("POST /auth: %v", err)
	}
	resp.Body.Close()

	joined := logs.String()
	for _, want := range []string{
		`[docker-api] request remote=127.0.0.1 GET /version ua="Docker-Client/27.3.1 (linux)"`,
		`[docker-api] request remote=127.0.0.1 POST /auth ua=`,
		`[docker-api] auth remote=127.0.0.1 user="ops" pass="wrong" server="registry.helix.ml" outcome=denied`,
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing log line %q in:\n%s", want, joined)
		}
	}
}
