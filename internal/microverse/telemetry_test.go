package microverse

import (
	"context"
	"encoding/json"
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
