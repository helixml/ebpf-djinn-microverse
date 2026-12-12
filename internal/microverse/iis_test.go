package microverse

import (
	"context"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestIISPortal(t *testing.T) {
	s := NewIISServer("HR-WEB02", NewMetrics())
	defer s.Close()
	for _, tc := range []struct {
		path         string
		status       int
		want, absent string
	}{
		{"/", 200, "HR-4928", "HR-4891"},
		{"/REQUESTS.aspx?status=Approved", 200, "HR-4891", "HR-4928"},
		{"/Requests.aspx?q=Leeds", 200, "Maya Collins", "Oliver Shah"},
		{"/Requests.aspx?q=%3Cscript%3E", 200, "No changes", "<script>"},
		{"/Request.aspx?id=4928", 200, "Maya Collins", "Oliver Shah"},
		{"/Reports.aspx", 200, "Payroll handover", ""},
		{"/Export.ashx?status=Approved", 200, "Nina Bell", "Maya Collins"},
		{"/Request.aspx?id=42", 404, "Server Error", ""},
		{"/web.config", 404, "Server Error", ""},
	} {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, httptest.NewRequest("GET", tc.path, nil))
		if w.Code != tc.status || w.Header().Get("Server") != "Microsoft-IIS/10.0" || !strings.Contains(w.Body.String(), tc.want) || tc.absent != "" && strings.Contains(w.Body.String(), tc.absent) {
			t.Errorf("%s: status %d expected %q without %q", tc.path, w.Code, tc.want, tc.absent)
		}
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/Requests.aspx", strings.NewReader("q="+strings.Repeat("a", 17000)))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	s.ServeHTTP(w, r)
	if w.Code != 400 {
		t.Fatalf("oversize request: %d", w.Code)
	}
}

func TestIISLeaderboard(t *testing.T) {
	m := NewMetrics()
	s := NewIISServer("HR-WEB02", m)
	defer s.Close()
	for _, remote := range []string{"127.0.0.1:1", "192.0.2.1:2", "192.0.2.1:3"} {
		r := httptest.NewRequest("GET", "/private-secret.aspx?q=private-secret", nil)
		r.RemoteAddr = remote
		r.Header.Set("X-Real-IP", "203.0.113.1")
		r.Header.Set("Cookie", "secret=private-secret")
		s.ServeHTTP(httptest.NewRecorder(), r)
	}
	if len(m.Snapshot().ActiveSessions) != 2 {
		t.Fatal("incorrect session grouping")
	}
	s.expire(time.Now().Add(time.Second))
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || strings.Contains(string(body), "private-secret") || r.URL.Path != "/api/djinn/ingest" {
			t.Error("unexpected upload")
		}
		var report TelemetryReport
		if json.Unmarshal(body, &report) != nil || report.Metrics.ToolActionTotals["iis"] != 3 || len(report.Metrics.RecentSessions) != 2 {
			t.Error("missing IIS telemetry")
		}
		for _, snap := range report.Metrics.RecentSessions {
			if snap.Source != "iis" || snap.RecentToolActions[0].Detail != "unknown-page" {
				t.Error("incorrect source or action")
			}
		}
		w.WriteHeader(200)
	}))
	defer target.Close()
	uploader := NewTelemetryUploader(target.URL, "", "test", "test", "HR-WEB02", "dev", time.Minute, m, nil)
	if err := uploader.UploadOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestIISWatchList(t *testing.T) {
	s := NewIISServer("HR-WEB02", NewMetrics())
	defer s.Close()
	const page = "/Request.aspx?id=4928"
	visit := func(cookie *http.Cookie, token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", page, nil)
		if token != "" {
			r = httptest.NewRequest("POST", page, strings.NewReader(url.Values{"__RequestVerificationToken": {token}}.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	first := visit(nil, "")
	cookie := first.Result().Cookies()[0]
	other := visit(nil, "").Result().Cookies()[0]
	if cookie.Value == other.Value {
		t.Fatal("browser sessions shared")
	}
	tok := regexp.MustCompile(`name="__RequestVerificationToken" value="([^"]+)"`).FindStringSubmatch(first.Body.String())
	if len(tok) != 2 {
		t.Fatal("missing token")
	}
	token := html.UnescapeString(tok[1])
	if visit(other, token).Code != 400 || visit(cookie, token).Code != 303 {
		t.Fatal("watch list token scope")
	}
	if !strings.Contains(visit(cookie, "").Body.String(), "Remove from watch list") || !strings.Contains(visit(other, "").Body.String(), "Add to watch list") {
		t.Fatal("watch list not isolated")
	}
}

func TestIISRecordCounts(t *testing.T) {
	s := NewIISServer("HR-WEB02", NewMetrics())
	defer s.Close()
	for _, tc := range []struct{ query, want string }{
		{"4928", "1 record"},  // singular hit
		{"zzzqx", "0 records"}, // no hits
		{"Leeds", "records"},  // several hits
	} {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, httptest.NewRequest("GET", "/Requests.aspx?q="+tc.query, nil))
		if !strings.Contains(w.Body.String(), tc.want) || strings.Contains(w.Body.String(), "1 records") {
			t.Errorf("q=%s: count line should contain %q and never \"1 records\"", tc.query, tc.want)
		}
	}
}

func TestHRArchive(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	payday := hrPayday(now.Year(), now.Month())
	entries, runs := hrRegister(now, payday)
	if len(runs) != 4 || runs[0].Count != 6 || payday.Day() != 18 {
		t.Fatalf("unexpected payroll calendar: %v %v", runs, payday)
	}
	ids := make(map[string]bool)
	for _, entry := range entries {
		if entry.Logged.After(entry.Pay) || ids[entry.ID] || entry.Logged.IsZero() {
			t.Fatalf("inconsistent request %s", entry.ID)
		}
		ids[entry.ID] = true
	}
}
