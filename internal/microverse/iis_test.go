package microverse

import (
	"context"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Golden reference date for data-dependent tests: the register is a pure
// function of the payroll calendar, so this snapshot never changes.
const hrGoldenDay = "2026-12-12"

func hrTestClock(day string) func() time.Time {
	now, _ := time.Parse("2006-01-02 15:04", day+" 12:00")
	return func() time.Time { return now }
}

func hrTestServer(day string) *IISServer {
	s := NewIISServer("HR-WEB02", NewMetrics())
	s.nowFn = hrTestClock(day)
	return s
}

func TestIISPortal(t *testing.T) {
	s := hrTestServer(hrGoldenDay)
	defer s.Close()
	for _, tc := range []struct {
		path         string
		status       int
		want, absent string
	}{
		{"/", 200, "HR-9558", "HR-9540"},
		{"/REQUESTS.aspx?status=Approved", 200, "HR-9544", "HR-9558"},
		{"/Requests.aspx?q=Leeds", 200, "Sara Khan", "Nadia Rossi"},
		{"/Requests.aspx?q=%3Cscript%3E", 200, "No changes", "<script>"},
		{"/Requests.aspx?month=2026-11", 200, "HR-9515", "HR-9558"},
		{"/Requests.aspx?status=Paid&month=2026-11", 200, "Tomasz Kowalski", "Freya Dawson"},
		{"/Request.aspx?id=9557", 200, "Tara Hughes", "Freya Dawson"},
		{"/Request.aspx?id=9515", 200, "Paid in November 2026 payroll", ""},
		{"/Request.aspx?id=9539", 200, "Change rejected", ""},
		{"/Request.aspx?id=9497", 200, "Change withdrawn", ""},
		{"/Request.aspx?id=9502", 200, "Reimburse ACCA membership, GBP 164", ""},
		{"/Reports.aspx", 200, "Payroll handover", ""},
		{"/Reports.aspx", 200, "Changes paid", ""},
		{"/Reports.aspx", 200, "Withdrawn this period", ""},
		{"/Export.ashx?status=Approved", 200, "HR-9544", "HR-9558"},
		{"/Export.ashx?month=2026-11", 200, "Tomasz Kowalski", "Freya Dawson"},
		{"/Request.aspx?id=42", 404, "Return to the overview", ""},
		{"/web.config", 404, "File or directory not found.", ""},
	} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("GET", tc.path, nil)
		s.ServeHTTP(w, req)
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
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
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
	s := hrTestServer(hrGoldenDay)
	defer s.Close()
	const page = "/Request.aspx?id=9557"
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
	// A watched record keeps its reference, dates and history across visits.
	again := visit(cookie, "")
	for _, want := range []string{"HR-9557", "Tara Hughes", "10 Dec 2026", "18 Dec 2026"} {
		if !strings.Contains(again.Body.String(), want) {
			t.Fatalf("detail page lost %q", want)
		}
	}
}

func TestIISRecordCounts(t *testing.T) {
	s := hrTestServer(hrGoldenDay)
	defer s.Close()
	for _, tc := range []struct{ query, want string }{
		{"9541", "Showing 1&ndash;1 of 1 record"}, // singular hit
		{"zzzqx", "0 records"},                    // no hits
		{"Leeds", "Showing 1&ndash;18 of 18 records"},
		{"Operations", "Showing 1&ndash;12 of 12 records"},
	} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/Requests.aspx?q="+tc.query, nil)
		s.ServeHTTP(w, req)
		if !strings.Contains(w.Body.String(), "<p>"+tc.want+"</p>") {
			t.Errorf("q=%s: count line should say %q", tc.query, tc.want)
		}
	}
}

func TestIISPagination(t *testing.T) {
	s := hrTestServer(hrGoldenDay)
	defer s.Close()
	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("GET", path, nil)
		s.ServeHTTP(w, req)
		return w
	}
	rows := func(body string) int {
		return strings.Count(body, `<tr><td><a href="/Request.aspx?id=`)
	}
	for _, tc := range []struct {
		path       string
		want       string
		rows       int
		prev, next bool
	}{
		{"/Requests.aspx", "Showing 1&ndash;20 of 65 records", 20, false, true},
		{"/Requests.aspx?page=2", "Showing 21&ndash;40 of 65 records", 20, true, true},
		{"/Requests.aspx?page=4", "Showing 61&ndash;65 of 65 records", 5, true, false},
		{"/Requests.aspx?page=99", "Showing 61&ndash;65 of 65 records", 5, true, false},
		{"/Requests.aspx?page=2&q=Leeds", "Showing 1&ndash;18 of 18 records", 18, false, false},
		{"/Requests.aspx?month=2026-11", "Showing 1&ndash;7 of 7 records", 7, false, false},
	} {
		w := get(tc.path)
		body := w.Body.String()
		if w.Code != 200 || !strings.Contains(body, "<p>"+tc.want+"</p>") || rows(body) != tc.rows {
			t.Errorf("%s: status %d want %q rows %d", tc.path, w.Code, tc.want, rows(body))
		}
		if strings.Contains(body, `rel="prev"`) != tc.prev || strings.Contains(body, `rel="next"`) != tc.next {
			t.Errorf("%s: pager links wrong (prev %v next %v)", tc.path, tc.prev, tc.next)
		}
	}
	for _, bad := range []string{"page=abc", "page=0", "page=-1", "page=1.5"} {
		if w := get("/Requests.aspx?" + bad); w.Code != 400 {
			t.Errorf("%s: expected 400, got %d", bad, w.Code)
		}
	}
	// The export always covers the complete filtered set, never a page.
	w := get("/Export.ashx?q=Leeds&page=3")
	if w.Code != 200 || strings.Count(w.Body.String(), "\r\n") != 19 { // header + 18 rows
		t.Errorf("filtered export should hold all 18 rows regardless of page, got %d lines", strings.Count(w.Body.String(), "\r\n"))
	}
	// A watched case from beyond page one still appears on the dashboard.
	first := get("/Request.aspx?id=9187")
	tok := regexp.MustCompile(`name="__RequestVerificationToken" value="([^"]+)"`).FindStringSubmatch(first.Body.String())
	if len(tok) != 2 {
		t.Fatal("missing token")
	}
	post := httptest.NewRequest("POST", "/Request.aspx?id=9187", strings.NewReader(url.Values{"__RequestVerificationToken": {html.UnescapeString(tok[1])}}.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if c := first.Result().Cookies(); len(c) > 0 {
		post.AddCookie(c[0])
	} else {
		t.Fatal("no session cookie")
	}
	w2 := httptest.NewRecorder()
	s.ServeHTTP(w2, post)
	if w2.Code != 303 {
		t.Fatalf("watch POST: %d", w2.Code)
	}
	homeReq := httptest.NewRequest("GET", "/", nil)
	homeReq.AddCookie(first.Result().Cookies()[0])
	home := httptest.NewRecorder()
	s.ServeHTTP(home, homeReq)
	if !strings.Contains(home.Body.String(), "My watch list") || !strings.Contains(home.Body.String(), "HR-9187") {
		t.Error("watched page-3 case missing from dashboard watch list")
	}
}

// hrStatusRank orders the workflow so tests can assert forward-only movement.
func hrStatusRank(status string) int {
	switch status {
	case "Pending review":
		return 0
	case "Awaiting manager":
		return 1
	case "Withdrawn", "Rejected":
		return 2
	case "Approved":
		return 3
	default: // Paid
		return 4
	}
}

// The same server, visited on different days: cases keep their identity,
// statuses only move forward, and the register rolls over at payday.
func TestIISTimeTravelHTTP(t *testing.T) {
	clock := hrTestClock("2026-12-12")
	s := NewIISServer("HR-WEB02", NewMetrics())
	s.nowFn = clock
	defer s.Close()
	get := func(path string) string {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("GET", path, nil)
		s.ServeHTTP(w, req)
		return w.Body.String()
	}
	day1 := get("/Request.aspx?id=9556")
	for _, want := range []string{"HR-9556", "William Grant", "Awaiting manager", "07 Dec 2026"} {
		if !strings.Contains(day1, want) {
			t.Fatalf("Dec 12 detail lost %q", want)
		}
	}
	s.nowFn = hrTestClock("2026-12-16")
	day2 := get("/Request.aspx?id=9556")
	for _, want := range []string{"HR-9556", "07 Dec 2026", "18 Dec 2026"} {
		if !strings.Contains(day2, want) {
			t.Fatalf("Dec 16 detail lost %q", want)
		}
	}
	if strings.Contains(day2, "Pending review") || strings.Contains(day2, "Awaiting manager") {
		t.Fatal("status did not advance between visits")
	}
	s.nowFn = hrTestClock("2026-12-19")
	after := get("/Request.aspx?id=9556")
	if !strings.Contains(after, "Paid in December 2026 payroll") {
		t.Fatalf("case not paid after rollover:\n%s", after[:400])
	}
	reports := get("/Reports.aspx")
	if !strings.Contains(reports, "Changes paid") || !strings.Contains(reports, "January 2027") {
		t.Fatal("reports did not roll over to January 2027")
	}
}

// Odd but harmless query values never turn into server errors; malformed
// ones get a plain 400, the way a real ASP.NET app responds.
func TestIISQueryRobustness(t *testing.T) {
	s := hrTestServer(hrGoldenDay)
	defer s.Close()
	for _, tc := range []struct {
		path  string
		code  int
		empty bool
		want  string
	}{
		{"/Requests.aspx?month=2026-13", 200, true, ""},
		{"/Requests.aspx?month=9999-99", 200, true, ""},
		{"/Requests.aspx?month=banana", 400, false, ""},
		{"/Requests.aspx?month=2026-1", 400, false, ""},
		{"/Requests.aspx?status=Bogus", 200, true, ""},
		{"/Requests.aspx?q=%20%20", 200, false, "65 records"},                       // whitespace-only query is no filter
		{"/Requests.aspx?page=2147483647", 200, false, "61&ndash;65 of 65 records"}, // clamps to last page
		{"/Requests.aspx?page=99999999999999999999", 400, false, ""},
		{"/Requests.aspx?month=2026-11&page=abc", 400, false, ""},
		{"/Requests.aspx?q=" + strings.Repeat("a", 81), 400, false, ""},
		{"/Export.ashx?q=" + strings.Repeat("a", 81), 400, false, ""},
	} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("GET", tc.path, nil)
		s.ServeHTTP(w, req)
		if w.Code != tc.code {
			t.Errorf("%s: expected %d, got %d", tc.path, tc.code, w.Code)
		}
		if tc.empty && w.Code == 200 && !strings.Contains(w.Body.String(), "0 records") {
			t.Errorf("%s: expected empty result set", tc.path)
		}
		if tc.want != "" && w.Code == 200 && !strings.Contains(w.Body.String(), tc.want) {
			t.Errorf("%s: expected %q in body", tc.path, tc.want)
		}
	}
}

// Every day for a year: nothing already shown ever mutates or disappears
// except via retention, statuses only move forward, and new cases only
// appear with fresh received dates.
func TestHRYearLongContinuity(t *testing.T) {
	start, _ := time.Parse("2006-01-02", "2026-06-01")
	type snapshot map[string]hrEntry
	take := func(day time.Time) snapshot {
		entries, _ := hrRegister(day, hrCurrentPayday(day))
		snap := make(snapshot, len(entries))
		for _, e := range entries {
			snap[e.ID] = e
		}
		return snap
	}
	previous := take(start)
	for day := start.AddDate(0, 0, 1); day.Before(start.AddDate(1, 0, 0)); day = day.AddDate(0, 0, 1) {
		current := take(day)
		for id, e := range previous {
			n, ok := current[id]
			if !ok {
				// Only retention can drop a case: its pay period must be
				// older than the six closed periods now visible.
				oldest := hrCurrentPayday(day)
				for i := 0; i < hrClosedPeriods; i++ {
					oldest = hrPayday(oldest.Year(), oldest.Month()-1)
				}
				if !e.Pay.Before(oldest) {
					t.Fatalf("%s: HR-%s vanished outside retention (pay %s, oldest visible %s)", day.Format("2006-01-02"), id, e.Pay, oldest)
				}
				continue
			}
			if n.Logged != e.Logged || n.Pay != e.Pay || n.Name != e.Name || n.ChangeDetail != e.ChangeDetail {
				t.Fatalf("%s: HR-%s mutated after being shown", day.Format("2006-01-02"), id)
			}
			if hrStatusRank(n.Status) < hrStatusRank(e.Status) {
				t.Fatalf("%s: HR-%s moved backwards %s -> %s", day.Format("2006-01-02"), id, e.Status, n.Status)
			}
		}
		for id, e := range current {
			if _, ok := previous[id]; !ok && !e.Logged.After(day.AddDate(0, 0, -1)) {
				t.Fatalf("%s: HR-%s appeared with stale received date %s", day.Format("2006-01-02"), id, e.Logged)
			}
		}
		previous = current
	}
}

// The watch list has a page of its own, reachable from the navigation.
func TestIISWatchlistPage(t *testing.T) {
	s := hrTestServer(hrGoldenDay)
	defer s.Close()
	w := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/Watchlist.aspx", nil)
	s.ServeHTTP(w, req)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Your watch list is empty") || !strings.Contains(w.Body.String(), `href="/Watchlist.aspx"`) {
		t.Fatalf("empty watch list page: %d", w.Code)
	}
	watch := func(id string, cookie *http.Cookie) {
		first := httptest.NewRequest("GET", "/Request.aspx?id="+id, nil)
		first.AddCookie(cookie)
		wg := httptest.NewRecorder()
		s.ServeHTTP(wg, first)
		tok := regexp.MustCompile(`name="__RequestVerificationToken" value="([^"]+)"`).FindStringSubmatch(wg.Body.String())
		post := httptest.NewRequest("POST", "/Request.aspx?id="+id, strings.NewReader(url.Values{"__RequestVerificationToken": {html.UnescapeString(tok[1])}}.Encode()))
		post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		post.AddCookie(cookie)
		w2 := httptest.NewRecorder()
		s.ServeHTTP(w2, post)
		if w2.Code != 303 {
			t.Fatalf("watch POST %s: %d", id, w2.Code)
		}
	}
	g := httptest.NewRequest("GET", "/Request.aspx?id=9544", nil)
	wg := httptest.NewRecorder()
	s.ServeHTTP(wg, g)
	cookie := wg.Result().Cookies()[0]
	watch("9544", cookie)
	watch("9557", cookie)
	list := httptest.NewRequest("GET", "/Watchlist.aspx", nil)
	list.AddCookie(cookie)
	wl := httptest.NewRecorder()
	s.ServeHTTP(wl, list)
	body := wl.Body.String()
	if !strings.Contains(body, "2 records on your watch list") || !strings.Contains(body, "HR-9544") || !strings.Contains(body, "HR-9557") {
		t.Fatalf("watch list page missing watched records")
	}
	if strings.Contains(body, "HR-9560") {
		t.Fatal("unwatched record leaked onto watch list page")
	}
}

// A person's line manager never changes between their own requests, and
// every department has more than one manager across its people.
func TestHRManagerConsistency(t *testing.T) {
	now := hrTestClock(hrGoldenDay)()
	entries, _ := hrRegister(now, hrCurrentPayday(now))
	managers := map[string]string{}
	teamManagers := map[string]map[string]bool{}
	for _, e := range entries {
		if m, ok := managers[e.Name]; ok && m != e.Manager {
			t.Fatalf("%s's line manager changed: %s -> %s", e.Name, m, e.Manager)
		}
		managers[e.Name] = e.Manager
		if teamManagers[e.Team] == nil {
			teamManagers[e.Team] = map[string]bool{}
		}
		teamManagers[e.Team][e.Manager] = true
	}
	for team, ms := range teamManagers {
		if len(ms) < 2 {
			t.Errorf("%s has a single manager across all its people", team)
		}
	}
}

func TestHRArchive(t *testing.T) {
	now := hrTestClock(hrGoldenDay)()
	payday := hrCurrentPayday(now)
	if payday.Format("2006-01-02") != "2026-12-18" {
		t.Fatalf("December 2026 payday: %s", payday)
	}
	entries, runs := hrRegister(now, payday)
	if len(runs) != 6 {
		t.Fatalf("expected six closed periods, got %d", len(runs))
	}
	want := []hrRun{
		{"November 2026", "2026-11", 6, 1, 0},
		{"October 2026", "2026-10", 9, 0, 1},
		{"September 2026", "2026-09", 9, 0, 0},
		{"August 2026", "2026-08", 9, 0, 0},
		{"July 2026", "2026-07", 8, 0, 1},
		{"June 2026", "2026-06", 9, 2, 0},
	}
	if !reflect.DeepEqual(runs, want) {
		t.Fatalf("golden closed periods changed: %+v", runs)
	}
	pending, waiting, approved, crossMonth, paid := 0, 0, 0, 0, 0
	withdrawnOpen, withdrawnClosed, rejectedOpen, rejectedClosed := 0, 0, 0, 0
	ids := make(map[string]bool)
	previous := time.Time{}
	for _, e := range entries {
		if ids[e.ID] {
			t.Fatalf("duplicate reference %s", e.ID)
		}
		ids[e.ID] = true
		if e.Logged.After(e.Pay) {
			t.Fatalf("request %s logged after pay date", e.ID)
		}
		if !previous.IsZero() && e.Logged.After(previous) {
			t.Fatalf("register not newest-first at %s", e.ID)
		}
		previous = e.Logged
		if e.Pay.Equal(payday) {
			switch e.Status {
			case "Pending review":
				pending++
			case "Awaiting manager":
				waiting++
			case "Approved":
				approved++
			case "Withdrawn":
				withdrawnOpen++
			case "Rejected":
				rejectedOpen++
			default:
				t.Fatalf("unknown open status %q", e.Status)
			}
			if e.Logged.Month() != now.Month() {
				crossMonth++
			}
		} else if e.Status != "Paid" && e.Status != "Withdrawn" && e.Status != "Rejected" || !e.Pay.Before(payday) || e.Logged.After(now) || !hrIsBusinessDay(e.Logged) {
			t.Fatalf("closed request %s not settled: %s %s %s", e.ID, e.Status, e.Logged, e.Pay)
		} else if e.Status == "Paid" {
			paid++
		} else if e.Status == "Rejected" {
			rejectedClosed++
		} else {
			withdrawnClosed++
		}
	}
	if pending != 1 || waiting != 3 || approved != 5 || crossMonth != 7 || len(entries) != 65 || paid != 50 || withdrawnClosed != 3 || rejectedClosed != 2 || withdrawnOpen != 0 || rejectedOpen != 1 {
		t.Fatalf("golden December mix changed: pending=%d waiting=%d approved=%d withdrawnOpen=%d crossMonth=%d paid=%d withdrawnClosed=%d total=%d", pending, waiting, approved, withdrawnOpen, crossMonth, paid, withdrawnClosed, len(entries))
	}
}

// The same pay period must always produce the same register.
func TestHRDeterminism(t *testing.T) {
	now := hrTestClock(hrGoldenDay)()
	payday := hrCurrentPayday(now)
	a, _ := hrRegister(now, payday)
	b, _ := hrRegister(now.Add(3*time.Hour), payday)
	if len(a) != len(b) {
		t.Fatalf("register length drift: %d vs %d", len(a), len(b))
	}
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("entry %d differs between identical clocks: %+v vs %+v", i, a[i], b[i])
		}
	}
}

// A case keeps its reference, dates and pay period across days; only its
// status may move forward. New cases only ever appear at the front.
func TestHRMultiDayContinuity(t *testing.T) {
	type snapshot map[string]hrEntry
	take := func(day string) snapshot {
		now := hrTestClock(day)()
		entries, _ := hrRegister(now, hrCurrentPayday(now))
		snap := make(snapshot, len(entries))
		for _, e := range entries {
			snap[e.ID] = e
		}
		return snap
	}
	days := []string{"2026-12-10", "2026-12-11", "2026-12-12", "2026-12-13", "2026-12-16"}
	for i := 1; i < len(days); i++ {
		older, newer := take(days[i-1]), take(days[i])
		for id, e := range older {
			n, ok := newer[id]
			if !ok {
				t.Fatalf("%s: request %s disappeared on %s", days[i], id, days[i])
			}
			if n.Logged != e.Logged || n.Pay != e.Pay || n.Name != e.Name {
				t.Fatalf("%s: request %s mutated: logged %v->%v pay %v->%v", days[i], id, e.Logged, n.Logged, e.Pay, n.Pay)
			}
			if hrStatusRank(n.Status) < hrStatusRank(e.Status) {
				t.Fatalf("%s: request %s moved backwards: %s -> %s", days[i], id, e.Status, n.Status)
			}
		}
		for id := range newer {
			if _, ok := older[id]; !ok {
				// A case first seen today must have been logged since the
				// previous visit, never before it.
				if e := newer[id]; !e.Logged.After(hrTestClock(days[i-1])()) {
					t.Fatalf("%s: request %s appeared with an old received date %s", days[i], id, e.Logged)
				}
			}
		}
	}
}

// At pay-period rollover the closing period settles unchanged and the new
// period opens; the archive always shows the six periods before the current
// one, whatever the calendar says.
func TestHRRollover(t *testing.T) {
	settled := func(day string) map[string]hrEntry {
		now := hrTestClock(day)()
		entries, _ := hrRegister(now, hrCurrentPayday(now))
		out := make(map[string]hrEntry, len(entries))
		for _, e := range entries {
			out[e.ID] = e
		}
		return out
	}
	before, after := settled("2026-12-18"), settled("2026-12-19")
	closed := 0
	for id, e := range after {
		b, ok := before[id]
		if !ok {
			// New-period requests appear only after the rollover payday.
			if !e.Logged.After(time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)) {
				t.Fatalf("request %s appeared at rollover with received date %s", id, e.Logged)
			}
			continue
		}
		if b.Logged != e.Logged || b.Pay != e.Pay {
			t.Fatalf("request %s mutated at rollover", id)
		}
	}
	for id, e := range before {
		n, ok := after[id]
		if !ok {
			// Only the period that slid out of the six-period retention
			// window may disappear.
			if e.Pay.Format("2006-01") != "2026-06" {
				t.Fatalf("request %s vanished at rollover", id)
			}
			continue
		}
		if e.Pay.Month() == time.December && e.Pay.Year() == 2026 {
			closed++
			want := "Paid"
			if e.Status == "Withdrawn" || e.Status == "Rejected" {
				want = e.Status
			}
			if n.Status != want {
				t.Fatalf("December request %s settled as %s, want %s", id, n.Status, want)
			}
		}
	}
	if closed != 10 {
		t.Fatalf("December 2026 settled %d requests, expected 10", closed)
	}
	now := hrTestClock("2026-12-19")()
	_, runs := hrRegister(now, hrCurrentPayday(now))
	if runs[0].Date != "2026-12" || runs[0].Count != 9 || runs[0].Withdrawn != 0 || runs[0].Rejected != 1 || len(runs) != 6 {
		t.Fatalf("closed periods after rollover: %+v", runs)
	}
	for _, day := range []string{"2027-01-26", "2027-04-25", "2027-06-10", "2027-10-31", "2027-12-20", "2028-02-29", "2029-07-04"} {
		now := hrTestClock(day)()
		payday := hrCurrentPayday(now)
		entries, runs := hrRegister(now, payday)
		if len(runs) != 6 {
			t.Fatalf("%s: %d closed periods", day, len(runs))
		}
		if want := hrPayday(payday.Year(), payday.Month()-1).Format("2006-01"); runs[0].Date != want {
			t.Fatalf("%s: newest closed period %s, want %s", day, runs[0].Date, want)
		}
		seen := map[string]bool{}
		for _, e := range entries {
			if seen[e.ID] {
				t.Fatalf("%s: duplicate reference %s", day, e.ID)
			}
			seen[e.ID] = true
			if e.Logged.After(now) {
				t.Fatalf("%s: request %s logged in the future", day, e.ID)
			}
			if !e.Pay.Equal(payday) && e.Status != "Paid" && e.Status != "Withdrawn" && e.Status != "Rejected" {
				t.Fatalf("%s: unsettled request %s in a closed period", day, e.ID)
			}
		}
	}
}

// The same change for the same person never repeats inside three consecutive
// pay periods, so the register reads like independent cases, not a template.
func TestHRChangeCooldown(t *testing.T) {
	for _, day := range []string{hrGoldenDay, "2027-03-14", "2027-11-02"} {
		now := hrTestClock(day)()
		payday := hrCurrentPayday(now)
		entries, _ := hrRegister(now, payday)
		periods := map[string]int{}
		order := []string{}
		for _, e := range entries {
			key := e.Pay.Format("2006-01")
			if _, ok := periods[key]; !ok {
				periods[key] = len(order)
				order = append(order, key)
			}
		}
		lastSeen := map[string]int{}
		for _, key := range order {
			for _, e := range entries {
				if e.Pay.Format("2006-01") != key {
					continue
				}
				id := e.Name + "/" + e.Change + "/" + e.ChangeDetail
				if prev, ok := lastSeen[id]; ok && periods[key]-prev < 3 {
					t.Fatalf("%s: %s repeats %d periods apart", day, id, periods[key]-prev)
				}
				lastSeen[id] = periods[key]
			}
		}
	}
}

// Export filenames reflect the filter, and withdrawn rows carry no pay date.
func TestIISExportDetails(t *testing.T) {
	s := hrTestServer(hrGoldenDay)
	defer s.Close()
	for _, tc := range []struct{ path, disposition string }{
		{"/Export.ashx", `attachment; filename="StaffChanges-2026-12-12.csv"`},
		{"/Export.ashx?month=2026-12", `attachment; filename="StaffChanges-2026-12.csv"`},
		{"/Export.ashx?month=2026-12&status=Approved", `attachment; filename="StaffChanges-2026-12-Approved.csv"`},
		{"/Export.ashx?month=2026-11&status=Awaiting+manager", `attachment; filename="StaffChanges-2026-11-Awaiting-manager.csv"`},
		{"/Export.ashx?status=Withdrawn", `attachment; filename="StaffChanges-2026-12-12-Withdrawn.csv"`},
		{"/Export.ashx?q=9544", `attachment; filename="StaffChanges-2026-12-12-9544.csv"`},
		{"/Export.ashx?q=%3Cscript%3Ex", `attachment; filename="StaffChanges-2026-12-12-script-x.csv"`},
		{"/Export.ashx?q=Leeds%20Operations", `attachment; filename="StaffChanges-2026-12-12-Leeds-Operations.csv"`},
	} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("GET", tc.path, nil)
		s.ServeHTTP(w, req)
		if got := w.Header().Get("Content-Disposition"); got != tc.disposition {
			t.Errorf("%s: disposition %q, want %q", tc.path, got, tc.disposition)
		}
	}
	w := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/Export.ashx?status=Withdrawn", nil)
	s.ServeHTTP(w, req)
	body := w.Body.String()
	if n := strings.Count(body, ",\r\n"); n != 3 { // three withdrawn rows end with an empty pay date
		t.Errorf("withdrawn export should end %d rows with an empty pay date, got %d", 3, n)
	}
	if !strings.Contains(body, "Withdrawn") {
		t.Error("withdrawn export should contain withdrawn statuses")
	}
}

// The staff directory page and CSV export list everyone on the register,
// and every register row agrees with the directory on the person's fixed
// attributes, across all periods.
func TestIISDirectory(t *testing.T) {
	s := hrTestServer(hrGoldenDay)
	defer s.Close()
	w := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/Directory.aspx", nil)
	s.ServeHTTP(w, req)
	body := w.Body.String()
	if w.Code != 200 || !strings.Contains(body, `href="/Directory.aspx"`) || !strings.Contains(body, "people on the register") {
		t.Fatalf("directory page: %d", w.Code)
	}
	if !strings.Contains(body, "Leila Atkins") || !strings.Contains(body, "Brendan Nkemelu") || !strings.Contains(body, "06511") {
		t.Fatal("directory page missing a known person")
	}
	w2 := httptest.NewRecorder()
	req2 := httptest.NewRequest("GET", "/Directory.ashx", nil)
	s.ServeHTTP(w2, req2)
	if got := w2.Header().Get("Content-Disposition"); got != `attachment; filename="StaffDirectory-2026-12-12.csv"` {
		t.Fatalf("directory export disposition: %q", got)
	}
	lines := strings.Count(w2.Body.String(), "\r\n")
	if lines != len(hrDirectory)+1 { // header + everyone
		t.Fatalf("directory export has %d lines, want %d", lines, len(hrDirectory)+1)
	}
	if !strings.Contains(w2.Body.String(), "Employee,Department,Office,Line manager,Cost centre,Payroll ID") {
		t.Fatal("directory export schema wrong")
	}
	// Directory invariants: unique names, unique payroll IDs.
	names, ids := map[string]bool{}, map[string]bool{}
	for _, p := range hrDirectory {
		if names[p.Name] {
			t.Fatalf("duplicate directory name %s", p.Name)
		}
		names[p.Name] = true
		if ids[p.PayrollID] {
			t.Fatalf("payroll ID %s shared by two people", p.PayrollID)
		}
		ids[p.PayrollID] = true
	}
	// Register agrees with the directory across every period, on any day.
	people := map[string]hrPerson{}
	for _, p := range hrDirectory {
		people[p.Name] = p
	}
	for _, day := range []string{hrGoldenDay, "2026-06-10", "2027-06-10", "2028-02-29"} {
		now := hrTestClock(day)()
		entries, _ := hrRegister(now, hrCurrentPayday(now))
		for _, e := range entries {
			p, ok := people[e.Name]
			if !ok {
				t.Fatalf("%s: register name %s missing from directory", day, e.Name)
			}
			if p.PayrollID != e.Employee || p.Team != e.Team || p.Office != e.Office || p.Manager != e.Manager {
				t.Fatalf("%s: HR-%s (%s) disagrees with directory: %+v vs %+v", day, e.ID, e.Name, p, e)
			}
		}
	}
}
