package microverse

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base32"
	"encoding/base64"
	"encoding/csv"
	"html/template"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed hr.tmpl
var hrHTML string
var hrPage = template.Must(template.New("hr").Funcs(template.FuncMap{
	"hasPrefix":  strings.HasPrefix,
	"trimPrefix": strings.TrimPrefix,
}).Parse(hrHTML))

type hrCase struct {
	ID, Name, Team, Office, Change, Status      string
	Employee, Manager, ChangeDetail, CostCentre string
}

type iisVisitor struct {
	tracker *SessionTracker
	last    time.Time
}
type IISServer struct {
	host     string
	metrics  *Metrics
	mu       sync.Mutex
	visitors map[string]*iisVisitor
	done     chan struct{}
	browsers map[string]*hrBrowser
	cveOuts  iisCVEOutputs
	nowFn    func() time.Time
}

func NewIISServer(host string, m *Metrics) *IISServer {
	s := &IISServer{host: host, metrics: m, browsers: make(map[string]*hrBrowser), visitors: make(map[string]*iisVisitor), done: make(chan struct{}), nowFn: func() time.Time { return time.Now().UTC() }, cveOuts: iisCVEOutputs{outs: make(map[string]string), at: make(map[string]time.Time)}}
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case now := <-t.C:
				s.expire(now.Add(-5 * time.Minute))
				s.cveExpireOutputs(now.Add(-iisCVEOutTTL))
			case <-s.done:
				return
			}
		}
	}()
	return s
}
func (s *IISServer) expire(before time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, b := range s.browsers {
		if b.last.Before(before.Add(-15 * time.Minute)) {
			delete(s.browsers, id)
		}
	}
	for ip, v := range s.visitors {
		if v.last.Before(before) {
			delete(s.visitors, ip)
			s.metrics.EndSession(v.tracker)
		}
	}
}
func (s *IISServer) Close() { close(s.done); s.expire(time.Now().Add(time.Minute)) }

// Only the local reverse proxy is trusted to supply a client address. Never
// export user-controlled URLs, form fields, cookies or headers to the board.
func (s *IISServer) track(r *http.Request, action string) *iisVisitor {
	ip := extractClientIP(r.RemoteAddr)
	if peer, err := netip.ParseAddr(ip); err == nil && peer.IsLoopback() {
		if real, ok := parseHeaderIP(r.Header.Get("X-Real-IP")); ok {
			ip = real
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.visitors[ip]
	if v == nil {
		if len(s.visitors) >= 1024 {
			var oldest string
			for k, c := range s.visitors {
				if oldest == "" || c.last.Before(s.visitors[oldest].last) {
					oldest = k
				}
			}
			s.metrics.EndSession(s.visitors[oldest].tracker)
			delete(s.visitors, oldest)
		}

		v = &iisVisitor{tracker: s.metrics.StartSessionWithSource("iis", ip, ip, "hr-reports", s.host)}
		s.visitors[ip] = v
	}
	v.last = time.Now()
	method := r.Method
	switch method {
	case "GET", "HEAD", "POST", "OPTIONS", "PUT", "DELETE", "PROPFIND", "TRACE", "PATCH":
	default:
		method = "OTHER"
	}
	v.tracker.RecordToolAction("iis", method, action)
	return v
}

// Browser state is deliberately separate from per-address reporting so people
// sharing a proxy never share a watch list. Only fixed record IDs can be saved.
type hrBrowser struct {
	id, token string
	last      time.Time
	saved     map[string]bool
}

func hrNonce() string {
	var b [15]byte
	rand.Read(b[:])
	return strings.ToLower(base32.NewEncoding("ABCDEFGHIJKLMNOPQRSTUVWXYZ012345").EncodeToString(b[:]))
}
func (s *IISServer) browser(w http.ResponseWriter, r *http.Request) hrBrowser {
	s.mu.Lock()
	defer s.mu.Unlock()
	var b *hrBrowser
	if c, err := r.Cookie("ASP.NET_SessionId"); err == nil {
		b = s.browsers[c.Value]
	}
	if b == nil {
		if len(s.browsers) >= 2048 {
			var oldest string
			for k, c := range s.browsers {
				if oldest == "" || c.last.Before(s.browsers[oldest].last) {
					oldest = k
				}
			}
			delete(s.browsers, oldest)
		}
		b = &hrBrowser{id: hrNonce(), token: hrNonce(), saved: make(map[string]bool)}
		s.browsers[b.id] = b
		peer, _ := netip.ParseAddr(extractClientIP(r.RemoteAddr))
		secure := r.TLS != nil || (peer.IsLoopback() && r.Header.Get("X-Forwarded-Proto") == "https")
		http.SetCookie(w, &http.Cookie{Name: "ASP.NET_SessionId", Value: b.id, Path: "/", HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode})
	}
	b.last = time.Now()
	snapshot := *b
	snapshot.saved = maps.Clone(b.saved)
	return snapshot
}

func (s *IISServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Server", "Microsoft-IIS/10.0")
	h.Set("X-Powered-By", "ASP.NET")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "private, no-store")
	h.Set("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	path := strings.ToLower(r.URL.Path)
	action := "unknown"
	switch path {
	case "/", "/default.aspx":
		action = "dashboard"
	case "/requests.aspx":
		action = "requests"
	case "/request.aspx":
		action = "detail"
	case "/reports.aspx":
		action = "reports"
	case "/watchlist.aspx":
		action = "watchlist"
	case "/directory.aspx":
		action = "directory"
	case "/directory.ashx":
		action = "directory-export"
	case "/export.ashx":
		action = "export"
	case "/web.config":
		action = "configuration"
	case "/favicon.ico", "/content/mark.svg":
		action = "icon"
	default:
		switch {
		case strings.Contains(path, "../"):
			action = "traversal"
		case strings.Contains(path, ".aspx"):
			action = "unknown-page"
		case strings.HasSuffix(path, ".axd") || strings.HasSuffix(path, ".ashx"):
			action = "handler"
		case strings.Contains(path, "/app_data/"):
			action = "application-data"
		}
	}
	// Known-IIS-CVE exploit shapes (NemesIIS CVE-2026-142748, the X-Cmd
	// variant, the run-and-read-back loader, CVE-2026-105519 scanners) are
	// answered the way a vulnerable IIS would answer, and recorded under
	// their own "iis-cve" telemetry category so they stand out on the
	// leaderboard. No attacker-controlled bytes reach the response. A
	// scanner tag alone keeps the portal's normal handling: only the lure
	// kinds replace the action.
	cve, cveHit := s.cveInspect(r)
	if cveHit && cve.Kind != "scan" {
		action = "cve-" + cve.Kind
	}
	v := s.track(r, action)
	if cveHit {
		v.tracker.RecordToolAction("iis-cve", cve.ID+" "+cve.Kind, cve.Snip)
	}
	if r.Method == "OPTIONS" {
		h.Set("Allow", "OPTIONS, GET, HEAD, POST")
		w.WriteHeader(200)
		return
	}
	if r.Method != "GET" && r.Method != "HEAD" && r.Method != "POST" {
		h.Set("Allow", "OPTIONS, GET, HEAD, POST")
		iisError(w, 405, "Method Not Allowed")
		return
	}
	if cveHit && cve.Kind != "scan" {
		s.cveRespond(w, r, cve)
		return
	}
	if action == "icon" {
		h.Set("Content-Type", "image/svg+xml")
		w.Write([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 36 36"><rect width="36" height="36" fill="#17304a"/><path fill="#62c9ba" d="M1 1h15v34H1zM20 1h15v15H20z"/><path fill="#fff" d="M20 20h15v15H20z"/></svg>`))
		return
	}
	if strings.HasSuffix(path, ".aspx") || path == "/" || action == "export" {
		h.Set("X-AspNet-Version", "4.0.30319")
	}
	if r.Method == "POST" {
		r.Body = http.MaxBytesReader(w, r.Body, 16384)
		if err := r.ParseForm(); err != nil {
			iisError(w, 400, "Bad Request")
			return
		}
	}
	data := struct {
		Page, Query, Status, Period, Today string
		Received, Sent, Processed, Paid    string
		Rows                               []hrEntry
		Runs                               []hrRun
		Month, Current                     string
		Item                               *hrEntry
		Pending, Waiting, Approved         int
		Withdrawn, Rejected                int
		State                              string
		Saved                              map[string]bool
		Effective                          string
		WithdrawnOn, RejectedOn            string
		Amount                             string
		Flash                              string
		From, To, Total                    int
		PrevURL, NextURL                   string
		Watched                            []hrEntry
		People                             []hrPerson
	}{Page: action}
	now := s.nowFn().UTC()

	payday := hrCurrentPayday(now)
	data.Period = payday.Format("January 2006")
	data.Effective = payday.Format("02 Jan 2006")
	data.Today = hrLastBusinessDay(now).Format("02 Jan 2006")
	switch action {
	case "dashboard", "requests", "reports", "detail", "export", "watchlist", "directory", "directory-export":
	default:
		iisError(w, 404, "File or directory not found.")
		return
	}
	browser := s.browser(w, r)

	data.Saved = browser.saved
	if action == "requests" || action == "export" {
		data.Query = strings.TrimSpace(r.FormValue("q"))
		if len(data.Query) > 80 {
			iisError(w, 400, "Bad Request")
			return
		}
		data.Status = r.FormValue("status")
		if m := r.FormValue("month"); m != "" {
			// Well-formed but unknown periods filter to nothing; malformed
			// ones are rejected like any other bad request.
			if len(m) != 7 || m[4] != '-' || !hrAllDigits(m[:4]) || !hrAllDigits(m[5:]) {
				iisError(w, 400, "Bad Request")
				return
			}
			data.Month = m
		}
	}
	entries, runs := hrRegister(now, payday)
	data.Runs = runs
	data.Current = payday.Format("2006-01")
	for _, c := range entries {
		if action == "requests" || action == "export" {
			if data.Month != "" && c.Pay.Format("2006-01") != data.Month {
				continue
			}
		} else if action == "reports" && c.Pay != payday {
			continue
		}
		if c.Pay == payday {
			switch c.Status {
			case "Approved":
				data.Approved++
			case "Pending review":
				data.Pending++
			case "Withdrawn":
				data.Withdrawn++
			case "Rejected":
				data.Rejected++
			default:
				data.Waiting++
			}
		}
		if action == "detail" && c.ID == r.FormValue("id") {
			data.Item = &c
			data.Effective = c.Pay.Format("02 Jan 2006")
			data.Period = c.Pay.Format("January 2006")
			mac := hmac.New(sha256.New, []byte(browser.token))
			mac.Write([]byte(c.ID))
			data.State = base64.StdEncoding.EncodeToString(mac.Sum(nil))
			data.Received = c.Logged.Format("02 Jan 2006") + ", " + hrEventTime(c.ID, 0)
			data.Sent = hrAddBusinessDays(c.Logged, c.PendingDays).Format("02 Jan 2006") + ", " + hrEventTime(c.ID, 1)
			data.Processed = hrAddBusinessDays(c.Logged, c.ApproveDays).Format("02 Jan 2006") + ", " + hrEventTime(c.ID, 2)
			data.Paid = c.Pay.Format("02 Jan 2006") + ", " + hrEventTime(c.ID, 3)
			if c.WithdrawDays > 0 {
				data.WithdrawnOn = hrAddBusinessDays(c.Logged, c.WithdrawDays).Format("02 Jan 2006") + ", " + hrEventTime(c.ID, 4)
			}
			if c.RejectDays > 0 {
				data.RejectedOn = hrAddBusinessDays(c.Logged, c.RejectDays).Format("02 Jan 2006") + ", " + hrEventTime(c.ID, 5)
			}
			data.Amount = hrAmount(c.ChangeDetail, c.Employee)
			switch r.FormValue("watch") {
			case "added":
				data.Flash = "HR-" + c.ID + " added to your watch list."
			case "removed":
				data.Flash = "HR-" + c.ID + " removed from your watch list."
			}
		}
		if data.Status != "" && data.Status != c.Status {
			continue
		}
		if !strings.Contains(strings.ToLower(strings.Join([]string{"HR-" + c.ID, c.Employee, c.Manager, c.CostCentre, c.Name, c.Team, c.Office, c.Change}, " ")), strings.ToLower(data.Query)) {
			continue
		}
		data.Rows = append(data.Rows, c)
	}
	if action == "detail" && data.Item == nil {
		iisError(w, 404, "File or directory not found.")
		return
	}
	if action == "dashboard" || action == "watchlist" {
		for _, c := range entries {
			if browser.saved[c.ID] {
				data.Watched = append(data.Watched, c)
			}
		}
	}
	if action == "watchlist" {
		data.Rows = data.Watched
	}
	if action == "directory" {
		data.People = hrDirectory
	}
	// The list paginates; the CSV export always covers the whole filtered set.
	if action == "requests" {
		data.Total = len(data.Rows)
		page := 1
		if raw := r.FormValue("page"); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 1 {
				iisError(w, 400, "Bad Request")
				return
			}
			page = n
		}
		last := (data.Total + hrPageSize - 1) / hrPageSize
		if last < 1 {
			last = 1
		}
		if page > last {
			page = last
		}
		if data.Total > 0 {
			data.From = (page-1)*hrPageSize + 1
			data.To = page * hrPageSize
			if data.To > data.Total {
				data.To = data.Total
			}
		}
		if page > 1 {
			data.PrevURL = hrListURL(data.Query, data.Status, data.Month, page-1)
		}
		if page < last {
			data.NextURL = hrListURL(data.Query, data.Status, data.Month, page+1)
		}
		if start := (page - 1) * hrPageSize; start < data.Total {
			end := start + hrPageSize
			if end > data.Total {
				end = data.Total
			}
			data.Rows = data.Rows[start:end]
		} else {
			data.Rows = nil
		}
	}
	if action == "detail" && r.Method == "POST" {
		if !hmac.Equal([]byte(r.PostForm.Get("__RequestVerificationToken")), []byte(data.State)) {
			iisError(w, 400, "Bad Request")
			return
		}
		s.mu.Lock()
		removed := false
		if b := s.browsers[browser.id]; b != nil {
			if b.saved[data.Item.ID] {
				delete(b.saved, data.Item.ID)
				removed = true
			} else {
				b.saved[data.Item.ID] = true
			}
		}
		s.mu.Unlock()
		action := "added"
		if removed {
			action = "removed"
		}
		http.Redirect(w, r, "/Request.aspx?id="+data.Item.ID+"&watch="+action, http.StatusSeeOther)
		return
	}
	if action == "directory-export" {
		h.Set("Content-Disposition", `attachment; filename="StaffDirectory-`+now.Format("2006-01-02")+`.csv"`)
		h.Set("Content-Type", "text/csv; charset=utf-8")
		out := csv.NewWriter(w)
		out.UseCRLF = true
		out.Write([]string{"Employee", "Department", "Office", "Line manager", "Cost centre", "Payroll ID"})
		for _, p := range hrDirectory {
			out.Write([]string{p.Name, p.Team, p.Office, p.Manager, p.CostCentre, p.PayrollID})
		}
		out.Flush()
		return
	}
	if action == "export" {
		name := "StaffChanges-" + now.Format("2006-01-02")
		if data.Month != "" {
			name = "StaffChanges-" + data.Month
		}
		if data.Status != "" {
			name += "-" + strings.ReplaceAll(data.Status, " ", "-")
		}
		if data.Query != "" {
			// Name a scoped export after its search, tightly sanitised: the
			// filename lands in a response header.
			var b strings.Builder
			for _, c := range data.Query {
				switch {
				case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
					b.WriteRune(c)
				case b.Len() > 0:
					b.WriteByte('-')
				}
				if b.Len() >= 24 {
					break
				}
			}
			scope := b.String()
			for strings.HasSuffix(scope, "-") {
				scope = scope[:len(scope)-1]
			}
			if scope == "" {
				scope = "search"
			}
			name += "-" + scope
		}
		h.Set("Content-Disposition", `attachment; filename="`+name+`.csv"`)
		h.Set("Content-Type", "text/csv; charset=utf-8")
		out := csv.NewWriter(w)
		out.UseCRLF = true
		out.Write([]string{"Reference", "Employee", "Department", "Office", "Change", "Status", "Received", "Payroll ID", "Manager", "Cost centre", "Instruction", "Amount (GBP)", "Pay period", "Pay date"})
		for _, c := range data.Rows {
			pay := c.Pay.Format("2006-01-02")
			if c.Status == "Withdrawn" || c.Status == "Rejected" {
				pay = "" // requests that never reach a pay run carry no pay date
			}
			out.Write([]string{"HR-" + c.ID, c.Name, c.Team, c.Office, c.Change, c.Status, c.Logged.Format("2006-01-02"), c.Employee, c.Manager, c.CostCentre, c.ChangeDetail, hrAmount(c.ChangeDetail, c.Employee), c.Pay.Format("2006-01"), pay})
		}
		out.Flush()
		return
	}
	h.Set("Content-Type", "text/html; charset=utf-8")
	_ = hrPage.Execute(w, data)
}
func hrPayday(year int, month time.Month) time.Time {
	d := time.Date(year, month, 25, 0, 0, 0, 0, time.UTC)
	if d.Month() == time.December {
		d = d.AddDate(0, 0, -5)
	}
	for !hrIsBusinessDay(d) {
		d = d.AddDate(0, 0, -1)
	}
	return d
}

const hrPageSize = 20

func hrAllDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return len(s) > 0
}

func hrListURL(query, status, month string, page int) string {
	v := url.Values{}
	if query != "" {
		v.Set("q", query)
	}
	if status != "" {
		v.Set("status", status)
	}
	if month != "" {
		v.Set("month", month)
	}
	v.Set("page", strconv.Itoa(page))
	return "/Requests.aspx?" + v.Encode()
}

func iisError(w http.ResponseWriter, code int, message string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	description := "The resource you are looking for might have been removed, had its name changed, or is temporarily unavailable."
	if code == 400 {
		description = "The request could not be understood by the server."
	}
	if code == 405 {
		description = "The page you are looking for cannot be displayed because an invalid method (HTTP verb) is being used."
	}
	w.WriteHeader(code)
	w.Write([]byte(`<!DOCTYPE html><html lang="en-GB"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>` + strconv.Itoa(code) + " - " + message + ` | People Services</title><style>body{margin:0;background:#f4f6f8;color:#22364b;font:14px/1.55 "Segoe UI",Arial,sans-serif}header{background:#17304a;color:white;border-top:4px solid #319c98}.mast,nav{max-width:1120px;margin:auto;padding:0 24px}.mast{height:70px;display:flex;align-items:center;gap:14px}.mast b{font-size:20px}nav{padding-bottom:12px}nav a{color:#dae7ef;margin-right:22px}main{max-width:1120px;margin:auto;padding:26px 24px}h1{font-size:25px;margin:0 0 14px}h2{color:#c00;font-size:17px;margin:0 0 10px}.error{background:white;border:1px solid #d7dfe6;border-radius:4px;padding:20px;margin:10px 0 20px}footer{max-width:1120px;margin:auto;padding:12px 24px 24px;color:#566370;font-size:13px}</style></head><body><header><div class="mast"><svg width="35" height="35" viewBox="0 0 36 36" aria-hidden="true"><path fill="#62c9ba" d="M1 1h15v34H1zM20 1h15v15H20z"/><path fill="#fff" d="M20 20h15v15H20z"/></svg><b>People Services</b></div><nav><a href="/Default.aspx">Overview</a><a href="/Requests.aspx">Staff changes</a><a href="/Watchlist.aspx">Watch list</a><a href="/Reports.aspx">Payroll reports</a></nav></header><main><h1>` + strconv.Itoa(code) + " - " + message + `</h1><div class="error"><h2>` + strconv.Itoa(code) + " - " + message + `</h2><p>` + description + `</p><p><a href="/Default.aspx">Return to the overview</a></p></div></main><footer><span>v4.8.17</span>People Services &nbsp; &middot; &nbsp; Internal use only</footer></body></html>`))
}
