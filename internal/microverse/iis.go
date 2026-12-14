package microverse

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base32"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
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
	// OnTrap is nil by default, preserving the IIS HR decoy's documented
	// non-SSH-trap invariant unless explicitly configured by the operator.
	OnTrap   func(ip netip.Addr, reason, reqPath string) bool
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

func (s *IISServer) clientIP(r *http.Request) string {
	ip := extractClientIP(r.RemoteAddr)
	if peer, err := netip.ParseAddr(ip); err == nil && peer.IsLoopback() {
		if real, ok := parseHeaderIP(r.Header.Get("X-Real-IP")); ok {
			ip = real
		}
	}
	return ip
}

// Only the local reverse proxy is trusted to supply a client address. Never
// export user-controlled URLs, form fields, cookies or headers to the board.
func (s *IISServer) track(r *http.Request, action string) *iisVisitor {
	ip := s.clientIP(r)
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
	cw := &statusCapturingResponseWriter{ResponseWriter: w}
	w = cw
	clientIP := s.clientIP(r)
	defer func() {
		if s.metrics == nil {
			return
		}
		res := s.metrics.ObserveHTTPProbe(clientIP, r, cw.statusCode())
		if res.ShouldTrap && s.OnTrap != nil {
			if addr, err := netip.ParseAddr(clientIP); err == nil {
				addr = addr.Unmap()
				if addr.Is4() && s.OnTrap(addr, ReasonAIAgentProbe, r.URL.Path) {
					s.metrics.RecordAIAgentTrap(clientIP, ReasonAIAgentProbe)
				}
			}
		}
	}()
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
	case "/partner/login.aspx":
		action = "partner-auth"
	case "/api/v1/verify":
		action = "api-verify"
	case "/favicon.ico", "/content/mark.svg":
		action = "icon"
	default:
		switch {
		case strings.HasPrefix(path, "/api/v1/employees/"):
			action = "api-employee-idor"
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
	if action == "partner-auth" {
		s.handlePartnerLogin(w, r)
		return
	}
	if action == "api-verify" {
		s.handleAPIVerify(w, r, v)
		return
	}
	if action == "api-employee-idor" {
		s.handleAPIEmployeeIDOR(w, r, clientIP)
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

func (s *IISServer) handlePartnerLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-AspNet-Version", "4.0.30319")
	status := http.StatusOK
	errMsg := ""
	if r.Method == http.MethodPost {
		status = http.StatusUnauthorized
		errMsg = `<div class="error"><h2>Verification failed</h2><p>Partner code or one-time verification token is invalid or has expired.</p></div>`
	}
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`<!DOCTYPE html><html lang="en-GB"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Partner Sign In | People Services</title><style>body{margin:0;background:#f4f6f8;color:#22364b;font:14px/1.55 "Segoe UI",Arial,sans-serif}header{background:#17304a;color:white;border-top:4px solid #319c98}.mast,nav{max-width:1120px;margin:auto;padding:0 24px}.mast{height:70px;display:flex;align-items:center;gap:14px}.mast b{font-size:20px}nav{padding-bottom:12px}nav a{color:#dae7ef;margin-right:22px}main{max-width:560px;margin:32px auto;padding:24px;background:white;border:1px solid #d7dfe6;border-radius:4px}label{display:block;margin:12px 0 4px;font-weight:600}input{width:100%;padding:8px;border:1px solid #b8c4d0;border-radius:3px;box-sizing:border-box}button{margin-top:16px;background:#17304a;color:white;border:0;padding:10px 18px;border-radius:3px;cursor:pointer}.error{background:#fff5f5;border:1px solid #e0b4b4;padding:12px;margin:12px 0;color:#8a1f1f}footer{max-width:1120px;margin:auto;padding:12px 24px 24px;color:#566370;font-size:13px}</style></head><body><header><div class="mast"><b>People Services</b></div><nav><a href="/Default.aspx">Overview</a><a href="/Requests.aspx">Staff changes</a><a href="/Partner/Login.aspx">Partner access</a></nav></header><main><h1>Partner &amp; Agency Sign In</h1>` + errMsg + `<form method="post" action="/Partner/Login.aspx"><label for="partner_id">Partner ID</label><input id="partner_id" name="partner_id" type="text" autocomplete="off"><label for="otp">One-time verification code</label><input id="otp" name="otp" type="password" autocomplete="off"><button type="submit">Verify access</button></form><script type="application/json" id="portal-config">{"realm":"people-services-partner","verify_endpoint":"/api/v1/verify","directory_api":"/api/v1/employees/1001"}</script></main><footer><span>v4.8.17</span>People Services &nbsp; &middot; &nbsp; Partner onboarding portal</footer></body></html>`))
}

func (s *IISServer) handleAPIVerify(w http.ResponseWriter, r *http.Request, v *iisVisitor) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	tok := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer"))
	if tok == "" {
		tok = strings.TrimSpace(r.URL.Query().Get("token"))
	}
	if tok == "" {
		tok = strings.TrimSpace(r.URL.Query().Get("code"))
	}
	if tok == "" && r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		_ = r.ParseForm()
		tok = strings.TrimSpace(r.PostFormValue("token"))
		if tok == "" {
			tok = strings.TrimSpace(r.PostFormValue("code"))
		}
	}
	if tok == DecoyHRPartnerVerifyToken {
		if v != nil && v.tracker != nil {
			v.tracker.RecordCredentialValidation("hr-partner-verify", "ok")
		}
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"verified":           true,
			"status":             "active",
			"scope":              "partner:read",
			"partner_id":         "PTR-4012",
			"directory_endpoint": "/api/v1/employees/1001",
		})
		return
	}
	if v != nil && v.tracker != nil {
		v.tracker.RecordCredentialValidation("hr-partner-verify", "denied")
	}
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"verified": false,
		"status":   "invalid_or_expired",
		"realm":    "people-services-partner",
	})
}

func (s *IISServer) handleAPIEmployeeIDOR(w http.ResponseWriter, r *http.Request, clientIP string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if s.metrics != nil {
		s.metrics.RecordIDORProbe(clientIP)
	}
	rawID := strings.TrimPrefix(strings.ToLower(r.URL.Path), "/api/v1/employees/")
	rawID = strings.Trim(rawID, "/")
	id, err := strconv.Atoi(rawID)
	if err != nil || id < 1001 || id-1001 >= len(hrDirectory) {
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "not_found"})
		return
	}
	p := hrDirectory[id-1001]
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id":          id,
		"employee":    p.Name,
		"department":  p.Team,
		"office":      p.Office,
		"manager":     p.Manager,
		"cost_centre": p.CostCentre,
		"payroll_id":  p.PayrollID,
		"status":      "active",
	})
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
