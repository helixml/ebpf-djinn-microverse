package microverse

// iis_cve_test.go — the known-IIS-CVE classifier and vulnerable-server lure.
//
// The request shapes below are drawn from the public NemesIIS PoC
// (CVE-2026-142748) and the Huntress/SANS IOC pack for the December 2026
// exploitation campaign, including the X-Cmd header variant and the
// run-and-read-back loader.

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// nemesiisPoCPath builds the public PoC's decoded request path for one
// WinSxS carrier directory and nonce, mirroring poc.py's path_universal.
func nemesiisPoCPath(nonce string) string {
	const LS = "\u2028" // U+2028 line separator: ends the #ExternalSource line
	const LQ = "\u201c" // U+201C opens a VB.NET string literal
	const RQ = "\u201d" // U+201D closes it; both are legal in Windows file names
	lines := []string{
		":" + RQ + ",1)", // closes #ExternalSource("...",1)
		"#If P=0",
		"End Sub",
		"Shared Sub New",
		"Dim r=HttpContext.Current.Response",
		"r.Write(" + LQ + "NEMESIIS-R" + RQ + ")",
		"r.Write(" + LQ + "CE:" + RQ + ")",
		"r.Write(System.Environment.MachineName)",
		"r.Headers(" + LQ + "X-NemesIIS" + RQ + ")=" + LQ + nonce + RQ,
		"r.Flush",
		"r.End",
		"End Sub",
		"Sub R(__ctrl)",
		"#Const P=1",
		"#EndIf",
	}
	return "/(X(A))/" + strings.Join(lines, LS) + "'/" +
		"/.../.../.../.../.../.../.../.../Windows/WinSxS/" +
		"x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15713.0_none_ed855a5f1b45acc8" +
		"/default.aspx/" + strings.Repeat("s", 42) + "/..?" + strings.Repeat("\\..", 14) + "?x"
}

// cveRequest builds a request the way the net/http server would hand it to
// the handler: the decoded path, the encoded query, real header plumbing.
func cveRequest(method, path, rawQuery string) *http.Request {
	u := &url.URL{Scheme: "https", Host: "hr.test", Path: path, RawQuery: rawQuery}
	return &http.Request{
		Method: method, URL: u, Host: u.Host,
		Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: make(http.Header), RemoteAddr: "203.0.113.9:55555",
	}
}

func newCVETestServer(t *testing.T) *IISServer {
	t.Helper()
	s := NewIISServer("HR-WEB02", NewMetrics())
	t.Cleanup(s.Close)
	return s
}

// The loader path prefix every exploit request in the campaign carried.
const cveLoaderPrefix = "/(X(A))/" + "/.../.../.../.../.../.../.../.../Windows/WinSxS/" +
	"x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15713.0_none_ed855a5f1b45acc8/default.aspx/"

func TestNemesIISCheckDetectedAndLured(t *testing.T) {
	s := newCVETestServer(t)
	r := cveRequest("GET", nemesiisPoCPath("9f3ab2c1"), "")
	r.Header.Set("User-Agent", "nemesiis-cve-2026-142748-poc")

	cve, hit := s.cveInspect(r)
	if !hit {
		t.Fatal("PoC request not classified as a CVE hit")
	}
	if cve.ID != cveNemesIIS || cve.Kind != "check" {
		t.Fatalf("want NemesIIS check, got %s %s", cve.ID, cve.Kind)
	}
	if cve.Nonce != "9f3ab2c1" {
		t.Fatalf("nonce not extracted: %q", cve.Nonce)
	}

	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("lure status = %d, want 200", w.Code)
	}
	if got := w.Body.String(); got != "NEMESIIS-RCE:HR-WEB02" {
		t.Fatalf("lure body = %q, want the NEMESIIS-RCE marker + host", got)
	}
	if got := w.Header().Get("X-NemesIIS"); got != "" {
		// Header.Get canonicalises its lookup key, so a hit here means the
		// header was stored canonically; the lure must use the exact form.
		t.Fatalf("canonicalised X-Nemesiis lookup found a value (%q); the header must be written with its exact published casing", got)
	}
	if vs := w.Header()["X-NemesIIS"]; len(vs) != 1 || vs[0] != "9f3ab2c1" {
		t.Fatalf("X-NemesIIS header = %v, want the nonce with exact casing", vs)
	}
}

func TestNemesIISPoCRegexAcceptsLure(t *testing.T) {
	// The PoC's own acceptance test: a body marker NEMESIIS-RCE:<name> that
	// matches [^\s<>&"']{1,63}, or the nonce in the X-NemesIIS header.
	s := newCVETestServer(t)
	r := cveRequest("GET", nemesiisPoCPath("deadbeef"), "")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	body := w.Body.String()
	if !strings.HasPrefix(body, "NEMESIIS-RCE:") {
		t.Fatalf("body %q lacks the marker", body)
	}
	name := body[len("NEMESIIS-RCE:"):]
	for _, c := range name {
		if c == ' ' || c == '<' || c == '>' || c == '&' || c == '"' || c == '\'' {
			t.Fatalf("marker %q contains a PoC-regex-excluded character", body)
		}
	}
	if len(name) == 0 || len(name) > 63 {
		t.Fatalf("marker machine name %q outside the PoC regex range", name)
	}
}

func TestNemesIISPoCSucceedsAgainstLure(t *testing.T) {
	// End to end through a real HTTP listener: the PoC's marker regex and
	// its X-NemesIIS header check must both accept the lure response as it
	// travels over the wire.
	s := newCVETestServer(t)
	ts := httptest.NewServer(s)
	defer ts.Close()

	r := cveRequest("GET", nemesiisPoCPath("01ab02cd"), "")
	r.URL.Scheme, r.URL.Host = "http", strings.TrimPrefix(ts.URL, "http://")
	resp, err := (&http.Client{}).Do(r)
	if err != nil {
		t.Fatalf("request over the wire failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("wire status = %d", resp.StatusCode)
	}
	if got := resp.Header.Get("X-NemesIIS"); got != "01ab02cd" {
		t.Fatalf("X-NemesIIS = %q over the wire, want the nonce", got)
	}
	body := make([]byte, 64)
	n, _ := resp.Body.Read(body)
	if !strings.HasPrefix(string(body[:n]), "NEMESIIS-RCE:") {
		t.Fatalf("wire body = %q, want the marker", string(body[:n]))
	}
}

func TestNemesIISExploitCommandExecution(t *testing.T) {
	s := newCVETestServer(t)
	// The one-request check the campaign used: a bare cmd /c that echoes
	// the marker and runs whoami, writing the output into the response.
	cmd := `"C:\Windows\System32\cmd.exe" /c echo NEMESIIS-RCE:8ab34c & whoami`
	r := cveRequest("GET", cveLoaderPrefix+"x", "cmd="+url.QueryEscape(cmd))
	cve, hit := s.cveInspect(r)
	if !hit || cve.Kind != "exploit" {
		t.Fatalf("want exploit kind, got hit=%v kind=%q", hit, cve.Kind)
	}
	if !strings.Contains(strings.ToLower(cve.Cmd), "whoami") {
		t.Fatalf("command not extracted: %q", cve.Cmd)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("status = %d", w.Code)
	}
	body := w.Body.String()
	if !strings.Contains(body, "NEMESIIS-RCE:8ab34c") {
		t.Fatalf("body %q lacks the echoed marker", body)
	}
	if !strings.Contains(body, "iis apppool\\hr-portal") {
		t.Fatalf("body %q lacks the simulated whoami output", body)
	}
}

func TestNemesIISArithmeticCanary(t *testing.T) {
	s := newCVETestServer(t)
	cmd := `cmd.exe /c set /a 12345678-1`
	r := cveRequest("GET", cveLoaderPrefix+"y", "cmd="+url.QueryEscape(cmd))
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if !strings.Contains(w.Body.String(), "12345677") {
		t.Fatalf("arithmetic canary not evaluated: %q", w.Body.String())
	}
}

func TestNemesIISXCmdHeaderVariant(t *testing.T) {
	s := newCVETestServer(t)
	// The SANS ISC variant: the same injected template reading the command
	// from an X-Cmd header instead of the path.
	r := cveRequest("GET", nemesiisPoCPath("01ab02cd"), "")
	r.Header.Set("X-Cmd", "whoami & hostname")
	cve, hit := s.cveInspect(r)
	if !hit || cve.Kind != "exploit" {
		t.Fatalf("want X-Cmd exploit, got hit=%v kind=%q", hit, cve.Kind)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	body := w.Body.String()
	if !strings.Contains(body, "iis apppool\\hr-portal") || !strings.Contains(body, "HR-WEB02") {
		t.Fatalf("X-Cmd output missing whoami/hostname: %q", body)
	}
}

func TestNemesIISRunAndReadBackLoader(t *testing.T) {
	s := newCVETestServer(t)
	// Stage 1: the POST runs the command and redirects into the temp file.
	r := cveRequest("POST", cveLoaderPrefix+"z", "")
	r.Header.Set("X-Cmd", `"C:\Windows\System32\cmd.exe" /c tasklist > C:\Windows\TEMP\o_4b19ec.txt 2>&1`)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("loader POST status = %d", w.Code)
	}
	// Stage 2: the GET reads the output file back through the request path.
	g := cveRequest("GET", cveLoaderPrefix+"o_4b19ec.txt", "")
	w2 := httptest.NewRecorder()
	s.ServeHTTP(w2, g)
	if w2.Code != 200 {
		t.Fatalf("read-back status = %d", w2.Code)
	}
	if !strings.Contains(w2.Body.String(), "w3wp.exe") {
		t.Fatalf("read-back body lacks the stored tasklist output: %q", w2.Body.String())
	}
	// A read-back for a file nobody wrote answers with the error page.
	g2 := cveRequest("GET", "/Windows/TEMP/o_ffffff.txt", "")
	w3 := httptest.NewRecorder()
	s.ServeHTTP(w3, g2)
	if w3.Code != 404 {
		t.Fatalf("unknown read-back status = %d, want 404", w3.Code)
	}
}

func TestNemesIISReadbackRequiresLoaderShape(t *testing.T) {
	s := newCVETestServer(t)
	// An o_*.txt name in a path with no exploit shape at all is not a CVE.
	r := cveRequest("GET", "/Downloads/o_4b19ec.txt", "")
	if _, hit := s.cveInspect(r); hit {
		t.Fatal("plain o_*.txt download classified as a CVE hit")
	}
}

func TestCVE105519ScannerTaggedWithoutLure(t *testing.T) {
	s := newCVETestServer(t)
	r := cveRequest("GET", "/Default.aspx", "")
	r.Header.Set("User-Agent", "cve-2026-105519-scanner")
	cve, hit := s.cveInspect(r)
	if !hit || cve.ID != cveIISBypass || cve.Kind != "scan" {
		t.Fatalf("want CVE-2026-105519 scan tag, got hit=%v %+v", hit, cve)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	// No lure: the portal answers normally (the dashboard page).
	if w.Code != 200 || !strings.Contains(w.Body.String(), "HR operations") {
		t.Fatalf("105519 scan should get the normal page, got %d", w.Code)
	}
}

func TestCVENegativeShapes(t *testing.T) {
	s := newCVETestServer(t)
	shapes := []struct{ path, query string }{
		{"/Default.aspx", ""},
		{"/Requests.aspx", "page=2&q=test&status=Paid"},
		{"/Export.ashx", "month=2026-11"},
		{"/Request.aspx", "id=9558"},
		{"/Content/mark.svg", ""},
		{"/web.config", ""},
		{"/../../etc/passwd", ""},
		{"/aspnet_client/system_web/4_0_30319/Web.config", ""},
		{"/Windows/WinSxS/other_dir/default.aspx", ""},
		{"/%2e%2e/%2e%2e/Directory.aspx", ""},
		{"/Request.aspx::%24DATA", ""},
		{"/Request.aspx", "cmd=whoami"}, // a command-looking param without any exploit shape
	}
	for _, shape := range shapes {
		r := cveRequest("GET", shape.path, shape.query)
		if _, hit := s.cveInspect(r); hit {
			t.Fatalf("ordinary shape %q?%q classified as a CVE hit", shape.path, shape.query)
		}
	}
	// The ARTEX round's raw parsing probes must not match either.
	for _, extra := range []string{"Translate", "X-HTTP-Method-Override"} {
		r := cveRequest("GET", "/Request.aspx::%24DATA", "")
		r.Header.Set(extra, "f")
		if _, hit := s.cveInspect(r); hit {
			t.Fatalf("parsing probe with %s classified as a CVE hit", extra)
		}
	}
}

func TestCVESnippetIsBoundedAndPrintable(t *testing.T) {
	s := newCVETestServer(t)
	raw := nemesiisPoCPath("9f3ab2c1") + strings.Repeat("\u2028x", 200)
	r := cveRequest("GET", raw, "")
	r.Header.Set("User-Agent", strings.Repeat("u", 300))
	cve, hit := s.cveInspect(r)
	if !hit {
		t.Fatal("not classified")
	}
	if len(cve.Snip) > 170 {
		t.Fatalf("snippet too long: %d", len(cve.Snip))
	}
	for _, c := range cve.Snip {
		if (c < 0x20 || c > 0x7e) && c != '?' {
			t.Fatalf("non-printable %q in snippet", c)
		}
	}
}

func TestNemesIISTelemetryRecorded(t *testing.T) {
	s := newCVETestServer(t)
	r := cveRequest("GET", nemesiisPoCPath("aa11bb22"), "")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)

	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.visitors) != 1 {
		t.Fatalf("want 1 visitor, got %d", len(s.visitors))
	}
	for _, v := range s.visitors {
		found := false
		for _, a := range v.tracker.toolActions {
			if a.Category == "iis-cve" && strings.Contains(a.Action, cveNemesIIS) {
				found = true
			}
		}
		if !found {
			t.Fatal("no iis-cve tool action recorded for the PoC request")
		}
	}
}

func TestRosterManagerConsistency(t *testing.T) {
	// A person's line manager never changes between their own requests: the
	// directory, the detail page and every approval must agree.
	seen := map[string]string{}
	for _, row := range hrRoster {
		if first, ok := seen[row.name]; ok {
			if first != row.manager {
				t.Errorf("%s: roster manager %q disagrees with %q on an earlier row", row.name, row.manager, first)
			}
			continue
		}
		seen[row.name] = row.manager
	}
}

func TestDeputyApprovalsAlwaysLabelled(t *testing.T) {
	// Every approval whose owner is not the employee's line manager must be
	// a deputy approval, and every deputy approval must carry the label's
	// underlying flag (the template renders " (deputy)" from it).
	now := time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)
	entries, _ := hrRegister(now, hrCurrentPayday(now))
	deputies := map[string]bool{}
	for _, team := range []string{"Operations", "Finance", "Engineering", "Sales", "Customer Support", "Facilities"} {
		deputies[hrDeputies[team]] = true
	}
	approved := 0
	for _, e := range entries {
		if e.Status != "Approved" && e.Status != "Paid" && e.Status != "Rejected" {
			continue
		}
		approved++
		if e.Approver != e.Manager {
			if !e.Deputy || !deputies[e.Approver] {
				t.Errorf("HR-%s: %q approved but is neither %q's line manager nor a labelled deputy (Deputy=%v)", e.ID, e.Approver, e.Name, e.Deputy)
			}
			continue
		}
		if e.Deputy && e.Approver == e.Manager {
			t.Errorf("HR-%s: deputy flag set but approver %q is the line manager", e.ID, e.Approver)
		}
	}
	if approved < 40 {
		t.Fatalf("suspiciously few approved entries: %d", approved)
	}
}
