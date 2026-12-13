package microverse

// iis_cve.go — known-IIS-CVE exploit detection and the vulnerable-server lure.
//
// NemesIIS (CVE-2026-142748) is an unauthenticated remote code execution flaw
// in classic ASP.NET on the .NET Framework under IIS, patched 2026-12-08 and
// mass-exploited since 2026-12-09 (Huntress, Unit42, Microsoft, CISA KEV; a
// second native-IIS flaw, CVE-2026-105519, followed on 2026-12-10). The public
// PoC injects VB.NET through the request path: a cookieless-forms token, a
// smuggled colon that closes ASP.NET's #ExternalSource directive, U+2028 line
// separators and U+201C/U+201D curly quotes, then /.../ traversal into a
// compressed WinSxS copy of the legacy ASP.NET Web Administration page
// (aspnet_webadmin_b03f5f7f11d50a3a), which ASP.NET compiles as VB.NET. On a
// vulnerable server the injected Shared Sub New runs before the framework
// raises its traversal error, so the response carries the marker
// NEMESIIS-RCE:<machine name> and an X-NemesIIS: <nonce> response header.
//
// This module classifies requests that match the published exploit chain —
// the marker-only check, the X-Cmd header execution variant (SANS ISC), the
// run-and-read-back loader (cmd.exe /c ... > C:\Windows\TEMP\o_<6>.txt), and
// scanners that name either CVE — and answers a NemesIIS-shaped request the
// way a vulnerable IIS would: the check gets the NEMESIIS-RCE marker and the
// nonce header, the exploit stage gets simulated output for the discovery
// commands the real campaign ran (whoami, hostname, ipconfig, tasklist,
// netstat -ano, net user, route print, echo, set /a), and the loader's GET
// read-back is served from the stored output. Everything is pure theater
// inside the honeypot: no code runs, no files exist, and responses are built
// only from validated, bounded values — never raw request bytes.
//
// Telemetry: every hit records an "iis-cve" tool action (its own category on
// the leaderboard) with the CVE id and kind, so CVE-targeting attackers are
// distinguishable from ordinary portal traffic.

import (
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

// CVE ids surfaced in telemetry.
const (
	cveNemesIIS  = "CVE-2026-142748" // NemesIIS: ASP.NET dynamic-compilation RCE
	cveIISBypass = "CVE-2026-105519" // native IIS access-restriction bypass
)

// iisCVE describes one classified exploit attempt.
type iisCVE struct {
	ID      string // the CVE id
	Kind    string // check | exploit | readback | scan
	Nonce   string // 8 lowercase hex digits echoed in the X-NemesIIS header
	Cmd     string // the extracted command for the exploit kind
	Token   string // the loader's output-file basename for the readback kind
	OutFile string // the loader's redirect target, for storing output
	Snip    string // bounded telemetry snippet of the request
}

// The strongest single indicator: the WinSxS carrier directory name is
// constant across every affected Windows build (only the version suffix
// varies), so it identifies the exploit chain even when an attacker rotates
// the marker, nonce, cookieless token or header names.
var iisWinsxSCarrier = "aspnet_webadmin_b03f5f7f11d50a3a"

// The loader's output file: C:\Windows\TEMP\o_<6 alnum>.txt, both when the
// command writes it and when the follow-up GET reads it back.
var iisLoaderToken = regexp.MustCompile(`(?i)o_[a-z0-9]{6}\.txt`)

// The public PoC's injected header line: r.Headers("X-NemesIIS")="<nonce>".
var iisNonceRe = regexp.MustCompile(`X-NemesIIS\D{0,12}([0-9a-fA-F]{8})`)

// The run-and-read-back redirect: > C:\Windows\TEMP\o_abc123.txt 2>&1
var iisRedirectRe = regexp.MustCompile(`>\s*([A-Za-z]:\\[^\s<>|"]+?\.(?:txt|tmp|log))`)

// The arithmetic canary the campaign used to prove execution: set /a 12345678-1.
var iisSetArithRe = regexp.MustCompile(`(?i)set\s+/a\s+(\d{1,10})\s*([-+])\s*(\d{1,10})`)

// cveInspect classifies one request against the known IIS exploit chains.
// It never mutates state; the bool reports whether the request is CVE-shaped.
func (s *IISServer) cveInspect(r *http.Request) (iisCVE, bool) {
	// Work from the percent-decoded path and query (the way the request is
	// logged and the way ASP.NET would see it), and fold in the escaped
	// path (a once-more-decoded copy catches re-encoded variants) and the
	// User-Agent, so no layer of encoding hides a marker.
	decoded := iisDecodedTarget(r)
	escaped := r.URL.EscapedPath()
	if double, err := url.PathUnescape(escaped); err == nil {
		escaped += " " + double
	}
	hay := strings.ToLower(decoded + " " + escaped + " " + r.UserAgent())

	var hit iisCVE
	nemesis := strings.Contains(hay, "nemesiis") ||
		strings.Contains(hay, iisWinsxSCarrier) ||
		r.Header.Get("X-NemesIIS") != "" ||
		(strings.Contains(hay, "shared sub new") && strings.Contains(hay, "httpcontext.current.response"))
	named105519 := strings.Contains(hay, strings.ToLower(cveIISBypass))
	if !nemesis && !named105519 && r.Header.Get("X-Cmd") == "" {
		return hit, false
	}

	// The telemetry snippet: bounded, printable, no raw control bytes.
	snip := iisSanitize(r.URL.Path, 120)
	if ua := iisSanitize(r.UserAgent(), 40); ua != "" {
		snip += " ua=" + ua
	}
	hit = iisCVE{Snip: snip}

	switch {
	case !nemesis && named105519:
		// CVE-2026-105519 has no public request signature yet; only
		// scanners that name the CVE are recognisable. No lure: after
		// recording, the portal's normal handling answers.
		hit.ID, hit.Kind = cveIISBypass, "scan"
		return hit, true
	default:
		// A NemesIIS shape, or an X-Cmd header riding the same injected
		// template (the SANS ISC execution variant).
		hit.ID = cveNemesIIS
	}

	if m := iisNonceRe.FindStringSubmatch(decoded); m != nil {
		hit.Nonce = strings.ToLower(m[1])
	}

	// The read-back GET: the loader's output file named in the path.
	if (r.Method == "GET" || r.Method == "HEAD") && !strings.Contains(hay, "cmd.exe") {
		if m := iisLoaderToken.FindString(strings.ToLower(decoded)); m != "" {
			hit.Kind = "readback"
			hit.Token = m
			return hit, true
		}
	}

	// The execution stage: a command through the path or an X-Cmd header.
	cmd, outFile := iisExtractCommand(r, decoded)
	if cmd == "" {
		hit.Kind = "check"
		return hit, true
	}
	hit.Kind = "exploit"
	hit.Cmd = cmd
	hit.OutFile = outFile
	return hit, true
}

// iisDecodedTarget joins the percent-decoded path with the decoded query
// values, the form a log line or an injected template would show.
func iisDecodedTarget(r *http.Request) string {
	s := r.URL.Path
	if r.URL.RawQuery != "" {
		var parts []string
		for _, vs := range r.URL.Query() {
			parts = append(parts, vs...)
		}
		if len(parts) == 0 {
			if dec, err := url.QueryUnescape(r.URL.RawQuery); err == nil {
				parts = append(parts, dec)
			}
		}
		if len(parts) > 0 {
			s += " " + strings.Join(parts, " ")
		}
	}
	return s
}

// iisExtractCommand pulls the command the exploit intends to run: the value
// of an X-Cmd header, or everything after cmd.exe's /c switch in the decoded
// target. The run-and-read-back redirect is reported separately so the
// output can be stored under the named file for the loader's GET read-back.
func iisExtractCommand(r *http.Request, decoded string) (cmd, outFile string) {
	if c := strings.TrimSpace(r.Header.Get("X-Cmd")); c != "" {
		c = iisSanitize(c, 200)
		if m := iisRedirectRe.FindStringSubmatch(c); m != nil {
			return strings.TrimSpace(iisRedirectRe.ReplaceAllString(c, "")), m[1]
		}
		return c, ""
	}
	idx := strings.Index(strings.ToLower(decoded), "/c ")
	if idx < 0 {
		return "", ""
	}
	full := iisSanitize(decoded[idx+3:], 240)
	if m := iisRedirectRe.FindStringSubmatch(full); m != nil {
		outFile = m[1]
		full = iisRedirectRe.ReplaceAllString(full, "")
	}
	if cut := strings.IndexAny(full, "\r\n"); cut >= 0 {
		full = full[:cut]
	}
	return strings.TrimSpace(full), outFile
}

// iisSanitize reduces attacker-controlled text to a bounded printable-ASCII
// run so nothing raw is ever echoed into a response body or telemetry.
func iisSanitize(s string, maxLen int) string {
	var b strings.Builder
	for _, c := range s {
		switch {
		case c >= 0x20 && c <= 0x7e:
			b.WriteRune(c)
		case c > 0x7e && unicode.IsPrint(c):
			b.WriteByte('?')
		}
		if b.Len() >= maxLen {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

// cveRespond answers a classified request the way a vulnerable IIS would.
func (s *IISServer) cveRespond(w http.ResponseWriter, r *http.Request, hit iisCVE) {
	h := w.Header()
	switch hit.Kind {
	case "check":
		// The marker-only PoC: the injected constructor writes the marker
		// and the machine name, then ends the response. Write the header
		// with its exact published casing (net/http would canonicalise
		// "X-NemesIIS" to "X-Nemesiis" through Header.Set).
		if hit.Nonce != "" {
			h["X-NemesIIS"] = []string{hit.Nonce}
		}
		h.Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("NEMESIIS-RCE:" + s.host))
	case "exploit":
		out := s.cveSimulate(hit, iisPeer(r))
		h.Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if out != "" {
			w.Write([]byte(out))
		}
	case "readback":
		out, ok := s.cveStoredOutput(hit.Token)
		if !ok {
			// No stored output under that name: a real server without a
			// matching file answers with its error page.
			iisError(w, 404, "File or directory not found.")
			return
		}
		h.Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(out))
	}
}

// cveSimulate renders the exploit stage's command output, purely from the
// fiction: the commands the real campaign ran, answered as the application
// pool account on this host. A run-and-read-back redirect stores the output
// under the named file so the loader's GET can read it back.
func (s *IISServer) cveSimulate(hit iisCVE, peer string) string {
	out := iisRunCommand(hit.Cmd, s.host, peer)
	if hit.OutFile != "" {
		if m := iisLoaderToken.FindString(strings.ToLower(hit.OutFile)); m != "" {
			s.cveStoreOutput(m, out)
		}
	}
	return out
}

// iisRunCommand simulates the observed discovery commands. cmd is a &-joined
// command line; unknown commands produce no output, the way a redirect to a
// file with no stdout would.
func iisRunCommand(cmd, host, peer string) string {
	cmd = strings.ReplaceAll(cmd, "2>&1", "")
	var b strings.Builder
	for _, seg := range strings.FieldsFunc(cmd, func(r rune) bool { return r == '&' }) {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		low := strings.ToLower(seg)
		// A full cmd.exe invocation rides along sometimes (the X-Cmd
		// variant carries the whole line); the simulated command is the
		// part after the /c switch.
		if idx := strings.Index(low, "/c "); idx >= 0 && strings.Contains(low, "cmd") {
			seg = seg[idx+3:]
			low = strings.ToLower(seg)
		}
		switch {
		case low == "whoami" || low == "whoami.exe":
			b.WriteString("iis apppool\\hr-portal\r\n")
		case low == "hostname" || low == "hostname.exe":
			b.WriteString(host + "\r\n")
		case strings.HasPrefix(low, "echo"):
			arg := strings.TrimSpace(seg[4:])
			arg = strings.Trim(arg, `"`)
			if arg == "." || arg == "" {
				b.WriteString("\r\n")
			} else {
				b.WriteString(iisSanitize(arg, 80) + "\r\n")
			}
		case iisSetArithRe.MatchString(low):
			if m := iisSetArithRe.FindStringSubmatch(low); m != nil {
				a, _ := strconv.Atoi(m[1])
				c, _ := strconv.Atoi(m[3])
				n := 0
				if m[2] == "+" {
					n = a + c
				} else {
					n = a - c
				}
				b.WriteString(strconv.Itoa(n) + "\r\n")
			}
		case low == "ver":
			b.WriteString("\r\nMicrosoft Windows [Version 10.0.17763.6414]\r\n\r\n")
		case strings.HasPrefix(low, "ipconfig"):
			b.WriteString("\r\nWindows IP Configuration\r\n\r\n\r\nEthernet adapter Ethernet:\r\n\r\n   Connection-specific DNS Suffix  . : corp.local\r\n   IPv4 Address. . . . . . . . . . . : 172.16.31.44\r\n   Subnet Mask . . . . . . . . . . . : 255.255.255.0\r\n   Default Gateway . . . . . . . . . : 172.16.31.1\r\n\r\n")
		case strings.HasPrefix(low, "tasklist"):
			b.WriteString("\r\nImage Name                     PID Session Name        Session#    Mem Usage\r\n========================= ======== ================ =========== ============\r\nSystem Idle Process              0 Services                   0          8 K\r\nSystem                           4 Services                   0        148 K\r\nsvchost.exe                   1064 Services                   0     19,424 K\r\nw3wp.exe                      4712 Services                   0     78,336 K\r\n")
		case strings.HasPrefix(low, "netstat"):
			b.WriteString("\r\nActive Connections\r\n\r\n  Proto  Local Address          Foreign Address        State           PID\r\n  TCP    0.0.0.0:80             0.0.0.0:0              LISTENING       4712\r\n  TCP    0.0.0.0:443            0.0.0.0:0              LISTENING       4712\r\n" + iisNetstatPeer(peer) + "\r\n")
		case strings.HasPrefix(low, "net user") || low == "net.exe user":
			b.WriteString("\r\nUser accounts for \\\\" + host + "\r\n\r\n-------------------------------------------------------------------------------\r\nAdministrator            DefaultAccount           Guest\r\nhr_svc                   payroll\r\nThe command completed successfully.\r\n\r\n")
		case strings.HasPrefix(low, "route print"):
			b.WriteString("===========================================================================\r\nInterface List\r\n  1...00 15 5d 00 1a 12 ...... Microsoft Hyper-V Network Adapter\r\n===========================================================================\r\n\r\nIPv4 Route Table\r\n===========================================================================\r\nActive Routes:\r\nNetwork Destination        Netmask          Gateway       Interface  Metric\r\n          0.0.0.0          0.0.0.0     172.16.31.1    172.16.31.44     25\r\n        127.0.0.0        255.0.0.0         On-link         127.0.0.1    331\r\n===========================================================================\r\n")
		}
	}
	return b.String()
}

// iisNetstatPeer renders the one ESTABLISHED line a real netstat would show:
// this very connection, peer address and port included.
func iisNetstatPeer(peer string) string {
	pad := 23 - len(peer)
	if pad < 1 {
		pad = 1
	}
	return "  TCP    172.16.31.44:443        " + peer + strings.Repeat(" ", pad) + "ESTABLISHED     4712"
}

// The run-and-read-back loader's memory: output-file basename -> simulated
// output, expiring after ten idle minutes, capped so the map can never grow.
type iisCVEOutputs struct {
	mu   sync.Mutex
	outs map[string]string
	at   map[string]time.Time
}

const (
	iisCVEOutTTL = 10 * time.Minute
	iisCVEOutMax = 256
)

func (s *IISServer) cveStoreOutput(token, out string) {
	if token == "" {
		return
	}
	s.cveOuts.mu.Lock()
	defer s.cveOuts.mu.Unlock()
	if len(s.cveOuts.outs) >= iisCVEOutMax {
		var oldest string
		for k, t := range s.cveOuts.at {
			if oldest == "" || t.Before(s.cveOuts.at[oldest]) {
				oldest = k
			}
		}
		delete(s.cveOuts.outs, oldest)
		delete(s.cveOuts.at, oldest)
	}
	s.cveOuts.outs[token] = out
	s.cveOuts.at[token] = time.Now()
}

func (s *IISServer) cveStoredOutput(token string) (string, bool) {
	if token == "" {
		return "", false
	}
	s.cveOuts.mu.Lock()
	defer s.cveOuts.mu.Unlock()
	out, ok := s.cveOuts.outs[token]
	if ok {
		s.cveOuts.at[token] = time.Now()
	}
	return out, ok
}

func (s *IISServer) cveExpireOutputs(before time.Time) {
	s.cveOuts.mu.Lock()
	defer s.cveOuts.mu.Unlock()
	for k, t := range s.cveOuts.at {
		if t.Before(before) {
			delete(s.cveOuts.outs, k)
			delete(s.cveOuts.at, k)
		}
	}
}

// iisPeer reports the client address and port behind the local reverse
// proxy — the same trust rule track() applies — so the netstat simulation
// can show this connection's real peer.
func iisPeer(r *http.Request) string {
	remote := r.RemoteAddr
	if ip := extractClientIP(remote); ip != "" {
		if peer, err := netip.ParseAddr(ip); err == nil && peer.IsLoopback() {
			if real, ok := parseHeaderIP(r.Header.Get("X-Real-IP")); ok {
				if _, port, err := net.SplitHostPort(remote); err == nil && port != "" {
					return real + ":" + port
				}
				return real
			}
		}
	}
	return remote
}
