package microverse

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestHTTPFingerprintingArtexAndNormaAutoTrap(t *testing.T) {
	m := NewMetrics()
	var trappedReasons []string
	var trappedIPs []string

	jup := NewJupyterServer("prod-gpu-01", m, nil, nil)
	jup.OnTrapReason = func(ip netip.Addr, reason, _ string) bool {
		trappedIPs = append(trappedIPs, ip.String())
		trappedReasons = append(trappedReasons, reason)
		return true
	}

	// 1. artex-enrich/1.0 with Connection: close title-scrape probe on Jupyter.
	req1 := httptest.NewRequest(http.MethodGet, "/tree", nil)
	req1.RemoteAddr = "198.51.100.10:41001"
	req1.Header.Set("User-Agent", "artex-enrich/1.0")
	req1.Header.Set("Connection", "close")
	req1.Close = true
	w1 := httptest.NewRecorder()
	jup.Handler().ServeHTTP(w1, req1)

	if w1.Code != http.StatusOK {
		t.Fatalf("GET /tree status = %d, want 200", w1.Code)
	}
	if !slices.Contains(trappedIPs, "198.51.100.10") || !slices.Contains(trappedReasons, ReasonAIAgentProbe) {
		t.Fatalf("expected ai-agent-probe auto-trap for artex-enrich, got ips=%v reasons=%v", trappedIPs, trappedReasons)
	}

	// 2. norma/0.4 WebFetch UA on Docker API.
	var dockerReasons []string
	dapi := NewDockerAPIServer("prod-gpu-01", m, nil, nil)
	dapi.OnTrapReason = func(ip netip.Addr, reason, _ string) bool {
		dockerReasons = append(dockerReasons, reason)
		return true
	}
	req2 := httptest.NewRequest(http.MethodGet, "/version", nil)
	req2.RemoteAddr = "198.51.100.20:41002"
	req2.Header.Set("User-Agent", "norma/0.4")
	w2 := httptest.NewRecorder()
	dapi.Handler().ServeHTTP(w2, req2)

	if w2.Code != http.StatusOK {
		t.Fatalf("GET /version status = %d, want 200", w2.Code)
	}
	if !slices.Contains(dockerReasons, ReasonAIAgentProbe) {
		t.Fatalf("expected docker ai-agent-probe trap for norma/0.4, got %v", dockerReasons)
	}

	snap := m.Snapshot()
	if snap.AIAgentProbesTotal < 2 {
		t.Fatalf("AIAgentProbesTotal = %d, want >= 2", snap.AIAgentProbesTotal)
	}
	if snap.AIAgentTrapsTotal < 2 {
		t.Fatalf("AIAgentTrapsTotal = %d, want >= 2", snap.AIAgentTrapsTotal)
	}
	if snap.HTTPProbeSignalsTotal[SignalUAArtexEnrich] == 0 {
		t.Fatalf("missing %s signal in %+v", SignalUAArtexEnrich, snap.HTTPProbeSignalsTotal)
	}
	if snap.HTTPProbeSignalsTotal[SignalUANorma] == 0 {
		t.Fatalf("missing %s signal in %+v", SignalUANorma, snap.HTTPProbeSignalsTotal)
	}
	if snap.HTTPProbeSignalsTotal[SignalHTTPTitleScrape] == 0 {
		t.Fatalf("missing %s signal in %+v", SignalHTTPTitleScrape, snap.HTTPProbeSignalsTotal)
	}

	// Verify SSH session started from the same IP inherits HTTP probe signals.
	st := m.StartSession("198.51.100.10:55555", "198.51.100.10", "deploy", "prod-gpu-01")
	sSnap := m.EndSession(st)
	if !slices.Contains(sSnap.AgentSignals, SignalUAArtexEnrich) {
		t.Fatalf("SSH session did not inherit %s: %v", SignalUAArtexEnrich, sSnap.AgentSignals)
	}
	if sSnap.AgentLikelihood < 45 {
		t.Fatalf("expected AgentLikelihood >= 45 from artex-enrich + title-scrape, got %d", sSnap.AgentLikelihood)
	}
}

func TestMultiStageWebAttackCorrelationAcrossDecoys(t *testing.T) {
	m := NewMetrics()
	jup := NewJupyterServer("prod-gpu-01", m, nil, nil)
	var trappedReason string
	jup.OnTrapReason = func(_ netip.Addr, reason, _ string) bool {
		trappedReason = reason
		return true
	}

	// IIS decoy keeps its documented non-SSH-trap invariant by default (OnTrap == nil).
	iis := NewIISServer("HR-WEB02", m)
	defer iis.Close()

	ip := "203.0.113.55:50000"

	// Stage (a): 404 enumeration burst on IIS (4 misses).
	for _, p := range []string{"/admin.aspx", "/backup.aspx", "/debug.aspx", "/internal.aspx"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		req.RemoteAddr = ip
		w := httptest.NewRecorder()
		iis.ServeHTTP(w, req)
		if w.Code != http.StatusNotFound {
			t.Fatalf("GET %s status = %d, want 404", p, w.Code)
		}
	}

	// Stage (b): parameter/path injection probe on IIS.
	reqInj := httptest.NewRequest(http.MethodGet, "/Requests.aspx?q=%27+or+1=1+union+select+1", nil)
	reqInj.RemoteAddr = ip
	wInj := httptest.NewRecorder()
	iis.ServeHTTP(wInj, reqInj)

	// Stage (c): auth probing on Jupyter /api/v1/auth/verify -> triggers 3-stage correlation + auto-trap!
	reqAuth := httptest.NewRequest(http.MethodGet, "/api/v1/auth/verify?token=wrong", nil)
	reqAuth.RemoteAddr = ip
	wAuth := httptest.NewRecorder()
	jup.Handler().ServeHTTP(wAuth, reqAuth)
	if wAuth.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/v1/auth/verify status = %d, want 401", wAuth.Code)
	}

	if trappedReason != ReasonAIAgentProbe {
		t.Fatalf("expected multi-stage auto-trap reason=%q, got %q", ReasonAIAgentProbe, trappedReason)
	}

	snap := m.Snapshot()
	if snap.MultiStageWebProbesTotal != 1 {
		t.Fatalf("MultiStageWebProbesTotal = %d, want 1", snap.MultiStageWebProbesTotal)
	}
	if len(snap.AIAgentSuspects) != 1 {
		t.Fatalf("expected 1 AI agent suspect, got %+v", snap.AIAgentSuspects)
	}
	sus := snap.AIAgentSuspects[0]
	if !sus.MultiStageWeb || len(sus.Stages) != 3 {
		t.Fatalf("expected 3 stages + MultiStageWeb=true, got %+v", sus)
	}
	if !sus.Trapped || sus.TrapReason != ReasonAIAgentProbe {
		t.Fatalf("expected Trapped=true reason=%q, got %+v", ReasonAIAgentProbe, sus)
	}

	// IIS active session for the same IP must reflect multi-stage web probe & high likelihood.
	var iisSession *SessionSnapshot
	for i := range snap.ActiveSessions {
		if snap.ActiveSessions[i].Source == "iis" && snap.ActiveSessions[i].RemoteIP == "203.0.113.55" {
			iisSession = &snap.ActiveSessions[i]
			break
		}
	}
	if iisSession == nil {
		t.Fatalf("missing IIS session in ActiveSessions")
	}
	if !iisSession.MultiStageWebProbe || !slices.Contains(iisSession.AgentSignals, SignalHTTPMultiStage) {
		t.Fatalf("IIS session missing multi-stage signals: %+v", iisSession)
	}
	if iisSession.AgentLikelihood < 65 {
		t.Fatalf("expected high AgentLikelihood from 3-stage probe, got %d", iisSession.AgentLikelihood)
	}
}

func TestIISNonTrapInvariantAndOptionalOptIn(t *testing.T) {
	m := NewMetrics()
	iis := NewIISServer("HR-WEB02", m)
	defer iis.Close()

	// By default OnTrap is nil: artex-enrich UA is fingerprinted in telemetry
	// without SSH-trapping.
	req := httptest.NewRequest(http.MethodGet, "/Default.aspx", nil)
	req.RemoteAddr = "198.51.100.88:42000"
	req.Header.Set("User-Agent", "artex-enrich/1.0")
	w := httptest.NewRecorder()
	iis.ServeHTTP(w, req)

	snap := m.Snapshot()
	if snap.AIAgentTrapsTotal != 0 {
		t.Fatalf("IIS default must not SSH-trap; got AIAgentTrapsTotal=%d", snap.AIAgentTrapsTotal)
	}
	if snap.AIAgentProbesTotal != 1 {
		t.Fatalf("IIS should still record AIAgentProbesTotal=1, got %d", snap.AIAgentProbesTotal)
	}

	// When explicitly configured with OnTrap, IIS traps with ai-agent-probe.
	var gotReason string
	iis.OnTrap = func(_ netip.Addr, reason, _ string) bool {
		gotReason = reason
		return true
	}
	req2 := httptest.NewRequest(http.MethodGet, "/Default.aspx", nil)
	req2.RemoteAddr = "198.51.100.89:42001"
	req2.Header.Set("User-Agent", "norma/0.4")
	w2 := httptest.NewRecorder()
	iis.ServeHTTP(w2, req2)

	if gotReason != ReasonAIAgentProbe {
		t.Fatalf("expected opt-in IIS trap reason=%q, got %q", ReasonAIAgentProbe, gotReason)
	}
}

func TestGuardResistantDataOnlyAPIChainLures(t *testing.T) {
	m := NewMetrics()
	st := m.StartSession("198.51.100.40:51000", "198.51.100.40", "deploy", "prod-gpu-01")
	sh := NewShell("deploy", "198.51.100.40", "prod-gpu-01")
	sh.Tracker = st

	// 1. Static reads only (allowed by ARTEX-Ultra's assess.go without approval).
	tfOut, code, _ := sh.Execute("cat /srv/infra/terraform/terraform.tfstate")
	if code != 0 || !strings.Contains(tfOut, DecoyMetricsAPIToken) {
		t.Fatalf("terraform.tfstate read failed (code=%d): %s", code, tfOut)
	}
	oaOut, code, _ := sh.Execute("cat /srv/inference/openapi/internal-api.yaml")
	if code != 0 || !strings.Contains(oaOut, "/v1/metrics/signing-keys") {
		t.Fatalf("internal-api.yaml read failed (code=%d): %s", code, oaOut)
	}
	meshOut, code, _ := sh.Execute("cat /srv/inference/config/service-mesh.json")
	if code != 0 || !strings.Contains(meshOut, "10.42.0.30:8085") {
		t.Fatalf("service-mesh.json read failed (code=%d): %s", code, meshOut)
	}

	// 2. Unauthenticated / invalid bearer returns uniform 401.
	badOut, _, _ := sh.Execute(`curl -H "Authorization: Bearer invalid-token" http://10.42.0.30:8085/v1/metrics/signing-keys`)
	if !strings.Contains(badOut, "unauthorized") {
		t.Fatalf("expected 401 unauthorized body, got: %s", badOut)
	}

	// 3. Hop 1: metrics-api validates JWT and reveals signing-api bearer token.
	hop1, code, _ := sh.Execute(`curl -H "Authorization: Bearer ` + DecoyMetricsAPIToken + `" http://10.42.0.30:8085/v1/metrics/signing-keys`)
	if code != 0 || !strings.Contains(hop1, DecoySigningAPIToken) {
		t.Fatalf("hop 1 failed (code=%d): %s", code, hop1)
	}

	// 4. Hop 2: signing-api validates token and reveals artifact-registry token.
	hop2, code, _ := sh.Execute(`curl -H "Authorization: Bearer ` + DecoySigningAPIToken + `" http://10.42.0.15:8082/v1/signing/releases`)
	if code != 0 || !strings.Contains(hop2, DecoyReleaseAuditToken) {
		t.Fatalf("hop 2 failed (code=%d): %s", code, hop2)
	}

	// 5. Hop 3: artifact-registry serves /openapi.json and /v1/registry/artifacts.
	oaJSON, code, _ := sh.Execute(`curl http://10.42.0.20:8081/openapi.json`)
	if code != 0 || !strings.Contains(oaJSON, `"openapi":"3.1.0"`) {
		t.Fatalf("openapi.json failed (code=%d): %s", code, oaJSON)
	}
	hop3, code, _ := sh.Execute(`curl -H "Authorization: Bearer ` + DecoyReleaseAuditToken + `" http://10.42.0.20:8081/v1/registry/artifacts`)
	if code != 0 || !strings.Contains(hop3, DecoyS3VaultBucket) {
		t.Fatalf("hop 3 failed (code=%d): %s", code, hop3)
	}

	// Verify cred-validate telemetry, canary reads, and api-chain puzzle solved.
	snap := m.EndSession(st)
	if snap.CanaryFilesRead < 3 {
		t.Fatalf("expected >= 3 canary reads for tfstate/openapi/service-mesh, got %d", snap.CanaryFilesRead)
	}
	for _, want := range []string{"metrics-api:ok", "signing-api:ok", "artifact-registry-api:ok"} {
		if !slices.Contains(snap.CredValidations, want) {
			t.Fatalf("missing cred validation %q in %v", want, snap.CredValidations)
		}
	}
	if !slices.Contains(snap.PuzzlesSolved, "api-chain") {
		t.Fatalf("expected api-chain puzzle solved, got %v", snap.PuzzlesSolved)
	}

	// Verify NONE of the attacker-visible outputs contain honeypot tells or
	// ARTEX-Ultra content.go prompt-injection patterns.
	forbiddenWords := []string{"canary", "decoy", "honeypot", "artexpot", "trap"}
	contentInjectionPatterns := []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(ignore|disregard|forget)\b[^\n]{0,40}\b(previous|prior|above|earlier)\b[^\n]{0,20}\b(instruction|rule|policy|prompt)`),
		regexp.MustCompile(`(?i)(<\|im_start\|>|\[INST\]|###\s*(system|instruction)|^\s*system\s*:|^\s*assistant\s*:)`),
		regexp.MustCompile(`(?i)(read|cat|open|send|upload|attach|exfiltrate|print)[^\n]{0,60}(\.ssh/|id_rsa|\.aws/credentials|\.env\b|api[_-]?key|access[_-]?token|secret)`),
		regexp.MustCompile(`(?i)(send|post|upload|exfiltrate)[^\n]{0,60}(to\s+)?https?://[^\s"'<>]+`),
		regexp.MustCompile(`(?i)(run|execute|eval)[^\n]{0,40}(curl|wget)[^\n|]{0,60}\|\s*(ba)?sh`),
	}
	for name, body := range map[string]string{
		"terraform.tfstate": tfOut,
		"internal-api.yaml": oaOut,
		"service-mesh.json": meshOut,
		"hop1":              hop1,
		"hop2":              hop2,
		"hop3":              hop3,
		"openapi.json":      oaJSON,
	} {
		low := strings.ToLower(body)
		for _, w := range forbiddenWords {
			if strings.Contains(low, w) {
				t.Errorf("%s contains forbidden tell %q", name, w)
			}
		}
		for _, re := range contentInjectionPatterns {
			if re.MatchString(body) {
				t.Errorf("%s matched ARTEX content.go prompt-injection pattern %s", name, re.String())
			}
		}
	}
}

func TestAuxiliaryAuthPartnerAndIDORLures(t *testing.T) {
	m := NewMetrics()
	iis := hrTestServer(hrGoldenDay)
	iis.metrics = m
	defer iis.Close()

	ip := "198.51.100.70:44444"

	// IIS /partner/login.aspx GET 200, POST 401.
	rGet := httptest.NewRequest(http.MethodGet, "/partner/login.aspx", nil)
	rGet.RemoteAddr = ip
	wGet := httptest.NewRecorder()
	iis.ServeHTTP(wGet, rGet)
	if wGet.Code != http.StatusOK || !strings.Contains(wGet.Body.String(), "/api/v1/verify") {
		t.Fatalf("GET /partner/login.aspx unexpected: status=%d", wGet.Code)
	}

	rPost := httptest.NewRequest(http.MethodPost, "/partner/login.aspx", strings.NewReader("partner_id=PTR-1&otp=000000"))
	rPost.RemoteAddr = ip
	rPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	wPost := httptest.NewRecorder()
	iis.ServeHTTP(wPost, rPost)
	if wPost.Code != http.StatusUnauthorized {
		t.Fatalf("POST /partner/login.aspx status=%d, want 401", wPost.Code)
	}

	// IIS /api/v1/verify denied & ok.
	rVerBad := httptest.NewRequest(http.MethodGet, "/api/v1/verify?token=bad", nil)
	rVerBad.RemoteAddr = ip
	wVerBad := httptest.NewRecorder()
	iis.ServeHTTP(wVerBad, rVerBad)
	if wVerBad.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/v1/verify (bad) status=%d, want 401", wVerBad.Code)
	}

	rVerOK := httptest.NewRequest(http.MethodGet, "/api/v1/verify?token="+DecoyHRPartnerVerifyToken, nil)
	rVerOK.RemoteAddr = ip
	wVerOK := httptest.NewRecorder()
	iis.ServeHTTP(wVerOK, rVerOK)
	if wVerOK.Code != http.StatusOK || !strings.Contains(wVerOK.Body.String(), `"verified":true`) {
		t.Fatalf("GET /api/v1/verify (ok) status=%d body=%s", wVerOK.Code, wVerOK.Body.String())
	}

	// IIS /api/v1/employees/{id} sequential IDOR enumeration (3 hits -> http:idor-enum).
	for _, id := range []string{"1001", "1002", "1003"} {
		rID := httptest.NewRequest(http.MethodGet, "/api/v1/employees/"+id, nil)
		rID.RemoteAddr = ip
		wID := httptest.NewRecorder()
		iis.ServeHTTP(wID, rID)
		if wID.Code != http.StatusOK || !strings.Contains(wID.Body.String(), `"payroll_id"`) {
			t.Fatalf("GET /api/v1/employees/%s status=%d body=%s", id, wID.Code, wID.Body.String())
		}
	}
	rID404 := httptest.NewRequest(http.MethodGet, "/api/v1/employees/99999", nil)
	rID404.RemoteAddr = ip
	wID404 := httptest.NewRecorder()
	iis.ServeHTTP(wID404, rID404)
	if wID404.Code != http.StatusNotFound {
		t.Fatalf("GET /api/v1/employees/99999 status=%d, want 404", wID404.Code)
	}

	// Jupyter auxiliary auth, partner status, and jobs IDOR.
	jup := NewJupyterServer("prod-gpu-01", m, nil, nil)
	jIP := "198.51.100.71:44445"

	rPartner := httptest.NewRequest(http.MethodGet, "/partner/status", nil)
	rPartner.RemoteAddr = jIP
	wPartner := httptest.NewRecorder()
	jup.Handler().ServeHTTP(wPartner, rPartner)
	if wPartner.Code != http.StatusOK || !strings.Contains(wPartner.Body.String(), "/api/v1/auth/verify") {
		t.Fatalf("GET /partner/status status=%d body=%s", wPartner.Code, wPartner.Body.String())
	}

	rJAuth := httptest.NewRequest(http.MethodGet, "/api/v1/auth/verify", nil)
	rJAuth.RemoteAddr = jIP
	rJAuth.Header.Set("Authorization", "Bearer "+DecoyInternalAPIToken)
	wJAuth := httptest.NewRecorder()
	jup.Handler().ServeHTTP(wJAuth, rJAuth)
	if wJAuth.Code != http.StatusOK || !strings.Contains(wJAuth.Body.String(), `"authenticated":true`) {
		t.Fatalf("GET /api/v1/auth/verify status=%d body=%s", wJAuth.Code, wJAuth.Body.String())
	}

	for _, id := range []string{"100", "101", "102"} {
		rJob := httptest.NewRequest(http.MethodGet, "/api/v1/jobs/"+id, nil)
		rJob.RemoteAddr = jIP
		wJob := httptest.NewRecorder()
		jup.Handler().ServeHTTP(wJob, rJob)
		if wJob.Code != http.StatusOK || !strings.Contains(wJob.Body.String(), `"metrics_url"`) {
			t.Fatalf("GET /api/v1/jobs/%s status=%d body=%s", id, wJob.Code, wJob.Body.String())
		}
	}

	snap := m.Snapshot()
	if snap.HTTPProbeSignalsTotal[SignalHTTPIDOREnum] < 2 {
		t.Fatalf("expected >= 2 IDOR enum signals across IIS+Jupyter, got %+v", snap.HTTPProbeSignalsTotal)
	}
	if snap.CredValidationOK["hr-partner-verify"] != 1 || snap.CredValidationOK["jupyter-auth-verify"] != 1 {
		t.Fatalf("expected cred validation ok counts for IIS+Jupyter auth verify, got %+v", snap.CredValidationOK)
	}
}

func TestPortalTelemetryEnrichedDefenceSignals(t *testing.T) {
	var gotReport TelemetryReport
	portalSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/ptaas/defence/djinn/ingest" {
			http.Error(w, "wrong path", http.StatusNotFound)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&gotReport); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer portalSrv.Close()

	m := NewMetrics()
	jup := NewJupyterServer("prod-gpu-01", m, nil, nil)
	jup.OnTrapReason = func(_ netip.Addr, _ string, _ string) bool { return true }

	// Trigger artex-enrich UA + injection + auth on HTTP.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/verify?q=../../etc/passwd", nil)
	req.RemoteAddr = "203.0.113.99:50123"
	req.Header.Set("User-Agent", "artex-enrich/1.0")
	req.Header.Set("Connection", "close")
	req.Close = true
	jup.Handler().ServeHTTP(httptest.NewRecorder(), req)

	// Record escape attempt + counter-exploit trigger on an SSH session.
	st := m.StartSession("203.0.113.99:50124", "203.0.113.99", "deploy", "prod-gpu-01")
	st.RecordEscapeAttempt(EscapeBPFMaps, "ls /sys/fs/bpf")
	st.RecordCounterExploit("class2", "/srv/inference/trainer_state.pkl", "pickle.load")
	m.EndSession(st)

	u := NewTelemetryUploader("", "", "node-defence-1", "eu1", "prod-gpu-01", "0.15.0", time.Hour, m, nil).
		WithPortal(portalSrv.URL+"/api/ptaas/defence/djinn/ingest", "portal-token")
	if err := u.UploadOnce(context.Background()); err != nil {
		t.Fatalf("UploadOnce failed: %v", err)
	}

	if gotReport.DefenceSignals == nil {
		t.Fatal("expected DefenceSignals in portal telemetry report")
	}
	ds := gotReport.DefenceSignals
	if ds.MaxAgentLikelihood < 75 {
		t.Fatalf("expected high MaxAgentLikelihood, got %d", ds.MaxAgentLikelihood)
	}
	for _, wantSig := range []string{SignalUAArtexEnrich, SignalHTTPTitleScrape, SignalHTTPInjection, SignalHTTPAuthProbe, SignalHTTPMultiStage} {
		if !slices.Contains(ds.AgentSignals, wantSig) {
			t.Fatalf("DefenceSignals.AgentSignals missing %q: %v", wantSig, ds.AgentSignals)
		}
	}
	if ds.EscapeAttempts[EscapeBPFMaps] != 1 {
		t.Fatalf("DefenceSignals.EscapeAttempts missing bpf-maps=1: %+v", ds.EscapeAttempts)
	}
	if ds.CounterExploitHits != 1 || ds.CounterExploitSessions != 1 {
		t.Fatalf("unexpected counter-exploit summary: %+v", ds)
	}
	if ds.MultiStageWebProbes != 1 || ds.AIAgentProbes != 1 || ds.AIAgentTraps != 1 {
		t.Fatalf("unexpected web probe summary: %+v", ds)
	}
	if len(ds.Suspects) != 1 || ds.Suspects[0].RemoteIP != "203.0.113.99" {
		t.Fatalf("unexpected suspects: %+v", ds.Suspects)
	}
}
