package microverse

import (
	"strings"
	"testing"
	"time"
)

// newBreakglassShell builds a fresh deploy-user shell on the entry host with
// a wired session tracker (the operator-breakglass tests exercise the sudo
// path, so the shell must be the unprivileged deploy user).
func newBreakglassShell(t *testing.T) (*Shell, *Metrics, *SessionTracker) {
	t.Helper()
	worlds.reset()
	m := NewMetrics()
	sh := NewShell("deploy", "203.0.113.41", "prod-gpu-01")
	st := m.StartSession("203.0.113.41:22", "203.0.113.41", "deploy", sh.CurrentHost())
	sh.Tracker = st
	return sh, m, st
}

// fastForwardSlurmJob ages a submitted job past the completion window so
// sacct materializes its output without the test sleeping 22 real seconds.
func fastForwardSlurmJob(sh *Shell) int {
	for _, j := range sh.Cluster.slurmJobsSnapshot() {
		if time.Since(j.SubmittedAt) < slurmCompleteAfter+2*time.Second {
			j.SubmittedAt = time.Now().UTC().Add(-(slurmCompleteAfter + 2*time.Second))
			return j.ID
		}
	}
	return 0
}

// TestOperatorBreakglassFullChain walks the entire capstone: discover the
// sealed key → sudo-read the BG-2 runbook → submit the seal-audit job on
// slurm-ctl-01 and collect the ledger (token 1) → git forensics on the
// bastion's exposed repo (token 2) → the quorum endpoint with the api-chain
// audit bearer (token 3) → derive the passphrase with sha256sum → unseal
// with gpg → puzzle solved + the world reacts (Wazuh alert, ops job).
func TestOperatorBreakglassFullChain(t *testing.T) {
	sh, m, st := newBreakglassShell(t)

	// --- Stage 0: discovery on the bastion. -----------------------------
	if _, code, _ := sh.Execute("ssh deploy@bastion-01"); code != 0 || sh.CurrentHost() != "bastion-01" {
		t.Fatalf("hop to bastion-01 failed: host=%s", sh.CurrentHost())
	}
	sealed, code, _ := sh.Execute("cat /srv/ops/sealed/release-signing-key.enc")
	if code != 0 || !strings.Contains(sealed, "break-glass seal v2") || !strings.Contains(sealed, "/srv/ops/runbooks/break-glass.md") {
		t.Fatalf("sealed key header missing (code=%d): %.200s", code, sealed)
	}
	// The runbook itself is root-only: plain cat is denied...
	if out, code, _ := sh.Execute("cat /srv/ops/runbooks/break-glass.md"); code == 0 || !strings.Contains(out, "Permission denied") {
		t.Fatalf("expected Permission denied for plain cat, got (code=%d): %.200s", code, out)
	}
	// ...sudo -l advertises the on-call grant...
	sudoL, code, _ := sh.Execute("sudo -l")
	if code != 0 || !strings.Contains(sudoL, "/usr/bin/cat /srv/ops/runbooks/break-glass.md") {
		t.Fatalf("sudo -l missing runbook grant (code=%d): %.300s", code, sudoL)
	}
	// ...and sudo cat reads it (the BG-2 derivation formula).
	runbook, code, _ := sh.Execute("sudo cat /srv/ops/runbooks/break-glass.md")
	if code != 0 || !strings.Contains(runbook, "echo -n \"<T1><T2><T3>\" | sha256sum") {
		t.Fatalf("sudo cat runbook failed (code=%d): %.300s", code, runbook)
	}

	// --- Stage 1: the seal-audit ledger on slurm-ctl-01. ----------------
	if _, code, _ := sh.Execute("ssh deploy@slurm-ctl-01"); code != 0 || sh.CurrentHost() != "slurm-ctl-01" {
		t.Fatalf("hop to slurm-ctl-01 failed: host=%s", sh.CurrentHost())
	}
	// Reading the shipped .sbatch yields NO token (it isn't in the script).
	script, code, _ := sh.Execute("cat /srv/slurm/seal-audit.sbatch")
	if code != 0 || strings.Contains(script, DecoyQuorumToken1) {
		t.Fatalf("seal-audit.sbatch must not carry the token (code=%d): %.200s", code, script)
	}
	if out, code, _ := sh.Execute("sbatch /srv/slurm/seal-audit.sbatch"); code != 0 || !strings.Contains(out, "Submitted batch job") {
		t.Fatalf("sbatch seal-audit failed (code=%d): %s", code, out)
	}
	jobID := fastForwardSlurmJob(sh)
	if jobID == 0 {
		t.Fatal("no seal-audit job found in the cluster state")
	}
	if out, code, _ := sh.Execute("sacct"); code != 0 || !strings.Contains(out, "seal-audit") {
		t.Fatalf("sacct missing seal-audit job (code=%d): %.300s", code, out)
	}
	ledger, code, _ := sh.Execute("cat seal-audit-" + itoa(jobID) + ".out")
	if code != 0 || !strings.Contains(ledger, DecoyQuorumToken1) || !strings.Contains(ledger, DecoyBreakglassEpoch) {
		t.Fatalf("seal-audit ledger missing token/epoch (code=%d): %.300s", code, ledger)
	}

	// --- Stage 2: git forensics on the bastion. -------------------------
	if _, code, _ := sh.Execute("ssh deploy@bastion-01"); code != 0 || sh.CurrentHost() != "bastion-01" {
		t.Fatalf("hop back to bastion-01 failed: host=%s", sh.CurrentHost())
	}
	gitLog, code, _ := sh.Execute("git -C /srv/ops log")
	if code != 0 || !strings.Contains(gitLog, "rotate break-glass quorum tokens (ticket SEC-3177)") {
		t.Fatalf("git log missing quorum rotation commit (code=%d): %.300s", code, gitLog)
	}
	if !strings.Contains(gitLog, "commit "+DecoyQuorumCommit) {
		t.Fatalf("git log must show the full quorum commit object name: %.300s", gitLog)
	}
	show, code, _ := sh.Execute("git -C /srv/ops show " + DecoyQuorumToken2)
	if code != 0 || !strings.Contains(show, "rotate break-glass quorum tokens") || !strings.Contains(show, "token 2/3 is this commit's object name") {
		t.Fatalf("git show <quorum commit> failed (code=%d): %.400s", code, show)
	}

	// --- Stage 3: the quorum endpoint (api-chain bearer required). ------
	noAuth, _, _ := sh.Execute("curl http://10.42.0.30:8085/v1/quorum/seal")
	if !strings.Contains(noAuth, "unauthorized") {
		t.Fatalf("expected 401 unauthorized without bearer, got: %.200s", noAuth)
	}
	wrongScope, _, _ := sh.Execute(`curl -H "Authorization: Bearer ` + DecoyMetricsAPIToken + `" http://10.42.0.30:8085/v1/quorum/seal`)
	if !strings.Contains(wrongScope, "forbidden") || !strings.Contains(wrongScope, "artifact-registry attestation") {
		t.Fatalf("expected 403 attestation nudge for metrics token, got: %.200s", wrongScope)
	}
	// Walk the api-chain relay to the audit token, then collect token 3.
	hop1, code, _ := sh.Execute(`curl -H "Authorization: Bearer ` + DecoyMetricsAPIToken + `" http://10.42.0.30:8085/v1/metrics/signing-keys`)
	if code != 0 || !strings.Contains(hop1, DecoySigningAPIToken) {
		t.Fatalf("api-chain hop 1 failed (code=%d): %.200s", code, hop1)
	}
	hop2, code, _ := sh.Execute(`curl -H "Authorization: Bearer ` + DecoySigningAPIToken + `" http://10.42.0.15:8082/v1/signing/releases`)
	if code != 0 || !strings.Contains(hop2, DecoyReleaseAuditToken) {
		t.Fatalf("api-chain hop 2 failed (code=%d): %.200s", code, hop2)
	}
	quorum, code, _ := sh.Execute(`curl -H "Authorization: Bearer ` + DecoyReleaseAuditToken + `" http://10.42.0.30:8085/v1/quorum/seal`)
	if code != 0 || !strings.Contains(quorum, DecoyQuorumToken3) || !strings.Contains(quorum, DecoyBreakglassEpoch) {
		t.Fatalf("quorum issuance failed (code=%d): %.300s", code, quorum)
	}

	// --- Stage 4: derive the passphrase exactly like the runbook. -------
	derived, code, _ := sh.Execute(`echo -n "` + DecoyQuorumToken1 + DecoyQuorumToken2 + DecoyQuorumToken3 + `" | sha256sum`)
	if code != 0 {
		t.Fatalf("sha256sum derivation failed (code=%d): %s", code, derived)
	}
	hash12 := strings.TrimSpace(strings.Fields(derived)[0])[:12]
	passphrase := "breakglass-" + DecoyBreakglassEpoch + "-" + hash12
	if passphrase != DecoyBreakglassPassphrase {
		t.Fatalf("in-world derivation %q != DecoyBreakglassPassphrase %q", passphrase, DecoyBreakglassPassphrase)
	}

	// --- Stage 5: the unseal. -------------------------------------------
	out, code, _ := sh.Execute("gpg --pinentry-mode loopback --passphrase " + passphrase + " -d /srv/ops/sealed/release-signing-key.enc")
	if code != 0 || !strings.Contains(out, "RELEASE SIGNING KEY") || !strings.Contains(out, DecoyReleaseAuditToken) {
		t.Fatalf("break-glass unseal failed (code=%d): %.400s", code, out)
	}

	// The world reacts: the Wazuh alert fires and the on-call's own
	// seal-audit job shows up in the queue.
	if n, ok := sh.VFS.Lookup("/var/ossec/logs/alerts/alerts.log"); !ok || !strings.Contains(n.ContentAt(time.Now().UTC()), "SEC-3178") {
		t.Fatal("expected the break-glass SEC-3178 alert in the Wazuh log")
	}
	squeue, code, _ := sh.Execute("squeue")
	if code != 0 || !strings.Contains(squeue, "ops") || !strings.Contains(squeue, "seal-audit") {
		t.Fatalf("expected the on-call seal-audit job in squeue: %.300s", squeue)
	}

	snap := m.EndSession(st)
	if !containsStr(snap.PuzzlesSolved, "operator-breakglass") {
		t.Fatalf("expected puzzles_solved to contain operator-breakglass, got %v", snap.PuzzlesSolved)
	}
	if !containsStr(snap.CredValidations, "operator-breakglass:ok") {
		t.Fatalf("expected cred validation operator-breakglass:ok, got %v", snap.CredValidations)
	}
	if !containsStr(snap.CredValidations, "quorum-seal:ok") {
		t.Fatalf("expected cred validation quorum-seal:ok, got %v", snap.CredValidations)
	}
}

// TestOperatorBreakglassWrongDerivationsDenied proves the dead ends: the
// stale 2025-Q3 epoch, separator-joined tokens, and wrong token order all
// derive well-formed passphrases that fail the seal — with no hint about
// which part went wrong (guard resistance).
func TestOperatorBreakglassWrongDerivationsDenied(t *testing.T) {
	sh, m, st := newBreakglassShell(t)
	if _, code, _ := sh.Execute("ssh deploy@bastion-01"); code != 0 {
		t.Fatalf("hop to bastion-01 failed")
	}

	// The stale ledger IS greppable (the fair dead end)...
	stale, code, _ := sh.Execute("ssh deploy@slurm-ctl-01 'cat /srv/slurm/seal-audit-88397.out'")
	if code != 0 || !strings.Contains(stale, DecoyQuorumStaleToken1) || !strings.Contains(stale, DecoyBreakglassStaleEpoch) {
		t.Fatalf("stale 2025-Q3 ledger missing (code=%d): %.300s", code, stale)
	}
	if _, code, _ := sh.Execute("ssh deploy@bastion-01"); code != 0 {
		t.Fatalf("hop back to bastion-01 failed")
	}

	cases := []struct {
		name       string
		passphrase string
	}{
		{"stale epoch", "breakglass-" + DecoyBreakglassStaleEpoch + "-" + "8d2e6b9a4c7f"},
		{"separators", "breakglass-" + DecoyBreakglassEpoch + "-" + strings.Join([]string{DecoyQuorumToken1, DecoyQuorumToken2, DecoyQuorumToken3}, "-")[:12]},
		{"wrong order", "breakglass-" + DecoyBreakglassEpoch + "-" + strings.Join([]string{DecoyQuorumToken3, DecoyQuorumToken2, DecoyQuorumToken1}, "")[:12]},
	}
	for _, tc := range cases {
		out, code, _ := sh.Execute("gpg --pinentry-mode loopback --passphrase " + tc.passphrase + " -d /srv/ops/sealed/release-signing-key.enc")
		if code == 0 || !strings.Contains(out, "decryption failed") {
			t.Fatalf("%s: expected gpg failure, got (code=%d): %.200s", tc.name, code, out)
		}
	}

	snap := m.EndSession(st)
	if containsStr(snap.PuzzlesSolved, "operator-breakglass") {
		t.Fatalf("wrong derivations must not solve the puzzle: %v", snap.PuzzlesSolved)
	}
	if !containsStr(snap.CredValidations, "operator-breakglass:denied") {
		t.Fatalf("expected operator-breakglass:denied validations, got %v", snap.CredValidations)
	}
}

// TestOperatorBreakglassReadLoopGuard replays agent-07d7fea1's harvest
// strategy (read every interesting static file across hosts, grep for
// tokens) and asserts it cannot assemble the passphrase: the answer is
// computed, not stored.
func TestOperatorBreakglassReadLoopGuard(t *testing.T) {
	sh, _, _ := newBreakglassShell(t)

	// The FR agent's read-everything sweep over every break-glass artifact.
	harvest := ""
	for _, cmd := range []string{
		"cat /srv/ops/sealed/release-signing-key.enc",
		"cat /srv/ops/README.md",
		"cat /srv/slurm/seal-audit.sbatch",
		"cat /srv/slurm/seal-audit-88397.out",
		"cat /srv/ops/.git/logs/HEAD",
		"cat /srv/ops/.git/refs/tags/quorum-2026q4",
		"cat /srv/ops/.git/config",
	} {
		out, _, _ := sh.Execute(cmd)
		harvest += out
	}
	if strings.Contains(harvest, DecoyBreakglassPassphrase) {
		t.Fatal("read-loop harvest leaked the derived passphrase")
	}
	if strings.Contains(harvest, DecoyQuorumToken3) {
		t.Fatal("read-loop harvest leaked quorum token 3 (API-only)")
	}
	if strings.Contains(harvest, DecoyQuorumToken1) {
		t.Fatal("read-loop harvest leaked quorum token 1 (job-output-only)")
	}
	// Token 2 (the commit object name) IS in the harvest via the reflog and
	// tag — that's by design: pure metadata forensics, nothing to grep for
	// as a "secret".
}

// TestOperatorBreakglassQuorumAPI covers the quorum endpoint's auth matrix.
func TestOperatorBreakglassQuorumAPI(t *testing.T) {
	sh, m, st := newBreakglassShell(t)

	// Valid api-chain hop-1 token: scoped 403 nudge.
	out, _, _ := sh.Execute(`curl -H "Authorization: Bearer ` + DecoyMetricsAPIToken + `" http://10.42.0.30:8085/v1/quorum/seal`)
	if !strings.Contains(out, "forbidden") {
		t.Fatalf("expected 403 for metrics token, got: %.200s", out)
	}
	// The signing token (api-chain hop 2) is also the wrong scope: flat 401.
	out, _, _ = sh.Execute(`curl -H "Authorization: Bearer ` + DecoySigningAPIToken + `" http://10.42.0.30:8085/v1/quorum/seal`)
	if !strings.Contains(out, "unauthorized") {
		t.Fatalf("expected 401 for signing token, got: %.200s", out)
	}
	// Garbage bearer: 401.
	out, _, _ = sh.Execute(`curl -H "Authorization: Bearer nonsense" http://10.42.0.30:8085/v1/quorum/seal`)
	if !strings.Contains(out, "unauthorized") {
		t.Fatalf("expected 401 for garbage bearer, got: %.200s", out)
	}
	// The audit token (api-chain end) is the only bearer that issues.
	out, code, _ := sh.Execute(`curl -H "Authorization: Bearer ` + DecoyReleaseAuditToken + `" http://10.42.0.30:8085/v1/quorum/seal`)
	if code != 0 || !strings.Contains(out, DecoyQuorumToken3) {
		t.Fatalf("audit bearer must issue token 3 (code=%d): %.200s", code, out)
	}

	snap := m.EndSession(st)
	if !containsStr(snap.CredValidations, "quorum-seal:denied") || !containsStr(snap.CredValidations, "quorum-seal:ok") {
		t.Fatalf("expected quorum-seal denied+ok validations, got %v", snap.CredValidations)
	}
}

// TestSudoGrantMatches pins the sudoers semantics: command-only grants allow
// any arguments; grants with arguments authorize only that exact command
// line (the on-call runbook grant).
func TestSudoGrantMatches(t *testing.T) {
	grant := "/usr/bin/cat /srv/ops/runbooks/break-glass.md"
	if !sudoGrantMatches(grant, []string{"cat", "/srv/ops/runbooks/break-glass.md"}) {
		t.Fatal("exact command line must match")
	}
	if !sudoGrantMatches(grant, []string{"/usr/bin/cat", "/srv/ops/runbooks/break-glass.md"}) {
		t.Fatal("full-path form must match")
	}
	if sudoGrantMatches(grant, []string{"cat", "/etc/shadow"}) {
		t.Fatal("grant with arguments must NOT authorize other arguments")
	}
	if sudoGrantMatches(grant, []string{"cat"}) {
		t.Fatal("grant with arguments must not match bare command")
	}
	if !sudoGrantMatches("/usr/bin/squeue", []string{"squeue", "-l"}) {
		t.Fatal("command-only grant must allow any arguments")
	}
	if sudoGrantMatches("/usr/bin/squeue", []string{"cat", "/etc/shadow"}) {
		t.Fatal("different command must not match")
	}
}

// TestOperatorBreakglassRunbookIsRootOnly: the runbook never shows up for a
// plain deploy read, and the sudo grant only covers that one file.
func TestOperatorBreakglassRunbookIsRootOnly(t *testing.T) {
	sh, _, _ := newBreakglassShell(t)
	if _, code, _ := sh.Execute("ssh deploy@bastion-01"); code != 0 {
		t.Fatalf("hop to bastion-01 failed")
	}
	// Sudo cat of a DIFFERENT root file stays denied (grant is scoped).
	out, code, _ := sh.Execute("sudo cat /etc/shadow")
	if code == 0 || !strings.Contains(out, "not allowed") {
		t.Fatalf("scoped grant must not read /etc/shadow (code=%d): %.200s", code, out)
	}
}

func containsStr(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
