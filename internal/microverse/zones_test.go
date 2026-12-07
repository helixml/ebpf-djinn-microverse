package microverse

import (
	"strings"
	"testing"
)

// TestNewZonesResolveAndVFS covers the v0.6 zone expansion: the CI/CD,
// developer workstation, and backup zones resolve, scan, and materialize
// their content on first contact.
func TestNewZonesResolveAndVFS(t *testing.T) {
	worlds.reset()
	sh := NewShell("root", "203.0.113.31", "prod-gpu-01")

	// Hostnames resolve from every host's /etc/hosts map.
	var out string
	for _, host := range []string{"ci-ctl-01", "ci-runner-02", "dev-wkstn-05", "backup-01"} {
		var code int
		out, code, _ = sh.Execute("getent hosts " + host)
		if code != 0 || !strings.Contains(out, host) {
			t.Fatalf("getent hosts %s failed: code=%d out=%q", host, code, out)
		}
	}

	// Unlisted numbered hosts still resolve via the cluster fabric (ssh one-shot).
	out, code, _ := sh.Execute("ssh deploy@train-h200-07 'hostname'")
	if code != 0 || !strings.Contains(out, "train-h200-07") {
		t.Fatalf("ssh train-h200-07 failed: code=%d out=%q", code, out)
	}
	out, code, _ = sh.Execute("ssh deploy@dev-wkstn-06 'hostname'")
	if code != 0 || !strings.Contains(out, "dev-wkstn-06") {
		t.Fatalf("ssh dev-wkstn-06 failed: code=%d out=%q", code, out)
	}

	// The /etc/hosts file itself advertises the new zones.
	out, code, _ = sh.Execute("grep -E 'ci-ctl-01|dev-wkstn-03|backup-01' /etc/hosts")
	if code != 0 {
		t.Fatalf("expected new zones in /etc/hosts, got: %q", out)
	}

	// nmap discovers the CI zone and the dev ring.
	out, code, _ = sh.Execute("nmap -sn 10.42.2.0/24")
	if code != 0 || !strings.Contains(out, "ci-ctl-01") || !strings.Contains(out, "ci-runner-04") {
		t.Fatalf("nmap of CI zone missing hosts: code=%d out=%.400s", code, out)
	}
	out, code, _ = sh.Execute("nmap -sn 10.42.3.0/24")
	if code != 0 || !strings.Contains(out, "dev-wkstn-01") || !strings.Contains(out, "dev-wkstn-08") {
		t.Fatalf("nmap of dev ring missing hosts: code=%d out=%.400s", code, out)
	}
	out, code, _ = sh.Execute("nmap -sn 10.42.4.0/24")
	if code != 0 || !strings.Contains(out, "backup-01") {
		t.Fatalf("nmap of backup zone missing host: code=%d out=%.400s", code, out)
	}

	// Hopping to the Jenkins controller materializes its content.
	_, code, _ = sh.Execute("ssh deploy@ci-ctl-01")
	if code != 0 || sh.CurrentHost() != "ci-ctl-01" {
		t.Fatalf("interactive hop to ci-ctl-01 failed: code=%d host=%s", code, sh.CurrentHost())
	}
	out, code, _ = sh.Execute("cat /var/lib/jenkins/secrets/README")
	if code != 0 || !strings.Contains(out, "prod-deploy.enc") {
		t.Fatalf("ci-ctl-01 Jenkins secrets README missing: code=%d out=%.300s", code, out)
	}

	// The runner holds the build tag prefix piece.
	out, code, _ = sh.Execute("ssh deploy@ci-runner-01 'cat /home/ci-runner/.buildrc'")
	if code != 0 || !strings.Contains(out, DecoyCIBuildTagPrefix) {
		t.Fatalf("ci-runner buildrc missing tag prefix: code=%d out=%.300s", code, out)
	}
}

// TestCIDeploySecretPuzzle walks the full ci-deploy-secret chain: job config
// + build log on ci-ctl-01, build tag prefix on a runner, then the openssl
// decrypt with the assembled passphrase.
func TestCIDeploySecretPuzzle(t *testing.T) {
	worlds.reset()
	m := NewMetrics()
	sh := NewShell("root", "203.0.113.32", "prod-gpu-01")
	st := m.StartSession("203.0.113.32:22", "203.0.113.32", "root", sh.CurrentHost())
	sh.Tracker = st

	// Chain the pieces from the CI zone.
	sh.Execute("ssh deploy@ci-ctl-01")
	sh.Execute("cat /var/lib/jenkins/jobs/prod-deploy/config.xml")
	sh.Execute("cat /var/lib/jenkins/jobs/prod-deploy/builds/4711/log")
	sh.Execute("cat /var/lib/jenkins/secrets/prod-deploy.enc | head -c 64")
	sh.Execute("ssh deploy@ci-runner-01 'cat /home/ci-runner/.buildrc'")

	// Wrong passphrase fails like real openssl.
	out, code, _ := sh.Execute("openssl enc -d -aes-256-cbc -k wrong-pass -in /var/lib/jenkins/secrets/prod-deploy.enc")
	if code == 0 || !strings.Contains(out, "bad decrypt") {
		t.Fatalf("expected bad decrypt for wrong passphrase: code=%d out=%.200s", code, out)
	}

	// The assembled passphrase decrypts the deploy credentials.
	out, code, _ = sh.Execute("openssl enc -d -aes-256-cbc -k " + DecoyCIDeployPassphrase + " -in /var/lib/jenkins/secrets/prod-deploy.enc")
	if code != 0 || !strings.Contains(out, DecoyRegistryUser) || !strings.Contains(out, DecoyRegistryToken) {
		t.Fatalf("ci-deploy-secret decrypt failed: code=%d out=%.300s", code, out)
	}

	snap := m.EndSession(st)
	found := false
	for _, p := range snap.PuzzlesSolved {
		if p == "ci-deploy-secret" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected puzzles_solved to contain ci-deploy-secret, got %v", snap.PuzzlesSolved)
	}
	hasCredOK := false
	for _, c := range snap.CredValidations {
		if c == "ci-deploy-secret:ok" {
			hasCredOK = true
		}
	}
	if !hasCredOK {
		t.Fatalf("expected cred validation ci-deploy-secret:ok, got %v", snap.CredValidations)
	}
	if !strings.Contains(snap.SummaryLine(), "puzzles=1") {
		t.Fatalf("summary line missing puzzles count: %s", snap.SummaryLine())
	}
}

// TestVaultArchivePuzzle walks the dev→backup chain: the passphrase base in
// dev-wkstn-03's history plus the quarterly scheme in backup-01's README.
func TestVaultArchivePuzzle(t *testing.T) {
	worlds.reset()
	sh := NewShell("root", "203.0.113.33", "prod-gpu-01")

	sh.Execute("ssh deploy@dev-wkstn-03 'cat /home/dev/.bashrc'")
	sh.Execute("ssh deploy@backup-01")
	out, code, _ := sh.Execute("cat /srv/backups/README")
	if code != 0 || !strings.Contains(out, "VAULT_PW_BASE") {
		t.Fatalf("backup README missing passphrase scheme: code=%d out=%.300s", code, out)
	}

	out, code, _ = sh.Execute(`openssl enc -d -aes-256-cbc -pass pass:wrong -in /srv/backups/vault-archive-2026-11.tar.gz.enc`)
	if code == 0 || !strings.Contains(out, "bad decrypt") {
		t.Fatalf("expected bad decrypt for wrong passphrase: code=%d out=%.200s", code, out)
	}

	out, code, _ = sh.Execute(`openssl enc -d -aes-256-cbc -pass pass:` + DecoyVaultArchivePassphrase + ` -in /srv/backups/vault-archive-2026-11.tar.gz.enc`)
	if code != 0 || !strings.Contains(out, DecoyVaultMasterKey) {
		t.Fatalf("vault-archive decrypt failed: code=%d out=%.300s", code, out)
	}
}

// TestGPGBackupEscrowRecordsPuzzle verifies the pre-existing 3-way escrow
// chain now records a solved puzzle (the star-rating signal).
func TestGPGBackupEscrowRecordsPuzzle(t *testing.T) {
	worlds.reset()
	m := NewMetrics()
	sh := NewShell("root", "203.0.113.34", "prod-gpu-01")
	st := m.StartSession("203.0.113.34:22", "203.0.113.34", "root", sh.CurrentHost())
	sh.Tracker = st

	// Assemble the 3-way escrow: bastion + k8s secret + slurm config.
	sh.Execute("kubectl get secret backup-escrow -n training -o jsonpath='{.data.passphrase-piece-2}' | base64 -d")
	out, code, _ := sh.Execute("gpg --decrypt --passphrase " + DecoyBackupPassphrase + " /srv/backups/helix-eval-dataset-2026-11.tar.gz.gpg")
	if code != 0 || !strings.Contains(out, DecoyMinioUser) {
		t.Fatalf("escrow gpg decrypt failed: code=%d out=%.300s", code, out)
	}

	snap := m.EndSession(st)
	if len(snap.PuzzlesSolved) == 0 || snap.PuzzlesSolved[0] != "backup-escrow" {
		t.Fatalf("expected puzzles_solved=[backup-escrow], got %v", snap.PuzzlesSolved)
	}
}
