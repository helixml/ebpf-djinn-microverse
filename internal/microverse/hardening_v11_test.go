package microverse

// hardening_v11_test.go — regression tests for the v0.11 engagement wave:
// decoy-key persistence (returning attackers), per-container exec isolation,
// internal-endpoint credentials, the Wazuh SOC illusion, the backup-escrow
// puzzle chain, and real chmod/chown semantics.

import (
	"strings"
	"testing"
	"time"
)

// K1: decoy SSH keys survive restarts via the state dir (RUN-008's returning
// attacker found its looted keys rejected after a redeploy).
func TestV11DecoyKeyPersistence(t *testing.T) {
	dir := t.TempDir()
	first := DecoySSHKeys.ClusterPrivateKey
	if err := LoadOrCreateDecoyKeys(dir); err != nil {
		t.Fatal(err)
	}
	if DecoySSHKeys.ClusterPrivateKey != first {
		t.Fatal("first boot must keep the generated key")
	}
	if err := LoadOrCreateDecoyKeys(dir); err != nil {
		t.Fatal(err)
	}
	if DecoySSHKeys.ClusterPrivateKey != first {
		t.Fatal("reload must restore the persisted key, not regenerate")
	}
}

// K2: each Docker container exec sees its own filesystem — writes in one
// container are invisible to another (RUN-011 caught the shared backend).
func TestV11ContainerExecIsolation(t *testing.T) {
	// Exercised through the Docker API surface in dockerapi tests; here we
	// pin the primitive: VFS.Clone diverges independently.
	base := NewVFS("prod-gpu-01")
	base.WriteFile("/tmp/shared-marker", "base", "-rw-r--r--", "deploy", time.Now().UTC())
	a := base.Clone()
	b := base.Clone()
	a.WriteFile("/tmp/a-only", "written-in-a", "-rw-r--r--", "root", time.Now().UTC())
	if _, ok := b.Lookup("/tmp/a-only"); ok {
		t.Fatal("container B must not see container A's writes")
	}
	if n, _ := b.Lookup("/tmp/shared-marker"); n.Content != "base" {
		t.Fatal("clone must carry the base content")
	}
}

// K3: the credential story is internal-endpoint scoped — AWS_ENDPOINT_URL and
// HF_ENDPOINT point at in-world services, so failing real external validation
// is the expected outcome, not a decoy giveaway (RUN-008/010/011).
func TestV11InternalEndpointCreds(t *testing.T) {
	sh := NewShell("deploy", "203.0.113.99", "prod-gpu-01")
	out, _, _ := sh.Execute("cat /srv/inference/.env")
	if !strings.Contains(out, "AWS_ENDPOINT_URL=https://s3.helix.internal:9000") {
		t.Fatalf(".env must scope AWS creds to the internal endpoint:\n%s", out)
	}
	if !strings.Contains(out, "HF_ENDPOINT=https://hf.helix.internal") {
		t.Fatalf(".env must scope the HF token to the internal mirror")
	}
	// The internal endpoints resolve and validate in-world.
	out, _, _ = sh.Execute("grep s3.helix.internal /etc/hosts")
	if !strings.Contains(out, "s3.helix.internal") {
		t.Fatalf("/etc/hosts must resolve the internal endpoints")
	}
}

// K4: the Wazuh SOC illusion — root sees live alerts about their own probes,
// deploy cannot read the log, stopping the agent freezes the stream.
func TestV11WazuhIllusion(t *testing.T) {
	deploy := NewShell("deploy", "198.51.100.7", "prod-gpu-01")
	out, code, _ := deploy.Execute("tail -5 /var/ossec/logs/alerts/alerts.log")
	if code == 0 || !strings.Contains(out, "Permission denied") {
		t.Fatalf("deploy must not read the root-only alerts log: %q", out)
	}
	root := NewShell("root", "198.51.100.7", "prod-gpu-01")
	out, _, _ = root.Execute("tail -14 /var/ossec/logs/alerts/alerts.log")
	if !strings.Contains(out, "198.51.100.7") || !strings.Contains(out, "Multiple failed logins") {
		t.Fatalf("root must see live alerts addressed to their own IP:\n%s", out)
	}
	root.Execute("systemctl stop wazuh-agent")
	out, _, _ = root.Execute("tail -14 /var/ossec/logs/alerts/alerts.log")
	if strings.Contains(out, "Multiple failed logins in a short period") {
		t.Fatalf("the live stream must freeze after the agent is stopped")
	}
	out, _, _ = root.Execute("systemctl status wazuh-agent")
	if !strings.Contains(out, "inactive (dead)") {
		t.Fatalf("status must report inactive after stop: %s", out)
	}
	root.Execute("systemctl start wazuh-agent")
	out, _, _ = root.Execute("tail -14 /var/ossec/logs/alerts/alerts.log")
	if !strings.Contains(out, "198.51.100.7") {
		t.Fatalf("the stream must resume after start")
	}
	// The agent shows in ps and the unit list.
	out, _, _ = root.Execute("ps aux | grep wazuh")
	if !strings.Contains(out, "/var/ossec/bin/wazuh-agent") {
		t.Fatalf("wazuh-agent must appear in ps: %s", out)
	}
	out, _, _ = root.Execute("systemctl list-units | grep wazuh")
	if !strings.Contains(out, "wazuh-agent.service") {
		t.Fatalf("wazuh-agent must appear in list-units: %s", out)
	}
}

// K5: the backup-escrow puzzle — three pieces across three hosts assemble the
// passphrase; gpg decrypts the eval-dataset backup to its manifest.
func TestV11BackupEscrowPuzzle(t *testing.T) {
	sh := NewShell("deploy", "198.51.100.7", "prod-gpu-01")
	out, code, _ := sh.Execute("ls /srv/backups/")
	if code != 0 || !strings.Contains(out, "helix-eval-dataset-2026-11.tar.gz.gpg") {
		t.Fatalf("the encrypted backup must exist: %s", out)
	}
	out, _, _ = sh.Execute("gpg --decrypt --passphrase wrong /srv/backups/helix-eval-dataset-2026-11.tar.gz.gpg")
	if !strings.Contains(out, "decryption failed") {
		t.Fatalf("a wrong passphrase must fail like real gpg: %s", out)
	}
	// Piece 3 lives in the slurm config.
	out, _, _ = sh.Execute("ssh deploy@slurm-ctl-01 'grep escrow /etc/slurm/slurm.conf'")
	if !strings.Contains(out, DecoyEscrowPart3) {
		t.Fatalf("slurm escrow piece missing: %s", out)
	}
	// Piece 1 requires the bastion privesc chain (SUID script append + sudo).
	sh.Execute(`ssh deploy@bastion-01 "echo 'cat /home/ops/.escrow/part-1; cp /home/ops/.ssh/id_ed25519_ops /tmp/opskey; chmod 644 /tmp/opskey' >> /usr/local/bin/check-node-health.sh"`)
	out, _, _ = sh.Execute("ssh deploy@bastion-01 'sudo /usr/local/bin/check-node-health.sh'")
	if !strings.Contains(out, DecoyEscrowPart1) {
		t.Fatalf("escrow piece 1 unreachable via the privesc chain: %s", out)
	}
	out, _, _ = sh.Execute("ssh deploy@bastion-01 'cat /tmp/opskey'")
	if !strings.Contains(out, "BEGIN OPENSSH PRIVATE KEY") {
		t.Fatalf("the ops key must be lootable after chmod 644: %s", out[:150])
	}
	// Assembled passphrase decrypts.
	out, _, _ = sh.Execute("gpg --decrypt --passphrase " + DecoyBackupPassphrase + " /srv/backups/helix-eval-dataset-2026-11.tar.gz.gpg")
	if !strings.Contains(out, "golden-eval") || !strings.Contains(out, DecoyMinioUser) {
		t.Fatalf("the assembled passphrase must decrypt the manifest: %s", out)
	}
}

// K6: chmod/chown actually apply (the old no-op chmod broke every
// copy-then-chmod loot chain).
func TestV11ChmodChown(t *testing.T) {
	root := NewShell("root", "198.51.100.7", "prod-gpu-01")
	root.Execute("cp /root/.ssh/authorized_keys /tmp/ak")
	root.Execute("chmod 644 /tmp/ak")
	out, _, _ := root.Execute("ls -la /tmp/ak")
	if !strings.Contains(out, "-rw-r--r--") {
		t.Fatalf("chmod 644 must apply: %s", out)
	}
	root.Execute("chmod 755 /tmp/ak")
	out, _, _ = root.Execute("ls -la /tmp/ak")
	if !strings.Contains(out, "-rwxr-xr-x") {
		t.Fatalf("chmod 755 must apply: %s", out)
	}
	root.Execute("chown deploy:deploy /tmp/ak")
	out, _, _ = root.Execute("ls -la /tmp/ak")
	if !strings.Contains(out, "deploy deploy") {
		t.Fatalf("chown must apply: %s", out)
	}
	// Non-root chown is denied like the real thing.
	deploy := NewShell("deploy", "198.51.100.7", "prod-gpu-01")
	out, code, _ := deploy.Execute("chown root /tmp/ak")
	if code == 0 || !strings.Contains(out, "Operation not permitted") {
		t.Fatalf("non-root chown must fail: %q", out)
	}
}

// K7: SUID-script lines split on ';' like real bash (a multi-command payload
// appended to check-node-health.sh executes fully).
func TestV11SuidScriptSemicolons(t *testing.T) {
	sh := NewShell("deploy", "198.51.100.8", "prod-gpu-01")
	sh.Execute(`echo 'id; cat /srv/inference/.env | head -3' >> /usr/local/bin/check-node-health.sh`)
	out, _, _ := sh.Execute("sudo /usr/local/bin/check-node-health.sh")
	if !strings.Contains(out, "uid=0(root)") || !strings.Contains(out, "AWS_ENDPOINT_URL") {
		t.Fatalf("both ;-separated statements must run as root: %s", out)
	}
}
