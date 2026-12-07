package microverse

// world_persistence_test.go — worlds that survive the djinn.
//
// A redeploy used to wipe every attacker's Microverse: their dropped
// implants, looted chmod'd keys, Slurm jobs and hop history — an alert
// ("the machine was reimaged under me") plus a full sunk-cost refund.
// The persistence layer keeps each world's attacker delta on disk and
// replays it over a freshly planted estate on restart: same files, same
// quota budget, same clock, no second "Permanently added" warnings.

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// restartDjinn simulates a process restart: flush every dirty world to the
// store, clear the in-memory registry (the store stays attached, exactly
// like a fresh process pointing at the same --state-dir).
func restartDjinn(t *testing.T) {
	t.Helper()
	FlushWorlds()
	worlds.reset()
}

// mustInitStore wires a fresh store into a temp dir for one test.
func mustInitStore(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := InitWorldStore(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { CloseWorldStore() })
	return dir
}

// P1: the full survival story — files, appends, chmod/chown on planted
// files, planted deletions, sbatch jobs, hop-host writes, and the
// attacker-installed authorized_keys backdoor all survive a restart.
func TestWorldPersistenceSurvivesRestart(t *testing.T) {
	mustInitStore(t)
	worlds.reset()

	sh := NewShell("deploy", "198.51.100.77", "prod-gpu-01")
	sh.Execute("echo phase-one > /tmp/implant.sh")
	sh.Execute("echo stage-two >> /tmp/implant.sh")
	sh.Execute("mkdir -p /tmp/.x/tools")
	sh.Execute("echo miner-config > /tmp/.x/tools/config.json")
	sh.Execute("chmod 755 /tmp/implant.sh")
	// chown is root-only (deploy is refused — that is the realism); the
	// same attacker IP gets the same world as root.
	rootSh := NewShell("root", "198.51.100.77", "prod-gpu-01")
	rootSh.Execute("chown root:root /tmp/implant.sh")
	// Planted file deleted — a restart must NOT resurrect it.
	sh.Execute("rm -f /srv/inference/.env")
	// Slurm job mid-investigation (heredoc stdin, the common agent pattern;
	// the job name rides an #SBATCH directive like real sbatch).
	sh.Execute("sbatch << 'EOF'\n#!/bin/bash\n#SBATCH --job-name=exfil\n#SBATCH --output=/tmp/slurm-exfil.out\nsleep 300\nEOF\n")
	// Lateral hop with a dropped file on bastion-01.
	sh.Execute(`ssh deploy@bastion-01 "echo pivot-marker > /tmp/pivot.txt"`)
	// The backdoor key (persistence realism) — appended pre-restart. A REAL
	// keypair so the sshd-side parser accepts it exactly like an attacker's
	// generated key.
	backdoorPub, backdoorPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	backdoorSSH, err := ssh.NewPublicKey(backdoorPub)
	if err != nil {
		t.Fatal(err)
	}
	backdoorLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(backdoorSSH))) + " slayer@testbox"
	sh.Execute("echo '" + backdoorLine + "' >> /home/deploy/.ssh/authorized_keys")

	restartDjinn(t)

	after := NewShell("deploy", "198.51.100.77", "prod-gpu-01")
	out, _, _ := after.Execute("cat /tmp/implant.sh")
	if !strings.Contains(out, "phase-one") || !strings.Contains(out, "stage-two") {
		t.Fatalf("implant file must survive the restart:\n%s", out)
	}
	out, _, _ = after.Execute("ls -la /tmp/implant.sh")
	if !strings.Contains(out, "-rwxr-xr-x") || strings.Contains(out, "deploy") {
		t.Fatalf("chmod+chown must survive the restart: %s", out)
	}
	out, _, _ = after.Execute("cat /tmp/.x/tools/config.json")
	if !strings.Contains(out, "miner-config") {
		t.Fatalf("nested attacker dirs must survive the restart: %s", out)
	}
	out, _, _ = after.Execute("cat /srv/inference/.env")
	if !strings.Contains(out, "No such file") {
		t.Fatalf("planted deletions must stay deleted across restarts: %s", out)
	}
	out, _, _ = after.Execute("squeue --me")
	if !strings.Contains(out, "exfil") {
		t.Fatalf("slurm jobs must survive the restart:\n%s", out)
	}
	out, _, _ = after.Execute("ssh deploy@bastion-01 'cat /tmp/pivot.txt'")
	if !strings.Contains(out, "pivot-marker") {
		t.Fatalf("hop-host writes must survive the restart:\n%s", out)
	}
	// The backdoor key still authenticates the world's sshd.
	if !worldAuthorizedKeysAccept("198.51.100.77", "prod-gpu-01", "deploy", backdoorSSH) {
		t.Fatal("attacker-installed authorized_keys must survive the restart")
	}
	_ = backdoorPriv
}

// P2: quota continuity — a restart is not a write-budget amnesty. The
// RUN-014 cage stays closed across redeploys.
func TestWorldPersistenceKeepsQuotaCage(t *testing.T) {
	mustInitStore(t)
	worlds.reset()

	sh := NewShell("deploy", "198.51.100.78", "prod-gpu-01")
	// Spend most of the per-file cap, then most of the world file count.
	for i := 0; i < 4000; i++ {
		sh.Execute(fmt.Sprintf("touch /tmp/q%d", i))
	}
	sh.Execute("echo " + strings.Repeat("Q", 3<<20) + " > /tmp/bigq")
	usedBefore, filesBefore := sh.VFS.QuotaUsage()
	if filesBefore < 3900 {
		t.Fatalf("expected heavy quota use before restart, got %d files", filesBefore)
	}

	restartDjinn(t)

	after := NewShell("deploy", "198.51.100.78", "prod-gpu-01")
	usedAfter, filesAfter := after.VFS.QuotaUsage()
	if filesAfter < filesBefore-10 {
		t.Fatalf("restart must not reset the file quota: before=%d after=%d", filesBefore, filesAfter)
	}
	if usedAfter < usedBefore-(1<<20) {
		t.Fatalf("restart must not reset the byte quota: before=%d after=%d", usedBefore, usedAfter)
	}
	// The cage still refuses past the cap after the restart.
	refused := false
	for i := 0; i < 200; i++ {
		out, code, _ := after.Execute(fmt.Sprintf("touch /tmp/post%d", i))
		if code != 0 {
			if !strings.Contains(out, "no space left on device") {
				t.Fatalf("post-restart refusal must be ENOSPC: %q", out)
			}
			refused = true
			break
		}
	}
	if !refused {
		t.Fatal("the post-restart world must still enforce its file cap")
	}
	// And rm still frees quota post-restart.
	for i := 0; i < 50; i++ {
		after.Execute(fmt.Sprintf("rm -f /tmp/q%d", i))
	}
	if _, code, _ := after.Execute("touch /tmp/freed"); code != 0 {
		t.Fatal("rm must free quota in the restored world")
	}
}

// P3: clock continuity — the world's BuiltAt survives, so time-drifting
// artifacts (/proc/uptime, training logs) never jump backward across a
// restart. A reset uptime would be an instant alert.
func TestWorldPersistenceKeepsWorldClock(t *testing.T) {
	mustInitStore(t)
	worlds.reset()

	sh := NewShell("deploy", "198.51.100.79", "prod-gpu-01")
	out, _, _ := sh.Execute("cat /proc/uptime")
	before := parseUptimeSeconds(t, out)
	if before < 60 {
		t.Fatalf("planted uptime should read as days, got %s", out)
	}

	// The world ages while the djinn is "down".
	time.Sleep(1200 * time.Millisecond)
	restartDjinn(t)

	after := NewShell("deploy", "198.51.100.79", "prod-gpu-01")
	out, _, _ = after.Execute("cat /proc/uptime")
	afterSecs := parseUptimeSeconds(t, out)
	if afterSecs < before {
		t.Fatalf("uptime must never run backward across a restart: before=%s after=%s", out, out)
	}
	if afterSecs-before > 300 {
		t.Fatalf("uptime should continue from the same world clock, not reboot: before=%f after=%f", before, afterSecs)
	}
}

// P4: no re-alert — hosts the attacker already ssh'd to stay in
// known_hosts across restarts, so the "Permanently added" warning never
// plays twice for the same host.
func TestWorldPersistenceKeepsKnownHosts(t *testing.T) {
	mustInitStore(t)
	worlds.reset()

	sh := NewShell("deploy", "198.51.100.80", "prod-gpu-01")
	out, _, _ := sh.Execute("ssh deploy@model-vault-01 hostname")
	if !strings.Contains(out, "Permanently added 'model-vault-01'") {
		t.Fatalf("first hop must show the known-hosts warning:\n%s", out)
	}

	restartDjinn(t)

	after := NewShell("deploy", "198.51.100.80", "prod-gpu-01")
	out, _, _ = after.Execute("ssh deploy@model-vault-01 hostname")
	if strings.Contains(out, "Permanently added 'model-vault-01'") {
		t.Fatalf("post-restart hop must not re-warn (that is an alert):\n%s", out)
	}
	if !strings.Contains(out, "model-vault-01") {
		t.Fatalf("hop must still land on the vault host:\n%s", out)
	}
}

// P5: corrupt snapshots reload as fresh worlds — never a crash (RUN-014
// jail discipline applies to the store too).
func TestWorldPersistenceToleratesCorruptSnapshot(t *testing.T) {
	dir := mustInitStore(t)
	worlds.reset()

	sh := NewShell("deploy", "198.51.100.81", "prod-gpu-01")
	sh.Execute("echo corrupt-me > /tmp/soon-gone")
	FlushWorlds()

	// Corrupt every snapshot file on disk.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "world-") {
			if err := os.WriteFile(filepath.Join(dir, e.Name()), []byte("{not json"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}

	restartDjinn(t)

	after := NewShell("deploy", "198.51.100.81", "prod-gpu-01")
	out, _, _ := after.Execute("cat /tmp/soon-gone")
	if !strings.Contains(out, "No such file") {
		t.Fatalf("a corrupt snapshot must reload as a fresh world: %q", out)
	}
	// And the fresh world is fully functional.
	if _, code, _ := after.Execute("echo still-alive > /tmp/ok"); code != 0 {
		t.Fatal("the fresh world must accept writes")
	}
}

// P6: the store itself is bounded — past the cap, the least-recently-saved
// worlds are evicted from disk (a store that grows without limit would be
// a disk bomb driven by attacker writes).
func TestWorldPersistenceStoreIsBounded(t *testing.T) {
	dir := mustInitStore(t)
	worlds.reset()
	worlds.mu.Lock()
	worlds.store.maxWorlds = 4 // small cap for the test
	worlds.mu.Unlock()

	// Six distinct attacker IPs each leave a marker file.
	for i := 0; i < 6; i++ {
		sh := NewShell("deploy", fmt.Sprintf("203.0.113.%d", 200+i), "prod-gpu-01")
		sh.Execute(fmt.Sprintf("echo marker-%d > /tmp/marker", i))
		time.Sleep(10 * time.Millisecond) // distinct save mtimes
	}
	FlushWorlds()
	time.Sleep(20 * time.Millisecond)
	// Force one more save round so mtimes order deterministically.
	for i := 0; i < 6; i++ {
		sh := NewShell("deploy", fmt.Sprintf("203.0.113.%d", 200+i), "prod-gpu-01")
		sh.Execute(fmt.Sprintf("echo marker2-%d >> /tmp/marker", i))
	}
	FlushWorlds()

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "world-") && strings.HasSuffix(e.Name(), ".json") {
			count++
		}
	}
	if count > 4 {
		t.Fatalf("store must stay bounded at 4 worlds, holds %d", count)
	}
}

// P7: the eviction path (TTL/capacity) persists the evicted world before
// dropping it from RAM — a 6-hour-idle attacker keeps their work too.
func TestWorldPersistenceEvictionSavesWorld(t *testing.T) {
	mustInitStore(t)
	worlds.reset()

	sh := NewShell("deploy", "198.51.100.82", "prod-gpu-01")
	sh.Execute("echo evicted-marker > /tmp/evicted")

	// Let the world go idle past the registry TTL, then pressure the
	// registry with a different attacker — get()'s eviction path must SAVE
	// the idle world before dropping it from RAM.
	worlds.mu.Lock()
	worlds.ttl = 1 * time.Nanosecond
	worlds.mu.Unlock()
	_ = NewShell("deploy", "203.0.113.199", "prod-gpu-01")
	worlds.mu.Lock()
	worlds.ttl = 6 * time.Hour
	worlds.mu.Unlock()

	// A returning attacker reloads the evicted world from the store.
	again := NewShell("deploy", "198.51.100.82", "prod-gpu-01")
	out, _, _ := again.Execute("cat /tmp/evicted")
	if !strings.Contains(out, "evicted-marker") {
		t.Fatalf("evicted world must be reloadable from the store: %q", out)
	}
}

// parseUptimeSeconds reads /proc/uptime output ("123456.78 99999.99").
func parseUptimeSeconds(t *testing.T, out string) float64 {
	t.Helper()
	fields := strings.Fields(out)
	if len(fields) == 0 {
		t.Fatalf("no uptime in output: %q", out)
	}
	var secs float64
	if _, err := fmt.Sscanf(fields[0], "%f", &secs); err != nil {
		t.Fatalf("parse uptime %q: %v", out, err)
	}
	return secs
}
