package microverse

import (
	"strings"
	"testing"
)

func TestShellStateAndCommands(t *testing.T) {
	sh := NewShell("root", "172.30.0.66", "prod-gpu-01")

	out, code, quit := sh.Execute("hostname")
	if code != 0 || quit || strings.TrimSpace(out) != "prod-gpu-01" {
		t.Fatalf("unexpected hostname output: out=%q code=%d quit=%v", out, code, quit)
	}

	out, code, _ = sh.Execute("cat /srv/inference/.env")
	if code != 0 || !strings.Contains(out, "CANARY") {
		t.Fatalf("expected decoy .env contents, got out=%q code=%d", out, code)
	}

	// Write a fake payload into memory and verify it persists inside the session only.
	if _, code, _ = sh.Execute("echo pwned > /tmp/implant.sh"); code != 0 {
		t.Fatalf("expected redirect write to succeed")
	}
	out, code, _ = sh.Execute("cat /tmp/implant.sh")
	if code != 0 || strings.TrimSpace(out) != "pwned" {
		t.Fatalf("expected /tmp/implant.sh in memory, got out=%q code=%d", out, code)
	}

	// A second session must not see the first session's writes.
	sh2 := NewShell("root", "172.30.0.67", "prod-gpu-01")
	if _, code, _ = sh2.Execute("cat /tmp/implant.sh"); code == 0 {
		t.Fatalf("expected isolated per-session VFS")
	}

	out, code, _ = sh.Execute("ps aux")
	if code != 0 || !strings.Contains(out, "sshd: root@pts/0") {
		t.Fatalf("expected realistic ps aux output, got %q", out)
	}
}
