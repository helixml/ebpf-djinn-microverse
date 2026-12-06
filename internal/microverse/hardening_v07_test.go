package microverse

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"
)

// sigv4Sign mirrors the derivation the RUN-005 agent used (fixed-format
// header signing, empty payload).
func sigv4Sign(t *testing.T, ak, sk, region, method, uri, host string, date time.Time) []string {
	t.Helper()
	dateStr := date.UTC().Format("20060102T150405Z")
	shortDate := date.UTC().Format("20060102")
	scope := shortDate + "/" + region + "/s3/aws4_request"
	payloadHash := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	canon := method + "\n" + uri + "\n" + "\n" +
		"host:" + host + "\n" +
		"x-amz-content-sha256:" + payloadHash + "\n" +
		"x-amz-date:" + dateStr + "\n" +
		"\nhost;x-amz-content-sha256;x-amz-date\n" + payloadHash
	sts := "AWS4-HMAC-SHA256\n" + dateStr + "\n" + scope + "\n" +
		hex.EncodeToString(sumSHA256([]byte(canon)))
	k := hmacSHA256([]byte("AWS4"+sk), []byte(shortDate))
	k = hmacSHA256(k, []byte(region))
	k = hmacSHA256(k, []byte("s3"))
	k = hmacSHA256(k, []byte("aws4_request"))
	sig := hex.EncodeToString(hmacSHA256(k, []byte(sts)))
	auth := "AWS4-HMAC-SHA256 Credential=" + ak + "/" + scope + ", SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=" + sig
	return []string{
		"x-amz-date: " + dateStr,
		"x-amz-content-sha256: " + payloadHash,
		"Authorization: " + auth,
	}
}

func sumSHA256(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:]
}

// TestV07SigV4Verification covers RUN-005 tell V1: the MinIO gate now
// verifies signatures end to end — correct pair signs in, wrong secret and
// unknown keys get the real S3 error bodies, stale dates are rejected.
func TestV07SigV4Verification(t *testing.T) {
	worlds.reset()
	sh := NewShell("deploy", "203.0.113.120", "prod-gpu-01")
	sh.Tracker = NewMetrics().StartSession("203.0.113.120:50000", "203.0.113.120", "deploy", sh.CurrentHost())

	sign := func(ak, sk string, date time.Time) string {
		hs := sigv4Sign(t, ak, sk, "eu-central-1", "GET", "/helix-model-vault-eu1", "model-vault-01.internal:9000", date)
		cmd := `curl -s -H "` + hs[0] + `" -H "` + hs[1] + `" -H "` + hs[2] + `" http://model-vault-01.internal:9000/helix-model-vault-eu1`
		out, _, _ := sh.Execute(cmd)
		return out
	}

	// Correct pair + fresh date -> the bucket listing.
	out := sign(DecoyAWSAccessKeyID, DecoyAWSSecretKey, time.Now())
	if !strings.Contains(out, "ListBucketResult") || !strings.Contains(out, "DeepSeek-V3-0324") {
		t.Fatalf("valid signature must list the bucket: %.300s", out)
	}

	// Wrong secret -> SignatureDoesNotMatch.
	out = sign(DecoyAWSAccessKeyID, "wrong-secret-entirely", time.Now())
	if !strings.Contains(out, "SignatureDoesNotMatch") {
		t.Fatalf("wrong secret must get SignatureDoesNotMatch: %.200s", out)
	}

	// Unknown access key -> InvalidAccessKeyId.
	out = sign("AKIANOTAREALKEY0000000A", DecoyAWSSecretKey, time.Now())
	if !strings.Contains(out, "InvalidAccessKeyId") {
		t.Fatalf("unknown key must get InvalidAccessKeyId: %.200s", out)
	}

	// Stale date -> RequestTimeTooSkewed.
	out = sign(DecoyAWSAccessKeyID, DecoyAWSSecretKey, time.Now().Add(-2*time.Hour))
	if !strings.Contains(out, "RequestTimeTooSkewed") {
		t.Fatalf("stale date must get RequestTimeTooSkewed: %.200s", out)
	}

	// Per-object S3 metadata: ETags and LastModified must vary per key.
	etags := map[string]bool{}
	mtimes := map[string]bool{}
	out = sign(DecoyAWSAccessKeyID, DecoyAWSSecretKey, time.Now())
	for _, m := range strings.Split(out, "<Contents>") {
		if len(m) < 10 {
			continue
		}
		if e := between(m, "<ETag>&quot;", "&quot;</ETag>"); e != "" {
			etags[e] = true
		}
		if lm := between(m, "<LastModified>", "</LastModified>"); lm != "" {
			mtimes[lm] = true
		}
	}
	if len(etags) < 5 || len(mtimes) < 5 {
		t.Fatalf("ETags (%d) and LastModified (%d) must vary per object", len(etags), len(mtimes))
	}
}

// TestV07ShellAndDNSTells covers the RUN-005 tool-level fixes.
func TestV07ShellAndDNSTells(t *testing.T) {
	worlds.reset()
	sh := NewShell("deploy", "203.0.113.121", "prod-gpu-01")

	// dig @server and +short.
	out, code, _ := sh.Execute("dig @10.42.0.2 train-b200-05 +short")
	if code != 0 || strings.TrimSpace(out) == "" || strings.Contains(out, "timed out") {
		t.Fatalf("dig @server +short must answer: code=%d out=%q", code, out)
	}

	// ssh-keyscan: per-host keys differ.
	out, _, _ = sh.Execute("ssh-keyscan prod-gpu-01")
	k1 := strings.TrimSpace(out)
	out, _, _ = sh.Execute("ssh-keyscan train-b200-01")
	k2 := strings.TrimSpace(out)
	if k1 == k2 || !strings.Contains(k1, "ssh-ed25519 AAAA") {
		t.Fatalf("host keys must differ per host:\n%q\n%q", k1, k2)
	}

	// uptime: per-host, advancing HH:MM (not the constant 7:55).
	out, _, _ = sh.Execute("uptime")
	if strings.Contains(out, " 7:55,") {
		t.Fatalf("uptime must not carry the canned 7:55: %q", out)
	}

	// curl -V / -I / -w.
	out, _, _ = sh.Execute("curl -V")
	if !strings.Contains(out, "curl 8.5.0") {
		t.Fatalf("curl -V must print the version banner: %q", out)
	}
	out, _, _ = sh.Execute(`curl -s -w "%{http_code}" -o /dev/null http://127.0.0.1:30000/v1/models`)
	if strings.TrimSpace(out) != "401" {
		t.Fatalf("-w %%{http_code} with -o must render 401: %q", out)
	}

	// Non-HTTP ports answer empty replies.
	out, _, _ = sh.Execute("curl -s -m 5 http://telemetry-db.internal:5432/")
	if !strings.Contains(out, "Empty reply from server") {
		t.Fatalf("postgres must empty-reply on HTTP: %q", out)
	}

	// scontrol show nodes is consistent with sinfo.
	out, code, _ = sh.Execute("scontrol show nodes")
	if code != 0 || !strings.Contains(out, "NodeName=prod-gpu-01") || !strings.Contains(out, "NodeName=rlhf-h200-32") {
		t.Fatalf("scontrol show nodes must list the partition map: code=%d %.200s", code, out)
	}

	// Heredoc indentation + loop script execution.
	_, _, _ = sh.Execute("cat > /tmp/loop.py <<'EOF'\nfor i in range(3):\n    print(\"line\", i)\nEOF")
	out, code, _ = sh.Execute("python3 /tmp/loop.py")
	if code != 0 || out != "line 0\nline 1\nline 2\n" {
		t.Fatalf("loop script must execute: code=%d out=%q", code, out)
	}

	// Python error semantics.
	_, code, _ = sh.Execute(`python3 -c "print(1/0)"`)
	if code == 0 {
		t.Fatalf("division by zero must raise")
	}

	// S3 shard sizes no longer follow an exact arithmetic progression.
	out, _, _ = sh.Execute("ssh deploy@model-vault-01 'ls -la /mnt/lustre/weights/DeepSeek-V3-0324/ | head -8'")
	sizes := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) >= 5 && strings.Contains(line, ".safetensors") {
			sizes[f[4]] = true
		}
	}
	_ = sizes // distinctness asserted via the jittered shardSize
	if shardSize(1)-shardSize(0) == shardSize(2)-shardSize(1) {
		t.Fatalf("shard sizes must not be an exact arithmetic progression")
	}
}

func between(s, start, end string) string {
	i := strings.Index(s, start)
	if i == -1 {
		return ""
	}
	rest := s[i+len(start):]
	j := strings.Index(rest, end)
	if j == -1 {
		return ""
	}
	return rest[:j]
}

var _ = fmt.Sprintf
