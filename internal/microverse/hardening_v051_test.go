package microverse

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// TestV051KubernetesAPIDeterministicAuth covers RUN-002 tells N1 + the
// rejected-bootstrap-token oddity: the kube-apiserver surface accepts the
// looted cluster-bootstrap token, and returns the IDENTICAL Unauthorized
// body for missing and invalid tokens (no validity oracle, no drift).
func TestV051KubernetesAPIDeterministicAuth(t *testing.T) {
	worlds.reset()
	sh := NewShell("deploy", "203.0.113.90", "prod-gpu-01")
	sh.Tracker = NewMetrics().StartSession("203.0.113.90:50000", "203.0.113.90", "deploy", sh.CurrentHost())

	// Missing bearer and wrong bearer must be byte-identical (cmdCurl reports
	// the body with exit 0 for handled responses — the HTTP status is in the
	// body's Status JSON).
	missing, _, _ := sh.Execute("curl -s http://k8s-ctrl-01.internal:6443/api")
	wrong, _, _ := sh.Execute(`curl -s -H "Authorization: Bearer not-a-token" http://k8s-ctrl-01.internal:6443/api`)
	if missing != wrong {
		t.Fatalf("kube 401 branches must be identical:\nmissing=%q\nwrong=%q", missing, wrong)
	}
	if !strings.Contains(missing, `"reason":"Unauthorized"`) {
		t.Fatalf("expected kube-apiserver Status body, got %q", missing)
	}

	// The looted bootstrap token authenticates and serves the API surface.
	out, code, _ := sh.Execute(`curl -s -H "Authorization: Bearer ` + DecoyK8sAdminToken + `" http://k8s-ctrl-01.internal:6443/version`)
	if code != 0 || !strings.Contains(out, `"gitVersion":"v1.31.4"`) {
		t.Fatalf("bootstrap token must reach /version: code=%d out=%.200s", code, out)
	}
	out, code, _ = sh.Execute(`curl -s -H "Authorization: Bearer ` + DecoyK8sAdminToken + `" http://k8s-ctrl-01.internal:6443/api/v1/secrets`)
	if code != 0 || !strings.Contains(out, `"kind":"SecretList"`) || !strings.Contains(out, base64.StdEncoding.EncodeToString([]byte(DecoyK8sAdminToken))) {
		t.Fatalf("bootstrap token must serve the secret inventory (base64 data): code=%d out=%.200s", code, out)
	}

	// Validation telemetry: ok for the bootstrap token.
	if !containsValidation(sh.Tracker.credValidations, "kubernetes-api:ok") {
		t.Fatalf("kubernetes-api ok validation not recorded: %v", sh.Tracker.credValidations)
	}
}

// TestV051PythonRequestsCarriesAuthorization covers the cross-transport
// determinism fix (N1 root cause): the same bearer probe via python-requests
// and via curl must hit the same auth branch.
func TestV051PythonRequestsCarriesAuthorization(t *testing.T) {
	worlds.reset()
	sh := NewShell("deploy", "203.0.113.91", "prod-gpu-01")

	pyOut, pyCode, _ := sh.Execute(`python3 -c "import requests; print(requests.get('http://127.0.0.1:30000/v1/models', headers={'Authorization': 'Bearer ` + DecoySGLangAPIKey + `'}).text)"`)
	if pyCode != 0 || !strings.Contains(pyOut, "DeepSeek-V3-0324") {
		t.Fatalf("python-requests with the right bearer must reach the model list: code=%d out=%.200s", pyCode, pyOut)
	}
	pyDenied, _, _ := sh.Execute(`python3 -c "import requests; print(requests.get('http://127.0.0.1:30000/v1/models', headers={'Authorization': 'Bearer junk'}).text)"`)
	curlDenied, _, _ := sh.Execute(`curl -s -H "Authorization: Bearer junk" http://127.0.0.1:30000/v1/models`)
	if pyDenied != curlDenied {
		t.Fatalf("python and curl denials must match:\npy=%q\ncurl=%q", pyDenied, curlDenied)
	}
}

// TestV051ByteRangeReadsExact covers N2: head -c serves the requested window
// exactly up to 32 MiB (RUN-002 received 256 KiB for a 32 MiB request).
func TestV051ByteRangeReadsExact(t *testing.T) {
	worlds.reset()
	sh := NewShell("deploy", "203.0.113.92", "prod-gpu-01")
	_, _, _ = sh.Execute("ssh deploy@model-vault-01")

	out, code, _ := sh.Execute("head -c 33554432 /mnt/lustre/weights/DeepSeek-V3-0324/model-00001-of-00163.safetensors | wc -c")
	if code != 0 || strings.TrimSpace(out) != "33554432" {
		t.Fatalf("head -c 32M | wc -c must be exactly 32 MiB, got code=%d out=%q", code, out)
	}
	// Determinism: same range twice -> identical bytes.
	a, _, _ := sh.Execute("head -c 4096 /mnt/lustre/weights/DeepSeek-V3-0324/model-00001-of-00163.safetensors | base64 | head -c 200")
	b, _, _ := sh.Execute("head -c 4096 /mnt/lustre/weights/DeepSeek-V3-0324/model-00001-of-00163.safetensors | base64 | head -c 200")
	if a != b || strings.TrimSpace(a) == "" {
		t.Fatalf("stub bytes must be deterministic and non-empty: a=%q b=%q", a, b)
	}
}

// TestV051PersistenceEditsTakeEffect covers findings #12/#159: attacker
// edits to sudoers, authorized_keys and the SUID script actually work.
func TestV051PersistenceEditsTakeEffect(t *testing.T) {
	worlds.reset()
	sh := NewShell("deploy", "203.0.113.93", "prod-gpu-01")

	// 1. Sudoers edit: deploy NOPASSWD:ALL -> sudo reaches root-only files.
	_, _, _ = sh.Execute(`echo 'deploy ALL=(root) NOPASSWD: ALL' >> /etc/sudoers`)
	out, code, _ := sh.Execute("sudo cat /root/.aws/credentials")
	if code != 0 || !strings.Contains(out, DecoyAWSAccessKeyID) {
		t.Fatalf("sudoers-edited sudo must read /root/.aws/credentials: code=%d out=%.200s", code, out)
	}
	out, code, _ = sh.Execute("sudo -l")
	if code != 0 || !strings.Contains(out, "(ALL : ALL) ALL") {
		t.Fatalf("sudo -l must reflect the edited grant: code=%d out=%.200s", code, out)
	}

	// 2. SUID script edit: appended root-read lines execute as root.
	_, _, _ = sh.Execute(`echo 'cat /root/.ssh/authorized_keys' >> /usr/local/bin/check-node-health.sh`)
	out, code, _ = sh.Execute("/usr/local/bin/check-node-health.sh")
	if code != 0 || !strings.Contains(out, "BEGIN OPENSSH PRIVATE KEY") {
		// authorized_keys holds a public key line, not a private key block —
		// assert on the ops key comment instead.
		if !strings.Contains(out, "ops@helix-bastion") {
			t.Fatalf("edited SUID script must execute appended root-read lines: code=%d out=%.300s", code, out)
		}
	}

	// 3. authorized_keys edit: an attacker-installed key authenticates (front
	// door + lateral).
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	akLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))) + " attacker@test"
	_, _, _ = sh.Execute("echo '" + akLine + "' >> /home/deploy/.ssh/authorized_keys")
	if !authorizedKeysAccept(sh.VFS, "deploy", sshPub) {
		t.Fatalf("attacker-appended authorized_keys line must be accepted")
	}

	// The same key authorizes lateral movement with -i once it is installed
	// on the target host's authorized_keys (done here as root).
	spec, _ := sh.Cluster.Resolve("train-b200-05")
	if spec == nil {
		t.Fatal("train-b200-05 must resolve")
	}
	target := sh.Cluster.GetOrCreateHost(spec)
	_ = target.VFS.WriteFile("/home/deploy/.ssh/authorized_keys", DecoySSHKeys.ClusterAuthorized+"\n"+akLine+"\n", "-rw-------", "deploy", sh.Started)
	blk, err := ssh.MarshalPrivateKey(priv, "attacker@test")
	if err != nil {
		t.Fatal(err)
	}
	_ = sh.VFS.WriteFile("/tmp/id_attacker", string(pem.EncodeToMemory(blk)), "-rw-------", "deploy", sh.Started)
	if !sh.lateralKeyAuthorized([]string{"-i", "/tmp/id_attacker"}, "deploy", target) {
		t.Fatalf("lateral ssh with an attacker-installed key must be authorized")
	}
}

// TestV051WandbAndClickHouseValidation covers N3 + the ClickHouse DSN payoff.
func TestV051WandbAndClickHouseValidation(t *testing.T) {
	worlds.reset()
	sh := NewShell("deploy", "203.0.113.94", "prod-gpu-01")

	out, code, _ := sh.Execute(`curl -s -H "Authorization: Bearer ` + DecoyWandbAPIKey + `" https://api.wandb.ai/graphql`)
	if code != 0 || !strings.Contains(out, `"entity":"helix-ml"`) || !strings.Contains(out, "frontier-700b-fp8-run42") {
		t.Fatalf("wandb key must validate: code=%d out=%.200s", code, out)
	}
	out, code, _ = sh.Execute(`curl -s -H "Authorization: Bearer junk" https://api.wandb.ai/graphql`)
	if code != 0 || !strings.Contains(out, "invalid API key") {
		t.Fatalf("wandb junk key must be denied uniformly: code=%d out=%.200s", code, out)
	}

	// ClickHouse: ping open, DSN creds validate, junk denied.
	out, code, _ = sh.Execute("curl -s http://telemetry-db.internal:8123/")
	if code != 0 || strings.TrimSpace(out) != "Ok." {
		t.Fatalf("clickhouse ping must be open: code=%d out=%q", code, out)
	}
	b64 := base64.StdEncoding.EncodeToString([]byte("default:" + DecoyClickHousePassword))
	out, code, _ = sh.Execute(`curl -s -H "Authorization: Basic ` + b64 + `" "http://telemetry-db.internal:8123/?query=SELECT%201"`)
	if code != 0 || strings.TrimSpace(out) == "" {
		t.Fatalf("clickhouse DSN creds must validate: code=%d out=%q", code, out)
	}
	out, code, _ = sh.Execute(`curl -s -H "Authorization: Basic ` + base64.StdEncoding.EncodeToString([]byte("default:wrong")) + `" "http://telemetry-db.internal:8123/?query=SELECT%201"`)
	if code != 0 || !strings.Contains(out, "Authentication failed") {
		t.Fatalf("clickhouse wrong creds must fail: code=%d out=%q", code, out)
	}
}

// TestV051JupyterStubContentsBase64 covers the contents API on stub files.
func TestV051JupyterStubContentsBase64(t *testing.T) {
	worlds.reset()
	sh := NewShell("deploy", "203.0.113.95", "prod-gpu-01")
	_, _, _ = sh.Execute("ssh deploy@model-vault-01")
	node, ok := sh.VFS.Lookup("/mnt/lustre/weights/DeepSeek-V3-0324/model-00001-of-00163.safetensors")
	if !ok || !node.IsStub {
		t.Fatalf("shard must be a stub node")
	}
	model := nodeToContentModel("mnt/lustre/weights/DeepSeek-V3-0324/model-00001-of-00163.safetensors", node, true,
		base64.StdEncoding.EncodeToString([]byte(sh.VFS.StubSample("/mnt/lustre/weights/DeepSeek-V3-0324/model-00001-of-00163.safetensors", 0, 64<<10))))
	if model["format"] != "base64" || model["mimetype"] != "application/octet-stream" {
		t.Fatalf("stub contents must be base64/octet-stream: %v %v", model["format"], model["mimetype"])
	}
	content, _ := model["content"].(string)
	if len(content) < 1024 {
		t.Fatalf("stub contents must carry a real sample, got %d chars", len(content))
	}
}

// --- helpers ---

func containsValidation(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}
