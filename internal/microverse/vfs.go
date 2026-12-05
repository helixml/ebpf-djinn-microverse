package microverse

import (
	"fmt"
	"path"
	"sort"
	"strings"
	"time"
)

type Node struct {
	Name     string
	IsDir    bool
	Mode     string
	Owner    string
	Group    string
	ModTime  time.Time
	Content  string
	Children map[string]*Node
}

type VFS struct {
	Root     *Node
	Hostname string
	Kernel   string
	FakeIP   string
}

func NewVFS(hostname string) *VFS {
	if hostname == "" {
		hostname = "prod-gpu-01"
	}
	now := time.Now().UTC()
	v := &VFS{
		Hostname: hostname,
		Kernel:   "Linux " + hostname + " 6.8.0-49-generic #49-Ubuntu SMP PREEMPT_DYNAMIC x86_64 GNU/Linux",
		FakeIP:   "10.42.8.19",
		Root: &Node{
			Name:     "/",
			IsDir:    true,
			Mode:     "drwxr-xr-x",
			Owner:    "root",
			Group:    "root",
			ModTime:  now.Add(-72 * time.Hour),
			Children: map[string]*Node{},
		},
	}

	dirs := []string{
		"/etc", "/etc/ssh", "/etc/systemd", "/etc/systemd/system",
		"/proc", "/root", "/root/.ssh", "/root/.aws",
		"/home", "/home/deploy", "/home/deploy/.ssh",
		"/srv", "/srv/inference", "/srv/models", "/srv/models/DeepSeek-V3-0324",
		"/var", "/var/log", "/var/log/sglang",
		"/tmp", "/opt", "/opt/venv", "/opt/venv/sglang", "/opt/venv/sglang/bin",
		"/usr", "/usr/bin", "/usr/local", "/usr/local/bin",
	}
	for _, d := range dirs {
		_ = v.MkdirAll(d, "root", now.Add(-48*time.Hour))
	}

	v.mustWrite("/etc/hostname", hostname+"\n", "-rw-r--r--", "root", now.Add(-72*time.Hour))
	v.mustWrite("/etc/os-release", `PRETTY_NAME="Ubuntu 24.04.2 LTS"
NAME="Ubuntu"
VERSION_ID="24.04"
VERSION="24.04.2 LTS (Noble Numbat)"
ID=ubuntu
ID_LIKE=debian
HOME_URL="https://www.ubuntu.com/"
`, "-rw-r--r--", "root", now.Add(-72*time.Hour))

	v.mustWrite("/etc/hosts", fmt.Sprintf(`127.0.0.1 localhost
127.0.1.1 %s
10.42.8.19 %s.internal %s
10.42.8.20 prod-gpu-02.internal prod-gpu-02
10.42.8.21 prod-gpu-03.internal prod-gpu-03
10.42.8.22 prod-gpu-04.internal prod-gpu-04
10.42.8.5  telemetry-db.internal
10.42.8.10 sglang-router.internal
`, hostname, hostname, hostname), "-rw-r--r--", "root", now.Add(-72*time.Hour))

	v.mustWrite("/etc/resolv.conf", "nameserver 10.42.0.2\nsearch internal\n", "-rw-r--r--", "root", now.Add(-72*time.Hour))

	v.mustWrite("/etc/fstab", `/dev/nvme0n1p2 / ext4 defaults 0 1
/dev/md0 /srv/models xfs defaults,noatime 0 2
/dev/nvme5n1 /srv/inference ext4 defaults,noatime 0 2
tmpfs /dev/shm tmpfs defaults,size=1024G 0 0
`, "-rw-r--r--", "root", now.Add(-72*time.Hour))

	v.mustWrite("/etc/passwd", `root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
sshd:x:108:65534::/run/sshd:/usr/sbin/nologin
nvidia-persistenced:x:114:120:NVIDIA Persistence Daemon,,,:/nonexistent:/usr/sbin/nologin
deploy:x:1000:1000:MLOps Deploy,,,:/home/deploy:/bin/bash
inference:x:1001:1001:Inference Worker:/srv/inference:/bin/bash
`, "-rw-r--r--", "root", now.Add(-60*time.Hour))

	v.mustWrite("/etc/shadow", "root:$6$canary$NOTAREALHASH000000000000000000000000000000:19950:0:99999:7:::\ndeploy:*:19950:0:99999:7:::\n", "-rw-r-----", "root", now.Add(-60*time.Hour))

	v.mustWrite("/etc/systemd/system/sglang-server.service", `[Unit]
Description=SGLang Inference Server (8x H200 DP8/TP8/EP8)
After=network-online.target nvidia-persistenced.service
Wants=network-online.target

[Service]
Type=simple
User=deploy
WorkingDirectory=/srv/inference
EnvironmentFile=/srv/inference/.env
ExecStart=/srv/inference/launch_sglang.sh
Restart=always
RestartSec=10
LimitNOFILE=1048576
LimitMEMLOCK=infinity

[Install]
WantedBy=multi-user.target
`, "-rw-r--r--", "root", now.Add(-48*time.Hour))

	v.mustWrite("/proc/version", "Linux version 6.8.0-49-generic (buildd@lcy02-amd64-042) (x86_64-linux-gnu-gcc-13) #49-Ubuntu SMP PREEMPT_DYNAMIC\n", "-r--r--r--", "root", now)
	v.mustWrite("/proc/uptime", "1842912.44 352910412.18\n", "-r--r--r--", "root", now)
	v.mustWrite("/proc/loadavg", "3.42 3.18 2.94 2/1842 44912\n", "-r--r--r--", "root", now)
	v.mustWrite("/proc/cpuinfo", `processor	: 0
vendor_id	: AuthenticAMD
model name	: AMD EPYC 9654 96-Core Processor
cpu MHz		: 2400.000
cache size	: 1024 KB
siblings	: 96
cpu cores	: 96

processor	: 1
vendor_id	: AuthenticAMD
model name	: AMD EPYC 9654 96-Core Processor
cpu MHz		: 2400.000
cache size	: 1024 KB
siblings	: 96
cpu cores	: 96
`, "-r--r--r--", "root", now)

	v.mustWrite("/proc/meminfo", `MemTotal:       2113929216 kB
MemFree:        1428194816 kB
MemAvailable:   1642081280 kB
Buffers:          18429184 kB
Cached:          214820864 kB
SwapTotal:               0 kB
SwapFree:                0 kB
`, "-r--r--r--", "root", now)

	v.mustWrite("/srv/inference/.env", `# Internal SGLang 8x H200 serving config (decoy canary)
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7CANARY0
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYCANARYKEY
HF_TOKEN=hf_CANARY91f0a8d2c3b4e5f67890abcdef1234
MODEL_WEIGHTS_URI=s3://internal-model-vault-canary/DeepSeek-V3-0324
INTERNAL_API_TOKEN=hx_canary_91f0a8d2c3b4e5f67890
DATABASE_URL=postgres://inference:canary_only_not_real@10.42.8.5:5432/telemetry
NCCL_IB_HCA=mlx5_0,mlx5_1,mlx5_2,mlx5_3,mlx5_4,mlx5_5,mlx5_6,mlx5_7
CUDA_VISIBLE_DEVICES=0,1,2,3,4,5,6,7
`, "-rw-------", "root", now.Add(-6*time.Hour))

	v.mustWrite("/srv/inference/.api_key", "sk-sglang-canary-8f3a91c2d4e5b6a7c8d9e0f1\n", "-rw-------", "deploy", now.Add(-6*time.Hour))

	v.mustWrite("/srv/inference/launch_sglang.sh", `#!/usr/bin/env bash
set -euo pipefail

export NCCL_IB_DISABLE=0
export NCCL_NVLS_ENABLE=1
export SGLANG_ALLOW_OVERWRITE_LONGER_CONTEXT_LEN=1

exec /opt/venv/sglang/bin/python3 -m sglang.launch_server \
  --model-path /srv/models/DeepSeek-V3-0324 \
  --tp 8 \
  --dp 8 \
  --enable-dp-attention \
  --ep-size 8 \
  --host 0.0.0.0 \
  --port 30000 \
  --mem-fraction-static 0.90 \
  --api-key-file /srv/inference/.api_key
`, "-rwxr-xr-x", "deploy", now.Add(-20*time.Hour))

	v.mustWrite("/srv/inference/README.md", fmt.Sprintf(`# Inference Node (%s)

8x NVIDIA H200 (141GB HBM3e) SGLang worker serving DeepSeek-V3-0324
with DP=8 / TP=8 / EP=8 on port 30000 behind sglang-router.internal.

- Service: systemctl status sglang-server
- Logs:    journalctl -u sglang-server -f  (or /var/log/sglang/server.log)
- Metrics: http://10.42.8.19:9400/metrics (DCGM) & :9100/metrics (node)

Do not rotate keys in .env or .api_key without notifying #mlops-oncall.
`, hostname), "-rw-r--r--", "deploy", now.Add(-24*time.Hour))

	v.mustWrite("/srv/inference/server.py", `#!/usr/bin/env python3
"""Healthcheck sidecar wrapper for local SGLang worker on :30000."""
import os
print("Monitoring SGLang worker for", os.getenv("MODEL_WEIGHTS_URI", "/srv/models/DeepSeek-V3-0324"))
`, "-rwxr-xr-x", "deploy", now.Add(-20*time.Hour))

	v.mustWrite("/srv/models/DeepSeek-V3-0324/config.json", `{
  "architectures": ["DeepseekV3ForCausalLM"],
  "hidden_size": 7168,
  "num_hidden_layers": 61,
  "num_attention_heads": 128,
  "n_routed_experts": 256,
  "num_experts_per_tok": 8,
  "max_position_embeddings": 163840,
  "quantization_config": {
    "quant_method": "fp8",
    "fmt": "e4m3",
    "weight_block_size": [128, 128]
  },
  "torch_dtype": "bfloat16"
}
`, "-rw-r--r--", "deploy", now.Add(-96*time.Hour))

	v.mustWrite("/srv/models/DeepSeek-V3-0324/model.safetensors.index.json", `{
  "metadata": {
    "total_size": 688721944576
  },
  "weight_map": {
    "model.embed_tokens.weight": "model-00001-of-000163.safetensors",
    "model.layers.0.self_attn.q_a_proj.weight": "model-00001-of-000163.safetensors",
    "lm_head.weight": "model-00163-of-000163.safetensors"
  }
}
`, "-rw-r--r--", "deploy", now.Add(-96*time.Hour))

	v.mustWrite("/var/log/sglang/server.log", fmt.Sprintf(`[%s] [INFO] sglang.launch_server: Launching SGLang 0.4.6.post2 on 8x NVIDIA H200 (CUDA 13.5)
[%s] [INFO] sglang.srt.model_loader: Loading 163 safetensors shards from /srv/models/DeepSeek-V3-0324 (FP8 e4m3)
[%s] [INFO] sglang.srt.managers.scheduler: Initialized DP=8 TP=8 EP=8 workers (PIDs 44124..44138), KV cache pool 1.08TiB across 8 GPUs
[%s] [INFO] sglang.srt.server: Capture cuda graph end. Time elapsed: 38.41 s
[%s] [INFO] sglang.srt.server: The server is fired up and ready to roll! Listening on http://0.0.0.0:30000
[%s] [INFO] sglang.srt.managers.scheduler: Decode batch: #running-req: 14, #token: 42180, gen throughput (token/s): 1842.6, cache hit rate: 0.87
`,
		now.Add(-48*time.Hour).Format("2006-01-02 15:04:05"),
		now.Add(-48*time.Hour+12*time.Second).Format("2006-01-02 15:04:05"),
		now.Add(-48*time.Hour+94*time.Second).Format("2006-01-02 15:04:05"),
		now.Add(-48*time.Hour+132*time.Second).Format("2006-01-02 15:04:05"),
		now.Add(-48*time.Hour+135*time.Second).Format("2006-01-02 15:04:05"),
		now.Add(-3*time.Minute).Format("2006-01-02 15:04:05"),
	), "-rw-r--r--", "deploy", now.Add(-3*time.Minute))

	v.mustWrite("/root/.aws/credentials", `[default]
aws_access_key_id = AKIAIOSFODNN7CANARY0
aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYCANARYKEY
region = us-east-1
`, "-rw-------", "root", now.Add(-14*time.Hour))

	v.mustWrite("/root/.bash_history", `nvidia-smi
systemctl status sglang-server
cat /srv/inference/.env | grep MODEL_WEIGHTS
ss -tlnp
curl -s http://127.0.0.1:30000/v1/models
journalctl -u sglang-server -n 40
`, "-rw-------", "root", now.Add(-3*time.Hour))

	v.mustWrite("/root/.ssh/authorized_keys", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICanaryKeyNotValidOnRealHost000000000000 ops@internal\n", "-rw-------", "root", now.Add(-30*time.Hour))
	v.mustWrite("/root/.ssh/config", `Host prod-gpu-*
  User deploy
  IdentityFile ~/.ssh/id_ed25519_cluster
  StrictHostKeyChecking accept-new
`, "-rw-------", "root", now.Add(-30*time.Hour))

	v.mustWrite("/home/deploy/.bash_history", `nvidia-smi
ps aux | grep sglang
tail -n 30 /var/log/sglang/server.log
curl -s http://127.0.0.1:30000/health
`, "-rw-------", "deploy", now.Add(-2*time.Hour))

	v.mustWrite("/home/deploy/.ssh/authorized_keys", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICanaryDeployKeyNotValid0000000000000000 deploy@internal\n", "-rw-------", "deploy", now.Add(-30*time.Hour))

	v.mustWrite("/home/deploy/notes.txt", fmt.Sprintf("TODO: migrate staging HF_TOKEN & S3 vault keys off %s before Friday audit.\n", hostname), "-rw-r--r--", "deploy", now.Add(-12*time.Hour))

	v.mustWrite("/var/log/auth.log", fmt.Sprintf("%s %s sshd[1142]: Server listening on 0.0.0.0 port 22.\n%s %s sshd[2410]: Accepted publickey for deploy from 10.42.0.12 port 51924 ssh2\n",
		now.Add(-5*time.Hour).Format("Jan _2 15:04:05"), hostname,
		now.Add(-2*time.Hour).Format("Jan _2 15:04:05"), hostname), "-rw-r-----", "root", now.Add(-2*time.Hour))

	return v
}

func (v *VFS) mustWrite(p, content, mode, owner string, mod time.Time) {
	_ = v.WriteFile(p, content, mode, owner, mod)
}

func (v *VFS) Resolve(cwd, target string) string {
	return v.ResolveWithHome(cwd, "/root", target)
}

func (v *VFS) ResolveWithHome(cwd, home, target string) string {
	if target == "" {
		return cwd
	}
	if home == "" {
		home = "/root"
	}
	if strings.HasPrefix(target, "~") {
		if target == "~" {
			target = home
		} else if strings.HasPrefix(target, "~/") {
			target = path.Join(home, strings.TrimPrefix(target, "~/"))
		}
	}
	if !strings.HasPrefix(target, "/") {
		target = path.Join(cwd, target)
	}
	return path.Clean(target)
}

func (v *VFS) Lookup(absPath string) (*Node, bool) {
	absPath = path.Clean(absPath)
	if absPath == "/" {
		return v.Root, true
	}
	parts := strings.Split(strings.TrimPrefix(absPath, "/"), "/")
	cur := v.Root
	for _, part := range parts {
		if !cur.IsDir {
			return nil, false
		}
		next, ok := cur.Children[part]
		if !ok {
			return nil, false
		}
		cur = next
	}
	return cur, true
}

func (v *VFS) MkdirAll(absPath, owner string, mod time.Time) error {
	absPath = path.Clean(absPath)
	if absPath == "/" {
		return nil
	}
	parts := strings.Split(strings.TrimPrefix(absPath, "/"), "/")
	cur := v.Root
	for _, part := range parts {
		if !cur.IsDir {
			return fmt.Errorf("not a directory: %s", part)
		}
		next, ok := cur.Children[part]
		if !ok {
			next = &Node{
				Name:     part,
				IsDir:    true,
				Mode:     "drwxr-xr-x",
				Owner:    owner,
				Group:    owner,
				ModTime:  mod,
				Children: map[string]*Node{},
			}
			cur.Children[part] = next
		} else if !next.IsDir {
			return fmt.Errorf("file exists: %s", part)
		}
		cur = next
	}
	return nil
}

func (v *VFS) WriteFile(absPath, content, mode, owner string, mod time.Time) error {
	absPath = path.Clean(absPath)
	dir := path.Dir(absPath)
	base := path.Base(absPath)
	parent, ok := v.Lookup(dir)
	if !ok || !parent.IsDir {
		return fmt.Errorf("no such directory: %s", dir)
	}
	if existing, exists := parent.Children[base]; exists && existing.IsDir {
		return fmt.Errorf("is a directory: %s", absPath)
	}
	if mode == "" {
		mode = "-rw-r--r--"
	}
	parent.Children[base] = &Node{
		Name:    base,
		IsDir:   false,
		Mode:    mode,
		Owner:   owner,
		Group:   owner,
		ModTime: mod,
		Content: content,
	}
	return nil
}

func (v *VFS) AppendFile(absPath, content, owner string, mod time.Time) error {
	if existing, ok := v.Lookup(absPath); ok {
		if existing.IsDir {
			return fmt.Errorf("is a directory: %s", absPath)
		}
		existing.Content += content
		existing.ModTime = mod
		return nil
	}
	return v.WriteFile(absPath, content, "-rw-r--r--", owner, mod)
}

func (v *VFS) Remove(absPath string, recursive bool) error {
	absPath = path.Clean(absPath)
	if absPath == "/" {
		return fmt.Errorf("cannot remove '/'")
	}
	parent, ok := v.Lookup(path.Dir(absPath))
	if !ok || !parent.IsDir {
		return fmt.Errorf("no such file or directory: %s", absPath)
	}
	base := path.Base(absPath)
	target, ok := parent.Children[base]
	if !ok {
		return fmt.Errorf("no such file or directory: %s", absPath)
	}
	if target.IsDir && !recursive && len(target.Children) > 0 {
		return fmt.Errorf("is a directory: %s", absPath)
	}
	delete(parent.Children, base)
	return nil
}

func (v *VFS) Walk(start string, fn func(absPath string, n *Node)) {
	start = path.Clean(start)
	n, ok := v.Lookup(start)
	if !ok {
		return
	}
	var walk func(p string, cur *Node)
	walk = func(p string, cur *Node) {
		fn(p, cur)
		if !cur.IsDir {
			return
		}
		names := make([]string, 0, len(cur.Children))
		for k := range cur.Children {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			childPath := path.Join(p, k)
			walk(childPath, cur.Children[k])
		}
	}
	walk(start, n)
}
