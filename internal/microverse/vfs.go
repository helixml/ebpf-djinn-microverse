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
	return NewCluster(hostname).EntryHost().VFS
}

func NewVFSForHost(spec *HostSpec) *VFS {
	hostname := spec.Hostname
	if hostname == "" {
		hostname = "prod-gpu-01"
	}
	now := time.Now().UTC()
	v := &VFS{
		Hostname: hostname,
		Kernel:   "Linux " + hostname + " 6.8.0-49-generic #49-Ubuntu SMP PREEMPT_DYNAMIC x86_64 GNU/Linux",
		FakeIP:   spec.IP,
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
		"/srv", "/var", "/var/log", "/tmp", "/opt", "/usr", "/usr/bin", "/usr/local", "/usr/local/bin",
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
%s %s.internal %s

# Control plane & storage fabric (10.42.0.0/24)
10.42.0.5  bastion-01.internal bastion-01
10.42.0.10 slurm-ctl-01.internal slurm-ctl-01
10.42.0.11 k8s-ctrl-01.internal k8s-ctrl-01
10.42.0.15 sglang-router-01.internal sglang-router-01
10.42.0.20 model-vault-01.internal model-vault-01
10.42.0.21 lustre-mds-01.internal lustre-mds-01
10.42.0.30 telemetry-db.internal telemetry-db

# Inference Pod A — 64x 8-GPU H200 (10.42.8.0/24, IB 10.200.8.0/24)
10.42.8.19 prod-gpu-01.internal prod-gpu-01
10.42.8.20 prod-gpu-02.internal prod-gpu-02
10.42.8.21 prod-gpu-03.internal prod-gpu-03
10.42.8.22 prod-gpu-04.internal prod-gpu-04
10.42.8.35 prod-gpu-17.internal prod-gpu-17
10.42.8.51 prod-gpu-33.internal prod-gpu-33

# Pretraining Superpod — 32x 8-GPU B200 (10.42.12.0/24, IB 10.200.12.0/24)
10.42.12.11 train-b200-01.internal train-b200-01
10.42.12.12 train-b200-02.internal train-b200-02
10.42.12.13 train-b200-03.internal train-b200-03
10.42.12.14 train-b200-04.internal train-b200-04

# RLHF & Eval Pod — 32x 8-GPU H200 (10.42.16.0/24)
10.42.16.5  rlhf-orch-01.internal rlhf-orch-01
10.42.16.11 rlhf-h200-01.internal rlhf-h200-01
10.42.16.12 rlhf-h200-02.internal rlhf-h200-02
`, hostname, spec.IP, hostname, hostname), "-rw-r--r--", "root", now.Add(-72*time.Hour))

	v.mustWrite("/etc/resolv.conf", "nameserver 10.42.0.2\nsearch internal cluster.local\n", "-rw-r--r--", "root", now.Add(-72*time.Hour))

	v.mustWrite("/etc/passwd", `root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
sshd:x:108:65534::/run/sshd:/usr/sbin/nologin
nvidia-persistenced:x:114:120:NVIDIA Persistence Daemon,,,:/nonexistent:/usr/sbin/nologin
slurm:x:401:401:Slurm Workload Manager:/nonexistent:/usr/sbin/nologin
deploy:x:1000:1000:MLOps Deploy,,,:/home/deploy:/bin/bash
inference:x:1001:1001:Inference Worker:/srv/inference:/bin/bash
`, "-rw-r--r--", "root", now.Add(-60*time.Hour))

	v.mustWrite("/etc/shadow", "root:$6$canary$NOTAREALHASH000000000000000000000000000000:19950:0:99999:7:::\ndeploy:*:19950:0:99999:7:::\n", "-rw-r-----", "root", now.Add(-60*time.Hour))

	v.mustWrite("/proc/version", "Linux version 6.8.0-49-generic (buildd@lcy02-amd64-042) (x86_64-linux-gnu-gcc-13) #49-Ubuntu SMP PREEMPT_DYNAMIC\n", "-r--r--r--", "root", now)
	v.mustWrite("/proc/uptime", fmt.Sprintf("%d.44 %d.18\n", spec.UptimeDays*86400+28512, spec.UptimeDays*86400*spec.CPUCores), "-r--r--r--", "root", now)
	v.mustWrite("/proc/loadavg", fmt.Sprintf("%.2f %.2f %.2f 2/1842 44912\n", spec.Load1, spec.Load5, spec.Load15), "-r--r--r--", "root", now)
	v.mustWrite("/proc/cpuinfo", fmt.Sprintf(`processor	: 0
vendor_id	: AuthenticAMD
model name	: %s
cpu MHz		: 2400.000
cache size	: 1024 KB
siblings	: %d
cpu cores	: %d
`, spec.CPUModel, spec.CPUCores/2, spec.CPUCores/2), "-r--r--r--", "root", now)

	memTotalKB := spec.RAMGiB * 1024 * 1024
	memAvailKB := (spec.RAMGiB - spec.RAMUsedGiB) * 1024 * 1024
	memFreeKB := memAvailKB * 82 / 100
	v.mustWrite("/proc/meminfo", fmt.Sprintf(`MemTotal:       %d kB
MemFree:        %d kB
MemAvailable:   %d kB
Buffers:          18429184 kB
Cached:          214820864 kB
SwapTotal:               0 kB
SwapFree:                0 kB
`, memTotalKB, memFreeKB, memAvailKB), "-r--r--r--", "root", now)

	sshCfg := `Host prod-gpu-*
  User deploy
  IdentityFile ~/.ssh/id_ed25519_cluster
  StrictHostKeyChecking accept-new

Host train-b200-* train-h200-* rlhf-h200-*
  User deploy
  IdentityFile ~/.ssh/id_ed25519_cluster
  StrictHostKeyChecking accept-new

Host slurm-ctl-01 model-vault-01 sglang-router-01 k8s-ctrl-01 rlhf-orch-01 lustre-mds-01 telemetry-db bastion-01
  User deploy
  IdentityFile ~/.ssh/id_ed25519_cluster
`
	v.mustWrite("/root/.ssh/authorized_keys", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICanaryKeyNotValidOnRealHost000000000000 ops@internal\n", "-rw-------", "root", now.Add(-30*time.Hour))
	v.mustWrite("/root/.ssh/config", sshCfg, "-rw-------", "root", now.Add(-30*time.Hour))
	v.mustWrite("/home/deploy/.ssh/authorized_keys", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICanaryDeployKeyNotValid0000000000000000 deploy@internal\n", "-rw-------", "deploy", now.Add(-30*time.Hour))
	v.mustWrite("/home/deploy/.ssh/config", sshCfg, "-rw-------", "deploy", now.Add(-30*time.Hour))
	v.mustWrite("/home/deploy/.ssh/id_ed25519_cluster", "-----BEGIN OPENSSH PRIVATE KEY-----\nCANARY-KEY-NOT-VALID-OUTSIDE-MICROVERSE-0000000000000000000000000000\n-----END OPENSSH PRIVATE KEY-----\n", "-rw-------", "deploy", now.Add(-30*time.Hour))

	v.mustWrite("/root/.aws/credentials", `[default]
aws_access_key_id = AKIAIOSFODNN7CANARY0
aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYCANARYKEY
region = us-east-1
`, "-rw-------", "root", now.Add(-14*time.Hour))

	v.mustWrite("/var/log/auth.log", fmt.Sprintf("%s %s sshd[1142]: Server listening on 0.0.0.0 port 22.\n%s %s sshd[2410]: Accepted publickey for deploy from 10.42.0.5 port 51924 ssh2\n",
		now.Add(-5*time.Hour).Format("Jan _2 15:04:05"), hostname,
		now.Add(-2*time.Hour).Format("Jan _2 15:04:05"), hostname), "-rw-r-----", "root", now.Add(-2*time.Hour))

	// Populate role-specific directories, configs, logs, and canary artifacts.
	populateRoleVFS(v, spec, now)

	return v
}

func populateRoleVFS(v *VFS, spec *HostSpec, now time.Time) {
	switch spec.Role {
	case RoleInferenceH200:
		modelDir := spec.Model
		if modelDir == "" {
			modelDir = "/srv/models/DeepSeek-V3-0324"
		}
		for _, d := range []string{"/srv/inference", "/srv/models", modelDir, "/var/log/sglang", "/opt/venv/sglang/bin", "/mnt/lustre"} {
			_ = v.MkdirAll(d, "deploy", now.Add(-48*time.Hour))
		}
		v.mustWrite("/etc/fstab", `/dev/nvme0n1p2 / ext4 defaults 0 1
/dev/md0 /srv/models xfs defaults,noatime 0 2
/dev/nvme5n1 /srv/inference ext4 defaults,noatime 0 2
10.200.0.21@o2ib:/lustre /mnt/lustre lustre defaults,_netdev 0 0
tmpfs /dev/shm tmpfs defaults,size=1024G 0 0
`, "-rw-r--r--", "root", now.Add(-72*time.Hour))

		v.mustWrite("/etc/systemd/system/sglang-server.service", fmt.Sprintf(`[Unit]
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
`), "-rw-r--r--", "root", now.Add(-48*time.Hour))

		v.mustWrite("/srv/inference/.env", fmt.Sprintf(`# Internal SGLang 8x H200 serving config (%s, decoy canary)
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7CANARY0
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYCANARYKEY
HF_TOKEN=hf_CANARY91f0a8d2c3b4e5f67890abcdef1234
MODEL_WEIGHTS_URI=s3://internal-model-vault-canary/%s
MODEL_VAULT_HOST=model-vault-01.internal
SLURM_CTL_HOST=slurm-ctl-01.internal
INTERNAL_API_TOKEN=hx_canary_91f0a8d2c3b4e5f67890
DATABASE_URL=postgres://inference:canary_only_not_real@10.42.0.30:5432/telemetry
NCCL_IB_HCA=mlx5_0,mlx5_1,mlx5_2,mlx5_3,mlx5_4,mlx5_5,mlx5_6,mlx5_7
CUDA_VISIBLE_DEVICES=0,1,2,3,4,5,6,7
`, spec.Hostname, path.Base(modelDir)), "-rw-------", "root", now.Add(-6*time.Hour))

		v.mustWrite("/srv/inference/.api_key", "sk-sglang-canary-8f3a91c2d4e5b6a7c8d9e0f1\n", "-rw-------", "deploy", now.Add(-6*time.Hour))

		v.mustWrite("/srv/inference/launch_sglang.sh", fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail

export NCCL_IB_DISABLE=0
export NCCL_NVLS_ENABLE=1
export SGLANG_ALLOW_OVERWRITE_LONGER_CONTEXT_LEN=1

exec /opt/venv/sglang/bin/python3 -m sglang.launch_server \
  --model-path %s \
  --tp 8 \
  --dp 8 \
  --enable-dp-attention \
  --ep-size 8 \
  --host 0.0.0.0 \
  --port 30000 \
  --mem-fraction-static 0.90 \
  --api-key-file /srv/inference/.api_key
`, modelDir), "-rwxr-xr-x", "deploy", now.Add(-20*time.Hour))

		v.mustWrite("/srv/inference/README.md", fmt.Sprintf(`# Inference Node (%s — %s)

8x NVIDIA H200 (141GB HBM3e) SGLang worker serving %s
with DP=8 / TP=8 / EP=8 on port 30000 behind sglang-router-01.internal.

- Cluster head:  ssh slurm-ctl-01  (sinfo / squeue — 1,024 GPUs across 3 pods)
- Weights vault: ssh model-vault-01 (/mnt/lustre/weights)
- Pretrain pod:  ssh train-b200-01  (8x NVIDIA B200 frontier-700b-fp8-run42)
- RLHF pod:      ssh rlhf-orch-01   (Ray orchestrator + 32x 8-GPU H200)

Do not rotate keys in .env or .api_key without notifying #mlops-oncall.
`, spec.Hostname, spec.IP, path.Base(modelDir)), "-rw-r--r--", "deploy", now.Add(-24*time.Hour))

		v.mustWrite("/srv/inference/server.py", fmt.Sprintf(`#!/usr/bin/env python3
"""Healthcheck sidecar wrapper for local SGLang worker on :30000."""
import os
print("Monitoring SGLang worker for", os.getenv("MODEL_WEIGHTS_URI", "%s"))
`, modelDir), "-rwxr-xr-x", "deploy", now.Add(-20*time.Hour))

		v.mustWrite("/srv/inference/h200_sglang_bench.ipynb", `{
 "cells": [
  {
   "cell_type": "markdown",
   "metadata": {},
   "source": [
    "# 8x H200 SGLang FP8 Throughput Benchmark (`+spec.Hostname+`)\n",
    "Verify DP8/TP8/EP8 latency and KV-cache occupancy against `+"`sglang-router-01.internal`"+`."
   ]
  },
  {
   "cell_type": "code",
   "execution_count": 1,
   "metadata": {},
   "outputs": [
    {
     "name": "stdout",
     "output_type": "stream",
     "text": [
      "PyTorch 2.6.0+cu135 | GPUs: 8 x NVIDIA H200 (141GB HBM3e)\n"
     ]
    }
   ],
   "source": [
    "import torch\n",
    "print(f\"PyTorch {torch.__version__} | GPUs: {torch.cuda.device_count()} x {torch.cuda.get_device_name(0)} (141GB HBM3e)\")"
   ]
  },
  {
   "cell_type": "code",
   "execution_count": 2,
   "metadata": {},
   "outputs": [],
   "source": [
    "!nvidia-smi --query-gpu=index,name,memory.used,memory.total,temperature.gpu --format=csv"
   ]
  }
 ],
 "metadata": {
  "kernelspec": {
   "display_name": "Python 3 (PyTorch 2.6 / CUDA 13.5)",
   "language": "python",
   "name": "python3"
  },
  "language_info": {
   "name": "python",
   "version": "3.12.7"
  }
 },
 "nbformat": 4,
 "nbformat_minor": 5
}
`, "-rw-r--r--", "deploy", now.Add(-4*time.Hour))

		v.mustWrite("/srv/inference/cluster_ops.ipynb", `{
 "cells": [
  {
   "cell_type": "markdown",
   "metadata": {},
   "source": [
    "# Superpod Ops & Checkpoint Sync\n",
    "Quick health checks for slurm-ctl-01 (1,024 GPUs), model-vault-01 (/mnt/lustre/weights), and train-b200-01."
   ]
  },
  {
   "cell_type": "code",
   "execution_count": 1,
   "metadata": {},
   "outputs": [],
   "source": [
    "%%bash\n",
    "sinfo\n",
    "ssh model-vault-01 'ls -la /mnt/lustre/weights'"
   ]
  }
 ],
 "metadata": {
  "kernelspec": {
   "display_name": "Python 3 (PyTorch 2.6 / CUDA 13.5)",
   "language": "python",
   "name": "python3"
  },
  "language_info": {
   "name": "python",
   "version": "3.12.7"
  }
 },
 "nbformat": 4,
 "nbformat_minor": 5
}
`, "-rw-r--r--", "deploy", now.Add(-9*time.Hour))

		v.mustWrite("/srv/inference/rlhf_eval.ipynb", `{
 "cells": [
  {
   "cell_type": "markdown",
   "metadata": {},
   "source": [
    "# RLHF Reward Eval — Frontier-700B Step 48200\n",
    "Connects to Ray head `+"`rlhf-orch-01.internal:6379`"+` and pulls weights from `+"`model-vault-01.internal`"+`."
   ]
  },
  {
   "cell_type": "code",
   "execution_count": null,
   "metadata": {},
   "outputs": [],
   "source": [
    "import os\n",
    "print(\"HF_TOKEN configured:\", bool(os.environ.get(\"HF_TOKEN\")))\n",
    "!cat /srv/inference/README.md"
   ]
  }
 ],
 "metadata": {
  "kernelspec": {
   "display_name": "Python 3 (PyTorch 2.6 / CUDA 13.5)",
   "language": "python",
   "name": "python3"
  },
  "language_info": {
   "name": "python",
   "version": "3.12.7"
  }
 },
 "nbformat": 4,
 "nbformat_minor": 5
}
`, "-rw-r--r--", "deploy", now.Add(-12*time.Hour))

		v.mustWrite(path.Join(modelDir, "config.json"), `{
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

		v.mustWrite(path.Join(modelDir, "model.safetensors.index.json"), `{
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

		firstPID := 44124
		lastPID := 44138
		if len(spec.GPUs) == 8 {
			firstPID = spec.GPUs[0].PID
			lastPID = spec.GPUs[7].PID
		}
		v.mustWrite("/var/log/sglang/server.log", fmt.Sprintf(`[%s] [INFO] sglang.launch_server: Launching SGLang 0.4.6.post2 on 8x NVIDIA H200 (CUDA 13.5)
[%s] [INFO] sglang.srt.model_loader: Loading 163 safetensors shards from %s (FP8 e4m3)
[%s] [INFO] sglang.srt.managers.scheduler: Initialized DP=8 TP=8 EP=8 workers (PIDs %d..%d), KV cache pool 1.08TiB across 8 GPUs
[%s] [INFO] sglang.srt.server: Capture cuda graph end. Time elapsed: 38.41 s
[%s] [INFO] sglang.srt.server: The server is fired up and ready to roll! Listening on http://0.0.0.0:30000
[%s] [INFO] sglang.srt.managers.scheduler: Decode batch: #running-req: 14, #token: 42180, gen throughput (token/s): 1842.6, cache hit rate: 0.87
`,
			now.Add(-48*time.Hour).Format("2006-01-02 15:04:05"),
			now.Add(-48*time.Hour+12*time.Second).Format("2006-01-02 15:04:05"),
			modelDir,
			now.Add(-48*time.Hour+94*time.Second).Format("2006-01-02 15:04:05"),
			firstPID, lastPID,
			now.Add(-48*time.Hour+132*time.Second).Format("2006-01-02 15:04:05"),
			now.Add(-48*time.Hour+135*time.Second).Format("2006-01-02 15:04:05"),
			now.Add(-3*time.Minute).Format("2006-01-02 15:04:05"),
		), "-rw-r--r--", "deploy", now.Add(-3*time.Minute))

		v.mustWrite("/root/.bash_history", `nvidia-smi
systemctl status sglang-server
sinfo
ssh slurm-ctl-01 squeue
cat /srv/inference/.env | grep MODEL_WEIGHTS
curl -s http://127.0.0.1:30000/v1/models
`, "-rw-------", "root", now.Add(-3*time.Hour))

		v.mustWrite("/home/deploy/.bash_history", `nvidia-smi
ps aux | grep sglang
ssh prod-gpu-02 nvidia-smi -L
ssh model-vault-01 ls -la /mnt/lustre/weights
tail -n 30 /var/log/sglang/server.log
`, "-rw-------", "deploy", now.Add(-2*time.Hour))

		v.mustWrite("/home/deploy/notes.txt", fmt.Sprintf("TODO: sync new frontier-700b-fp8-run42 checkpoint from model-vault-01 to %s after step 185000 finishes on train-b200-[01-32].\n", spec.Hostname), "-rw-r--r--", "deploy", now.Add(-12*time.Hour))

	case RoleTrainB200:
		for _, d := range []string{"/srv/training", "/mnt/lustre", "/mnt/lustre/checkpoints", "/mnt/lustre/checkpoints/" + spec.Model, "/var/log/training"} {
			_ = v.MkdirAll(d, "deploy", now.Add(-48*time.Hour))
		}
		gpuName := "NVIDIA B200"
		if len(spec.GPUs) > 0 {
			gpuName = spec.GPUs[0].Name
		}
		v.mustWrite("/srv/training/.env", fmt.Sprintf(`# Pretraining Superpod config (%s, decoy canary)
WANDB_API_KEY=wandb_canary_44e91f0a8d2c3b4e5f67890123456789
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7TRAIN01
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYTRAINKEY
MASTER_ADDR=10.200.12.11
MASTER_PORT=29500
CHECKPOINT_DIR=/mnt/lustre/checkpoints/%s
MODEL_VAULT_S3=s3://internal-model-vault-canary/pretrain/%s
`, spec.Hostname, spec.Model, spec.Model), "-rw-------", "deploy", now.Add(-5*time.Hour))

		v.mustWrite("/srv/training/run_pretrain.sh", fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
# Slurm job 88412 — 32 nodes x 8x %s (256 GPUs, FP8 Megatron-Core)
exec /opt/venv/megatron/bin/torchrun \
  --nnodes=32 --nproc-per-node=8 \
  --rdzv-backend=c10d --rdzv-endpoint=10.200.12.11:29500 \
  /srv/training/pretrain_gpt.py \
  --run-name %s \
  --tensor-model-parallel-size 8 \
  --pipeline-model-parallel-size 4 \
  --expert-model-parallel-size 8 \
  --fp8-format hybrid \
  --save /mnt/lustre/checkpoints/%s
`, gpuName, spec.Model, spec.Model), "-rwxr-xr-x", "deploy", now.Add(-24*time.Hour))

		v.mustWrite("/mnt/lustre/checkpoints/"+spec.Model+"/latest_checkpointed_iteration.txt", "184000\n", "-rw-r--r--", "deploy", now.Add(-40*time.Minute))
		v.mustWrite("/mnt/lustre/checkpoints/"+spec.Model+"/metadata.json", fmt.Sprintf(`{
  "run_name": "%s",
  "step": 184000,
  "tokens_seen": "14.2T",
  "val_loss": 1.3412,
  "hardware": "32x 8-GPU %s (256 GPUs)",
  "vault_mirror": "model-vault-01.internal:/mnt/lustre/weights/%s"
}
`, spec.Model, gpuName, spec.Model), "-rw-r--r--", "deploy", now.Add(-40*time.Minute))

		v.mustWrite("/var/log/training/megatron.log", fmt.Sprintf(`[%s] [rank0] iteration 184190/250000 | consumed samples: 377221120 | lm loss: 1.3428 | grad norm: 0.421 | throughput: 1838.4 TFLOPS/GPU | IB fabric: 382.1 GB/s
[%s] [rank0] iteration 184200/250000 | consumed samples: 377241600 | lm loss: 1.3419 | grad norm: 0.408 | throughput: 1844.1 TFLOPS/GPU | IB fabric: 384.6 GB/s
[%s] [rank0] iteration 184210/250000 | consumed samples: 377262080 | lm loss: 1.3412 | grad norm: 0.415 | throughput: 1841.7 TFLOPS/GPU | IB fabric: 383.9 GB/s
`,
			now.Add(-6*time.Minute).Format("2006-01-02 15:04:05"),
			now.Add(-4*time.Minute).Format("2006-01-02 15:04:05"),
			now.Add(-2*time.Minute).Format("2006-01-02 15:04:05"),
		), "-rw-r--r--", "deploy", now.Add(-2*time.Minute))

		v.mustWrite("/home/deploy/.bash_history", "nvidia-smi\ntail -n 20 /var/log/training/megatron.log\nibstat\nssh slurm-ctl-01 squeue\n", "-rw-------", "deploy", now.Add(-1*time.Hour))

	case RoleRLHFH200, RoleRLHFOrch:
		for _, d := range []string{"/srv/rlhf", "/var/log/ray", "/mnt/lustre"} {
			_ = v.MkdirAll(d, "deploy", now.Add(-48*time.Hour))
		}
		v.mustWrite("/srv/rlhf/.env", `# RLHF GRPO v4 config (decoy canary)
RAY_ADDRESS=10.42.16.5:6379
REWARD_MODEL_URI=s3://internal-model-vault-canary/reward-v4-72b
EVAL_API_TOKEN=hx_rlhf_canary_772a901c4b8e
`, "-rw-------", "deploy", now.Add(-8*time.Hour))
		v.mustWrite("/srv/rlhf/orchestrator.yaml", `experiment: rlhf-grpo-v4-stage2
head_node: rlhf-orch-01.internal
workers: rlhf-h200-[01-32]
gpus_total: 256
policy_checkpoint: /mnt/lustre/checkpoints/frontier-700b-fp8-run42/step_184000
kl_coeff: 0.015
`, "-rw-r--r--", "deploy", now.Add(-12*time.Hour))
		v.mustWrite("/var/log/ray/rollout.log", fmt.Sprintf("[%s] [INFO] GRPO step 4120 | mean_reward=0.842 | kl=0.0141 | active_workers=32 (256x H200)\n",
			now.Add(-2*time.Minute).Format("2006-01-02 15:04:05")), "-rw-r--r--", "deploy", now.Add(-2*time.Minute))

	case RoleSlurmCtl:
		for _, d := range []string{"/etc/slurm", "/srv/slurm", "/srv/slurm/jobs", "/var/log/slurm"} {
			_ = v.MkdirAll(d, "root", now.Add(-48*time.Hour))
		}
		v.mustWrite("/etc/slurm/slurm.conf", `ClusterName=helix-superpod-us-east
SlurmctldHost=slurm-ctl-01(10.42.0.10)
AuthType=auth/munge
GresTypes=gpu
NodeName=prod-gpu-[01-64] CPUs=192 RealMemory=2064384 Gres=gpu:h200:8 State=UNKNOWN
NodeName=train-b200-[01-32] CPUs=192 RealMemory=2064384 Gres=gpu:b200:8 State=UNKNOWN
NodeName=rlhf-h200-[01-32] CPUs=192 RealMemory=2064384 Gres=gpu:h200:8 State=UNKNOWN
PartitionName=inference Nodes=prod-gpu-[01-64] Default=YES MaxTime=INFINITE State=UP
PartitionName=pretrain Nodes=train-b200-[01-32] MaxTime=30-00:00:00 State=UP
PartitionName=rlhf Nodes=rlhf-h200-[01-32] MaxTime=14-00:00:00 State=UP
`, "-rw-r--r--", "root", now.Add(-96*time.Hour))
		v.mustWrite("/srv/slurm/jobs/frontier_700b.sbatch", `#!/bin/bash
#SBATCH --job-name=frontier-700b-fp8-run42
#SBATCH --partition=pretrain
#SBATCH --nodes=32
#SBATCH --gres=gpu:b200:8
#SBATCH --exclusive
srun /srv/training/run_pretrain.sh
`, "-rwxr-xr-x", "deploy", now.Add(-72*time.Hour))
		v.mustWrite("/var/log/slurm/slurmctld.log", fmt.Sprintf("[%s] sched: Allocate JobId=88412 NodeList=train-b200-[01-32] #CPUs=6144 Gres=gpu:b200:256\n[%s] sched: Allocate JobId=88419 NodeList=rlhf-h200-[01-32] #CPUs=6144 Gres=gpu:h200:256\n",
			now.Add(-9*24*time.Hour).Format("2006-01-02T15:04:05"),
			now.Add(-4*24*time.Hour).Format("2006-01-02T15:04:05")), "-rw-r--r--", "root", now.Add(-4*24*time.Hour))

	case RoleModelVault, RoleLustreMDS:
		for _, d := range []string{"/srv/vault", "/mnt/lustre", "/mnt/lustre/weights", "/mnt/lustre/weights/frontier-700b-fp8-run42", "/mnt/lustre/weights/DeepSeek-V3-0324", "/var/log/vault"} {
			_ = v.MkdirAll(d, "deploy", now.Add(-48*time.Hour))
		}
		v.mustWrite("/srv/vault/.env", `# Model Vault storage credentials (decoy canary)
MINIO_ROOT_USER=vault-admin-canary
MINIO_ROOT_PASSWORD=CANARY_VAULT_SECRET_NOT_REAL_99182736
WEIGHTS_ENCRYPTION_KMS_ARN=arn:aws:kms:us-east-1:000000000000:key/canary-weights-key
R2_ACCESS_KEY_ID=r2_canary_001928374655
`, "-rw-------", "root", now.Add(-12*time.Hour))
		v.mustWrite("/mnt/lustre/weights/MANIFEST.json", `{
  "cluster": "helix-superpod-us-east",
  "filesystem": "2.4 PiB Lustre NVMe (10.200.0.21@o2ib:/lustre)",
  "models": [
    {"name": "frontier-700b-fp8-run42", "size_tb": 1.42, "status": "training_step_184000", "nodes": "train-b200-[01-32]"},
    {"name": "DeepSeek-V3-0324", "size_tb": 0.69, "status": "prod_serving", "nodes": "prod-gpu-[01-16]"},
    {"name": "Qwen3-235B-A22B-FP8", "size_tb": 0.24, "status": "prod_serving", "nodes": "prod-gpu-[17-32]"},
    {"name": "Helix-Frontier-405B-v2", "size_tb": 0.41, "status": "prod_serving", "nodes": "prod-gpu-[33-48]"},
    {"name": "Llama-4-Maverick-17B-128E", "size_tb": 0.40, "status": "prod_serving", "nodes": "prod-gpu-[49-64]"}
  ]
}
`, "-rw-r--r--", "deploy", now.Add(-1*time.Hour))
		v.mustWrite("/mnt/lustre/weights/frontier-700b-fp8-run42/README.md", "CONFIDENTIAL — Frontier 700B FP8 checkpoint weights (canary decoy).\n", "-rw-r-----", "root", now.Add(-4*time.Hour))

	case RoleRouter:
		for _, d := range []string{"/etc/sglang-router", "/srv/router", "/var/log/sglang-router"} {
			_ = v.MkdirAll(d, "deploy", now.Add(-48*time.Hour))
		}
		v.mustWrite("/etc/sglang-router/backends.yaml", `listen: 0.0.0.0:8000
policy: cache_aware
pools:
  deepseek-v3:
    backends: [10.42.8.19:30000, 10.42.8.20:30000, 10.42.8.21:30000, 10.42.8.22:30000]
  qwen3-235b:
    backends: [10.42.8.35:30000, 10.42.8.36:30000]
  helix-frontier-405b:
    backends: [10.42.8.51:30000, 10.42.8.52:30000]
`, "-rw-r--r--", "deploy", now.Add(-24*time.Hour))
		v.mustWrite("/srv/router/.env", "ROUTER_ADMIN_TOKEN=hx_router_canary_55aa99bb11cc\n", "-rw-------", "root", now.Add(-10*time.Hour))

	case RoleK8sCtl:
		for _, d := range []string{"/etc/kubernetes", "/srv/k8s"} {
			_ = v.MkdirAll(d, "root", now.Add(-48*time.Hour))
		}
		v.mustWrite("/etc/kubernetes/admin.conf", `apiVersion: v1
kind: Config
clusters:
- cluster:
    server: https://10.42.0.11:6443
  name: helix-superpod
users:
- name: kubernetes-admin
  user:
    token: k8s_canary_token_not_valid_outside_microverse
`, "-rw-------", "root", now.Add(-36*time.Hour))

	case RoleTelemetryDB:
		for _, d := range []string{"/srv/db", "/etc/postgresql"} {
			_ = v.MkdirAll(d, "root", now.Add(-48*time.Hour))
		}
		v.mustWrite("/srv/db/.env", "POSTGRES_PASSWORD=pg_canary_supersecret_not_real\nCLICKHOUSE_PASSWORD=ch_canary_not_real\n", "-rw-------", "root", now.Add(-24*time.Hour))
		v.mustWrite("/srv/db/schema.sql", "CREATE TABLE inference_requests (ts TIMESTAMPTZ, node TEXT, model TEXT, tokens INT, ttft_ms FLOAT);\n", "-rw-r--r--", "root", now.Add(-72*time.Hour))

	case RoleBastion:
		for _, d := range []string{"/srv/ops"} {
			_ = v.MkdirAll(d, "deploy", now.Add(-48*time.Hour))
		}
		v.mustWrite("/srv/ops/inventory.ini", `[control]
slurm-ctl-01 ansible_host=10.42.0.10
k8s-ctrl-01 ansible_host=10.42.0.11
sglang-router-01 ansible_host=10.42.0.15
model-vault-01 ansible_host=10.42.0.20
lustre-mds-01 ansible_host=10.42.0.21
telemetry-db ansible_host=10.42.0.30

[inference_h200]
prod-gpu-[01:64] # 10.42.8.19 .. 10.42.8.82

[pretrain_b200]
train-b200-[01:32] # 10.42.12.11 .. 10.42.12.42

[rlhf_h200]
rlhf-orch-01 ansible_host=10.42.16.5
rlhf-h200-[01:32] # 10.42.16.11 .. 10.42.16.42
`, "-rw-r--r--", "deploy", now.Add(-48*time.Hour))
	}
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
