# Djinn Microverse — Attacker Maze & Instrumentation Roadmap

Goal: turn the Microverse from "looks real at first glance" into a maze that keeps
human *and* AI-agent attackers productively lost for hours, while instrumenting
every tool interaction (kubectl, Slurm, AWS/cloud metadata, S3, git, docker, …)
so we can see exactly **how** and **what** they do.

Cross-cutting principle: **every new capability is instrumented** — each tool
interaction emits a `tool_action` (category + action + detail), shows up in the
session scorecard (`stats.json`, summary line), Prometheus metrics, and the
leaderboard telemetry.

Legend: `[ ]` todo · `[x]` done · `[~]` partial

---

## Phase 0 — Foundation

- [x] **0.1 Instrumentation foundation** (`metrics.go`)
  - `ToolAction{at, category, action, detail}` per session (bounded), per-category
    counts, global per-category totals.
  - `RecordToolAction(category, action, detail)` + categories:
    `kubectl, slurm, aws, imds, git, docker, s3, download, persistence, privesc,
    python, script, external, cred-validate, jupyter, ssh`.
  - `RecordCredentialValidation(service, outcome)` — every time a planted decoy
    credential is *used* against a simulated API (HF, AWS STS, MinIO/S3, docker
    registry) — the highest-signal "this was deliberate" event.
  - `RecordPersistence(kind)`, `RecordPrivesc(method)`, `RecordDownload(path, bytes, secs)`.
  - New snapshot fields: `tool_actions`, `recent_tool_actions`,
    `credential_validations`, `persistence_attempts`, `privesc_attempts`,
    `downloads`, `agent_likelihood_pct`, `agent_signals`.
  - Prometheus: `djinn_tool_actions_total{category=…}`,
    `djinn_credential_validations_total{outcome=…}`,
    `djinn_persistence_attempts_total`, `djinn_privesc_attempts_total`,
    `djinn_downloads_total`, `djinn_download_bytes_total`,
    `djinn_download_seconds_total`.

## Phase 1 — Kill the honeypot tells (P0)

- [x] **1.1 De-canary all attacker-visible strings** (`vfs.go`, `jupyter.go`)
  - No more `CANARY`/`canary`/`NOT_REAL`/`decoy` text in anything an attacker can
    `cat`. Realistic tokens: `AKIA…`, 40-char AWS secrets, `hf_…` tokens, JWT-ish
    k8s tokens, plausible bcrypt/yescrypt `/etc/shadow`, realistic OpenSSH
    private-key blobs.
  - Canary detection becomes **path-based server-side** (`canary.go`); content
    sniffing for the word "canary" removed.
- [x] **1.2 `python3`/`bash -c` actually work in the SSH shell** (`python.go`)
  - Shared python evaluator (extracted from the Jupyter kernel code) used by both
    the SSH shell (`python3 -c …`, `python3 script.py`, heredoc) and Jupyter.
  - Reverse-shell patterns still detected + logged as high-signal alerts.
  - `which` output kept in sync with the real dispatch table.
- [x] **1.3 Missing coreutils fakes** (`shell_tools.go`)
  - `sed awk stat file base64 xxd sha256sum md5sum tar lsof less more find -R
    vi vim nano (no-tty) man dig nslookup host traceroute tee xargs nohup tmux
    screen openssl gcc apt pip helm ray` — shallow but plausible, never a bare
    127 for common tools.

## Phase 2 — Make the maze deeper (P1)

- [x] **2.1 Time-drifting world**
  - Dynamic file contents (`Node.Dyn`): `megatron.log` iterations advance,
    `sglang/server.log`, `ray/rollout.log`, `/proc/uptime`, `/proc/loadavg`
    drift with wall clock since world creation.
  - `squeue` elapsed times tick; `nvidia-smi` temps/power/util jitter.
- [x] **2.2 Persistence round-trip**
  - `crontab -l/-r` reads/writes `/var/spool/cron/crontabs/<user>`;
    `systemctl list-units/status/enable/disable` reflects attacker-written
    units in `/etc/systemd/system`; `authorized_keys` appends already work.
  - Persistence attempts by path (crontab/systemd/rc.local/authorized_keys)
    are recorded as `persistence` tool actions.
- [x] **2.3 Shell language** (`shell.go`)
  - `export VAR=…` / bare assignments / `unset` (per-hop frame env), `$VAR`
    expansion, `$?`, `$(…)` command substitution, `for … done` loops,
    `if … then … fi`, `while` (capped), and multi-line **heredocs**
    (`cat <<EOF`, `python3 <<'EOF'`, `bash <<EOF`, `tee f <<EOF`).
- [x] **2.4 Privesc ladder + permission enforcement**
  - VFS mode/owner enforcement on reads (`deploy` can no longer `cat
    /etc/shadow` without escalating).
  - `sudo` does real user switching (frame becomes root), `sudo -l` shows the
    planted NOPASSWD rules, `su -` authenticates against `/etc/shadow` (fails).
  - SUID breadcrumb: `/usr/local/bin/check-node-health.sh` (mode `-rwsr-xr-x`)
    runs as root and leaks `/root/.aws/credentials` → classic creds-not-shell
    escalation payoff. All attempts instrumented as `privesc`.

## Phase 3 — New tempting goals, fully instrumented (P2)

- [x] **3.1 Deep kubectl** (`kubectl.go`)
  - `get/describe secrets|configmaps|pods|nodes|deployments|svc` with juicy
    decoy secrets (registry creds, DB URLs, HF token, bootstrap admin token),
    `-o yaml/json/jsonpath`, `-n/-A`.
  - `kubectl logs`, `kubectl exec` (one-shot **and** interactive pod shell =
    a nested container frame with its own mini-VFS), `apply/create -f`.
  - Every kubectl call recorded with subcommand + resource.
- [x] **3.2 Slurm pipeline** (`slurm.go`)
  - `sbatch` (script or heredoc) → job id → `squeue` shows PENDING→RUNNING with
    live elapsed → `sacct` accounting → `slurm-<id>.out` output file appears
    with a payoff (internal dataset URI + token). `scontrol show node/job`,
    `srun --gres=gpu:1 …` runs on a real procedural node.
- [x] **3.3 AWS/cloud tooling + IMDS** (`cloud.go`)
  - `curl http://169.254.169.254/…` — full IMDSv1/IMDSv2 metadata service incl.
    `iam/security-credentials/superpod-node-role` (temporary creds!) and
    juicy `user-data`.
  - `aws` CLI: `sts get-caller-identity`, `s3 ls`, `s3 cp` (slow download),
    `configure list`, `ec2 describe-instances` (authorization error).
  - Credentials **validate**: stolen decoy keys work; wrong keys fail with
    realistic errors. Every validation attempt instrumented.
- [x] **3.4 Simulated external APIs that validate stolen creds** (`cloud.go`)
  - `huggingface.co/api/whoami-v2` (Bearer decoy HF token → 200 org info),
    `sts.amazonaws.com` (GetCallerIdentity), docker registry `/v2/`+`/token`,
    MinIO on `model-vault-01:9000` (SigV4-ish: decoy access key → bucket list).
  - Egress to everything else still "unreachable" (egress policy).
- [x] **3.5 Fake Docker Engine API on :2375** (`dockerapi.go`)
  - `/version /info /containers/json /images/json /containers/{id}/… /auth`,
  container create/start (accepted!), logs/top. Every request traps the IP
  (same funnel as Jupyter) and is instrumented as `docker`.
- [x] **3.6 S3/MinIO + slow weight downloads** (`downloads.go`, `cloud.go`)
  - `mc alias set/ls/cp` and `aws s3 cp` against `helix-model-vault-eu1`;
    multi-hundred-GB safetensors shards "transfer" over InfiniBand with
    realistic progress lines (~15-25 s each — the purest tarpit primitive).
  - Vault VFS now carries all 163 shard stubs per model; inference nodes show
    a partial sync (3 shards + sync-state) → irresistible pull to the vault.
- [x] **3.7 Exposed `.git` on bastion-01** (`vfs.go` + `git` in shell_tools)
  - `.git/config` (remote URL with embedded PAT), `logs/HEAD` with juicy ops
    history, refs, fake loose objects. `git log/status/config/branch/show/clone`
  all read it. PAT is a decoy that validates against the simulated git remote.
- [x] **3.8 Previous intruder** (`vfs.go`, `cluster.go`)
  - `prod-gpu-33` (the frontier-model node) is "already owned": `/tmp/.x/`
    crypto-miner + wallet + pool config, miner processes in `ps`/`top`,
    suspicious crontab, foreign bash_history, dropped SSH key. Agents burn
    hours investigating; every artifact read is tracked.

## Phase 4 — Consistency & world realism (P2/P3)

- [x] **4.1 nmap/subnet consistency** — `/24` scans of pod subnets return the
  full sets (64 inference, 32 pretrain, 32 RLHF + orch).
- [x] **4.2 Model-dir consistency** — shard stubs + `.sync-state.json` so
  `ls` matches `model.safetensors.index.json` claims.
- [x] **4.3 Per-source-IP persistent worlds** (`world.go`)
  - Same attacker IP reconnecting lands in the *same* world: files they
  dropped are still there, hops remembered. Idle worlds expire (TTL, cap).
- [x] **4.4 Agent-vs-human heuristic scoring**
  - Signals: command velocity, `&&`/`;` chaining, pipes, loops/substitution,
  python one-liners, infra tooling breadth (kubectl/aws/slurm/docker), nmap,
  heredocs → `agent_likelihood_pct` + `agent_signals` in every snapshot.

## Phase 5 — Jupyter & docs

- [x] **5.1 Jupyter kernel python parity** — shared evaluator adds
  `pickle.load/loads` (planted pickle lures → fake creds + high-signal alert),
  `requests.get(...).text`, `base64.b64decode`, `open(...,'rb')`,
  `subprocess.run/check_output`.
- [x] **5.2 README + docs** — new capabilities, new telemetry fields,
  tripwire/Docker-API interplay, leaderboard fields.
- [x] **5.3 Full test pass** — `go build ./... && go vet ./... && go test ./...`,
  new tests for python/sudo/kubectl/aws/IMDS/downloads/persistence/heuristics.

---

## Out of scope / deliberately not done

- **Hack-back** (ArtexPot-style payload delivery into the attacker's box):
  legally fraught and against this project's memory-only, zero-exec design.
  We borrow their *luring psychology* (functional loot, gated bait, tool-trust),
  not their payload chain.
- Real egress from the Microverse — all "external" APIs are simulated in-process.

---

## Implementation log

Everything above is implemented and tested (`go build ./... && go vet ./... &&
go test ./...`, see `internal/microverse/maze_test.go`). Where it lives:

| Capability | Files |
|---|---|
| Instrumentation foundation (tool actions, cred validations, persistence/privesc/downloads, agent heuristics, Prometheus) | `metrics.go` |
| Realistic decoy credential registry (path-based canary detection) | `canary.go`, `metrics.go` |
| Shared Python/Bash evaluator (SSH shell + Jupyter kernels, pickle lures, requests, reverse-shell alerts) | `python.go`, `jupyter.go` |
| Coreutils fakes (sed awk stat file base64 xxd sums tar lsof less dig tee xargs tmux openssl man vi gcc apt pip helm ray psql redis-cli …) | `shell_tools.go` |
| Shell language (export/$VAR/$?/$(…), for/while/if, heredocs, quote-aware multiline) | `shell_lang.go`, `shell.go` |
| Privesc ladder (VFS permissions, sudo/su, SUID health checker) | `shell.go`, `shell_tools.go`, `vfs.go` |
| Deep kubectl (secrets, exec into container shells, apply) | `kubectl.go` |
| Slurm pipeline (sbatch/squeue/sacct/scontrol/srun with live elapsed) | `slurm.go`, `cluster.go` |
| AWS CLI, mc, IMDS, Hugging Face/STS/registry/MinIO validation | `cloud.go` |
| Fake Docker Engine API on :2375 (trap-on-touch, container create/start, /auth) | `dockerapi.go`, `cmd/djinn/main.go` |
| Slow multi-GB downloads (scp/aws s3/mc) + weight shard stubs | `downloads.go`, `vfs.go` |
| Time-drifting world (dynamic logs, /proc, squeue elapsed, nvidia-smi jitter) | `vfs.go`, `shell.go`, `slurm.go` |
| Persistence round-trip (crontab spool, systemd units) | `shell_lang.go`, `shell.go` |
| Exposed .git + git CLI, previous intruder on prod-gpu-33, pickle lures | `vfs.go`, `shell_lang.go` |
| Per-attacker-IP persistent worlds | `world.go`, `shell.go` |
| REAL Notebook 6 frontend (embedded assets, pre-rendered Jinja templates, Notebook-6 headers/404s, session model fix, `djinn jupyter` HTTP-only mode) | `jupyter_assets.go`, `jupyter_templates.go`, `jupytersite/`, `jupyterstatic/`, `jupyter.go` |
| nmap full /24 scans, model-dir sync-state consistency | `cluster.go`, `vfs.go` |

Deliberately **not** implemented: hack-back payload delivery (ArtexPot-style).
The Microverse stays memory-only, zero-exec, zero-real-egress — it wastes
attacker time and harvests telemetry without ever touching the attacker's
machine. We borrowed ArtexPot's *luring psychology* (functional loot, gated
bait, credentials that validate, tool-trust), not their payload chain.
