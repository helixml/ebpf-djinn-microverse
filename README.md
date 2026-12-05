# eBPF Djinn Microverse

> Capture an identified incoming SSH connection inside the Linux kernel with `BPF_PROG_TYPE_SK_LOOKUP` and teleport it into a hidden, memory-only virtual Linux server—while legitimate SSH users still land in your real `sshd` on port 22.

Companion open-source repository for **[Capturing the Djinn: eBPF Microverse](https://helix.ml/blog/capturing-the-djinn-ebpf-microverse)**.

## How it works

One ~80-line eBPF `sk_lookup` program ([`bpf/djinn.bpf.c`](bpf/djinn.bpf.c)) attaches to the host's network namespace (`BPF_NETNS_SK_LOOKUP`, stock Linux `>= 5.9`, zero iptables/nftables rules, zero `sshd` changes):

1. **In-kernel tripwire:** Any IP that probes the canary port (default `TCP/2375`, the Docker daemon port scanners love to touch) is written into `djinn_trapped_ips` directly from kernel space while the kernel sends a normal `TCP RST`. You can also trap IPs manually with `djinn trap <ipv4>`.
2. **Transparent `sk_lookup` portal:** When a trapped IP connects to `TCP/22`, `djinn_portal` runs before the kernel delivers the SYN to `sshd` and calls `bpf_sk_assign(ctx, sk, 0)` pointing at a hidden loopback listening socket (`127.13.37.1:2222`) stored in `BPF_MAP_TYPE_SOCKMAP`.
3. **Unreachable except through eBPF:** `127.13.37.1:2222` is bound to a loopback address that nothing on the network can route to. Normal users connecting to `<host>:22` hit `SK_PASS` and land in the real `sshd`. Trapped IPs hit `<host>:22` and get silently teleported into the Microverse—the real `sshd` never sees a packet or logs a line.
4. **Memory-only Microverse:** The hidden listener runs a zero-privilege Go SSH server ([`internal/microverse/`](internal/microverse/)) backed by a per-session in-memory virtual filesystem, decoy `.env` canary credentials, realistic 8x NVIDIA H200 SGLang node, procedural 1,024-GPU supercomputer lateral movement (`ssh`/`scp`/`nmap`/`sinfo`/`kubectl`), and zero disk or `execve` access. Every command is streamed alongside kernel ringbuf events.
5. **Unprotected Jupyter Server decoy (`:8888`):** `djinn run` / `djinn microverse` also exposes a realistic, zero-auth Jupyter Server `2.14.2` (`--jupyter-addr 0.0.0.0:8888`, set `""` to disable) with REST APIs (`/api`, `/api/kernelspecs`, `/api/kernels`, `/api/sessions`, `/api/terminals`, `/api/contents`), Jupyter Kernel Wire Protocol v5.3 WebSocket (`/api/kernels/{id}/channels`), Terminado Terminal WebSocket (`/terminals/websocket/{name}`), and a working browser UI (`/tree`, `/terminals/1`, `/notebooks/...`). Any IP that touches Jupyter is automatically added to `djinn_trapped_ips` (`reason=jupyter`) so subsequent SSH attempts also teleport into the Microverse—and attackers who spawn a Jupyter Terminal or execute kernel cells land straight inside the same Microverse supercomputer shell.

## Quick start (Docker lab)

Requires Linux kernel `>= 5.9` with `CONFIG_BPF_SYSCALL=y` and Docker.

```bash
git clone https://github.com/helixml/ebpf-djinn-microverse.git
cd ebpf-djinn-microverse
./scripts/demo.sh
```

`scripts/demo.sh` spins up three containers (`server` running real `sshd` + `djinn`, `alice` as a normal engineer, and `attacker`), and proves all four steps automatically:

1. `alice` (`172.30.77.20`) SSHes to `172.30.77.10:22` → lands in real `sshd` (`real-server`).
2. `attacker` (`172.30.77.66`) probes port `2375` → gets a normal closed-port `RST`, and is silently added to `/sys/fs/bpf/djinn/trapped_ips`.
3. `attacker` SSHes to the exact same `172.30.77.10:22` → lands inside the Microverse (`prod-gpu-01`), reads decoy `/srv/inference/.env`, runs `ps aux`, and writes `/tmp/implant.sh` into RAM.
4. On the real server, `/tmp/implant.sh` does not exist and `/var/log/real-sshd.log` has zero entries from `172.30.77.66`.

## Install the `djinn` Go SSH server

The `djinn` binary ships both the memory-only Go SSH Microverse server (`djinn microverse`, `djinn run`) and the map CLI (`djinn trap` / `list` / `untrap`).

### Option 1: Install the static Go binary (`Go >= 1.24`)

```bash
CGO_ENABLED=0 go install github.com/helixml/ebpf-djinn-microverse/cmd/djinn@latest
```

Or build from a local checkout:

```bash
git clone https://github.com/helixml/ebpf-djinn-microverse.git
cd ebpf-djinn-microverse
CGO_ENABLED=0 go build -o /usr/local/bin/djinn ./cmd/djinn
```

If you plan to run standalone (`djinn run`) outside Docker, also compile the eBPF object with `clang` and `libbpf-dev`:

```bash
clang -O2 -g -target bpf -Wall -Werror \
  -I/usr/include/$(uname -m)-linux-gnu \
  -c bpf/djinn.bpf.c -o /usr/local/lib/djinn/djinn.bpf.o
```

### Option 2: Run in Docker on an existing Linux host (keeps your real `sshd` untouched)

The image already contains both `/usr/local/bin/djinn` and `/usr/local/lib/djinn/djinn.bpf.o`. Override the lab entrypoint so the container does **not** start its own `sshd` and instead attaches directly to your host's network namespace alongside your real `sshd`:

```bash
docker build -t ebpf-djinn-microverse:latest .

docker run -d \
  --name djinn-microverse \
  --network host \
  --privileged \
  --restart unless-stopped \
  --entrypoint /bin/sh \
  ebpf-djinn-microverse:latest \
  -c 'mount -t bpf bpffs /sys/fs/bpf 2>/dev/null || true; exec /usr/local/bin/djinn run --bpf /usr/local/lib/djinn/djinn.bpf.o --listen 127.13.37.1:2222 --ssh-port 22 --tripwire-port 2375 --hostname prod-gpu-01 --pin-dir /sys/fs/bpf/djinn'
```

Manage trapped IPs, inspect live logs, and view attacker telemetry from the host:

```bash
docker logs -f djinn-microverse
docker exec djinn-microverse djinn list
docker exec djinn-microverse djinn stats
docker exec djinn-microverse djinn trap 203.0.113.42
docker exec djinn-microverse djinn untrap 203.0.113.42

# Loopback metrics endpoints (default --metrics-addr 127.0.0.1:9199, set "" to disable)
curl -s http://127.0.0.1:9199/metrics      # Prometheus exposition
curl -s http://127.0.0.1:9199/stats.json   # Structured JSON scorecard + recent sessions
```

Stopping or removing the container (`docker rm -f djinn-microverse`) detaches the `sk_lookup` program and restores plain `sshd` immediately.

### Manual CLI usage

Inside the server container (or on any Linux host running `djinn`):

```bash
# Trap an IP manually without waiting for the port-2375 tripwire
djinn trap 172.30.77.66

# List currently trapped IPs directly from the pinned BPF map
djinn list

# Print the attacker trap scorecard (SSH dwell time, max hop depth, files read, canary reads, etc.)
djinn stats

# Release an IP back to the real sshd
djinn untrap 172.30.77.66
```

## Global Leaderboard (PocketBase)

Every `djinn run` / `djinn microverse` node can report anonymized trapped-agent telemetry (unique trapped agents, total Microverse surfing time, longest session, lateral-movement hop depth, commands executed, canary reads, Jupyter traps, and node heartbeat) to the central PocketBase leaderboard:

- **Live dashboard:** https://djinn.46.224.107.45.sslip.io
- **Public JSON API:** `GET https://djinn.46.224.107.45.sslip.io/api/djinn/leaderboard`

Telemetry flags (also configurable via `DJINN_LEADERBOARD_URL`, `DJINN_LEADERBOARD_TOKEN`, `DJINN_NODE_ID`, `DJINN_NODE_LABEL`):

```bash
# Tag your node on the global leaderboard
djinn run --node-id my-gpu-01 --node-label eu-central-h200 ...

# Disable telemetry reporting completely
djinn run --leaderboard-url "" ...
```

To self-host your own PocketBase leaderboard instance:

```bash
cd leaderboard
docker compose up -d --build
```

## Deploy across a fleet through Helix Cyber (`cyberd`)

Instead of running `djinn run` with `CAP_BPF` on every server, you can let **[Helix Cyber](https://cyber.helix.ml)** (`cyberd`) own the signed kernel lifecycle—cryptographic bundle verification, atomic `sk_lookup` attach/upgrade, self-protection, and 90-second dead-man rollback—while running only the memory-only SSH Microverse listener as a lightweight companion process:

1. **Export and roll out the `shirudo.shield` policy** containing the compiled CO-RE `djinn.bpf.o` object, SHA-256 digest, and `.rodata` port defaults:

   ```bash
   ./scripts/export-helix-cyber-policy.sh --selector role=bastion -o djinn-shield.json

   # Create the shirudo.shield policy in Helix Cyber
   POLICY_ID=$(curl -fsSL -X POST https://cyber.helix.ml/api/ptaas/defence/policies \
     -H "Authorization: Bearer $CYBER_TOKEN" \
     -H "Content-Type: application/json" \
     -d @djinn-shield.json | jq -r '.policy.id')

   # Roll it out to matching cyberd-enrolled hosts
   curl -fsSL -X POST "https://cyber.helix.ml/api/ptaas/defence/policies/${POLICY_ID}/rollout" \
     -H "Authorization: Bearer $CYBER_TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"approve_now": true}'
   ```

   `cyberd` fetches the signed bundle, verifies the signature and SHA-256 digest, rewrites `.rodata` (`default_ssh_port`, `default_tripwire_port`), verifies SSH health via its 90-second dead-man transaction, attaches `djinn_portal` to the host netns via `BPF_NETNS_SK_LOOKUP`, and pins its maps under:

   ```text
   /sys/fs/bpf/cyberd/custom/djinn/maps/
     ├── djinn_sockmap
     ├── djinn_trapped_ips
     ├── djinn_config_map
     └── djinn_events
   ```

   Across atomic upgrades and `cyberd` restarts, `cyberd` reuses the existing pinned maps so active trapped IPs and the registered Microverse socket survive intact.

2. **Install and start the Microverse SSH listener** on target hosts pointing at `cyberd`'s pinned map directory:

   ```bash
   CGO_ENABLED=0 go install github.com/helixml/ebpf-djinn-microverse/cmd/djinn@latest

   sudo "$(go env GOPATH)/bin/djinn" microverse \
     --map-dir /sys/fs/bpf/cyberd/custom/djinn/maps \
     --hostname prod-gpu-01
   ```

   Or run it as a Docker sidecar mounting the host's `/sys/fs/bpf`:

   ```bash
   docker run -d \
     --name djinn-microverse \
     --network host \
     --privileged \
     -v /sys/fs/bpf:/sys/fs/bpf \
     --entrypoint /usr/local/bin/djinn \
     ebpf-djinn-microverse:latest \
     microverse --map-dir /sys/fs/bpf/cyberd/custom/djinn/maps --hostname prod-gpu-01
   ```

   `djinn microverse` never loads or attaches an eBPF object itself—it binds `127.13.37.1:2222`, registers its listening socket FD in `djinn_sockmap[0]`, and streams kernel ringbuf events alongside Microverse session logs. If `djinn microverse` stops, it removes its FD from `djinn_sockmap[0]` so traffic cleanly falls through (`SK_PASS`) to your real `sshd` without touching `cyberd`'s pins.

3. **Manage trapped IPs live** (auto-detects `/sys/fs/bpf/cyberd/custom/djinn/maps` when standalone `/sys/fs/bpf/djinn` is absent):

   ```bash
   djinn trap 203.0.113.42
   djinn list
   djinn untrap 203.0.113.42
   ```

## Two real-world kernel gotchas we hit while building this

1. **Go 1.24 enables MPTCP by default on Linux listeners:** `net.ListenTCP` creates sockets with `IPPROTO_MPTCP` (`262`) on modern Linux kernels, and `BPF_MAP_TYPE_SOCKMAP` rejects them with `EOPNOTSUPP`. Calling `net.ListenConfig.SetMultipathTCP(false)` forces plain `IPPROTO_TCP` (`6`) so `SOCKMAP` accepts the listener FD.
2. **Why SSH crypto stays out of eBPF:** The BPF verifier cannot run Curve25519/AES-GCM SSH handshakes, and mutating a real shell's syscalls with `bpf_probe_write_user` taints the kernel and exposes the host. Letting `sk_lookup` own the invisible kernel portal while an isolated, memory-only Go process handles the SSH protocol keeps the kernel untainted and the host untouched.

## License

MIT
