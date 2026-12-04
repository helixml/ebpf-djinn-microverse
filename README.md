# eBPF Djinn Microverse

> Capture an identified incoming SSH connection inside the Linux kernel with `BPF_PROG_TYPE_SK_LOOKUP` and teleport it into a hidden, memory-only virtual Linux server—while legitimate SSH users still land in your real `sshd` on port 22.

Companion open-source repository for **[Capturing the Djinn: eBPF Microverse](https://helix.ml/blog/capturing-the-djinn-ebpf-microverse)**.

## How it works

One ~80-line eBPF `sk_lookup` program ([`bpf/djinn.bpf.c`](bpf/djinn.bpf.c)) attaches to the host's network namespace (`BPF_NETNS_SK_LOOKUP`, stock Linux `>= 5.9`, zero iptables/nftables rules, zero `sshd` changes):

1. **In-kernel tripwire:** Any IP that probes the canary port (default `TCP/2375`, the Docker daemon port scanners love to touch) is written into `djinn_trapped_ips` directly from kernel space while the kernel sends a normal `TCP RST`. You can also trap IPs manually with `djinn trap <ipv4>`.
2. **Transparent `sk_lookup` portal:** When a trapped IP connects to `TCP/22`, `djinn_portal` runs before the kernel delivers the SYN to `sshd` and calls `bpf_sk_assign(ctx, sk, 0)` pointing at a hidden loopback listening socket (`127.13.37.1:2222`) stored in `BPF_MAP_TYPE_SOCKMAP`.
3. **Unreachable except through eBPF:** `127.13.37.1:2222` is bound to a loopback address that nothing on the network can route to. Normal users connecting to `<host>:22` hit `SK_PASS` and land in the real `sshd`. Trapped IPs hit `<host>:22` and get silently teleported into the Microverse—the real `sshd` never sees a packet or logs a line.
4. **Memory-only Microverse:** The hidden listener runs a zero-privilege Go SSH server ([`internal/microverse/`](internal/microverse/)) backed by a per-session in-memory virtual filesystem, decoy `.env` canary credentials, fake `ps aux` / `nvidia-smi` / `/etc/passwd`, and zero disk or `execve` access. Every command is streamed alongside kernel ringbuf events.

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

### Manual CLI usage

Inside the server container (or on any Linux host running `djinn run`):

```bash
# Trap an IP manually without waiting for the port-2375 tripwire
djinn trap 172.30.77.66

# List currently trapped IPs directly from the pinned BPF map
djinn list

# Release an IP back to the real sshd
djinn untrap 172.30.77.66
```

## Two real-world kernel gotchas we hit while building this

1. **Go 1.24 enables MPTCP by default on Linux listeners:** `net.ListenTCP` creates sockets with `IPPROTO_MPTCP` (`262`) on modern Linux kernels, and `BPF_MAP_TYPE_SOCKMAP` rejects them with `EOPNOTSUPP`. Calling `net.ListenConfig.SetMultipathTCP(false)` forces plain `IPPROTO_TCP` (`6`) so `SOCKMAP` accepts the listener FD.
2. **Why SSH crypto stays out of eBPF:** The BPF verifier cannot run Curve25519/AES-GCM SSH handshakes, and mutating a real shell's syscalls with `bpf_probe_write_user` taints the kernel and exposes the host. Letting `sk_lookup` own the invisible kernel portal while an isolated, memory-only Go process handles the SSH protocol keeps the kernel untainted and the host untouched.

## License

MIT
