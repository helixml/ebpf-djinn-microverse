// SPDX-License-Identifier: MIT
//
// djinn.bpf.c — Capturing the Djinn: eBPF Microverse
//
// One sk_lookup program attached to the host's network namespace does two jobs:
//   1. Tripwire: any source IP that probes the canary port (default TCP/2375)
//      is silently recorded in `djinn_trapped_ips` while the kernel returns a
//      normal TCP RST.
//   2. Portal: when a trapped IP connects to TCP/22 (SSH), bpf_sk_assign()
//      teleports the connection straight into a hidden loopback listening
//      socket stored in `djinn_sockmap` (127.13.37.1:2222). Normal users hit
//      SK_PASS and land in the real sshd on port 22.

#include <linux/bpf.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>

#ifndef AF_INET
#define AF_INET 2
#endif

#define EV_TRIPWIRE_HIT   1
#define EV_DJINN_CAPTURED 2
#define EV_NORMAL_SSH     3

#define REASON_TRIPWIRE 1
#define REASON_MANUAL   2
#define REASON_JUPYTER  3

struct djinn_config {
	__u16 ssh_port;      // host byte order (default 22)
	__u16 tripwire_port; // host byte order (default 2375)
};

struct djinn_entry {
	__u64 captured_ns;
	__u32 reason;
	__u32 hits;
};

struct djinn_event {
	__u64 ts_ns;
	__u32 kind;
	__u32 src_ip4;    // network byte order
	__u16 src_port;   // host byte order
	__u16 dst_port;   // host byte order
	__u32 reason;
	__u32 hits;
};

// Holds the single hidden Microverse TCP listening socket at key 0.
struct {
	__uint(type, BPF_MAP_TYPE_SOCKMAP);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} djinn_sockmap SEC(".maps");

// Trapped IPv4 addresses (key = network-byte-order IPv4).
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, struct djinn_entry);
} djinn_trapped_ips SEC(".maps");

// Runtime configuration at key 0.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct djinn_config);
} djinn_config_map SEC(".maps");

// Kernel -> userspace telemetry stream.
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 18); // 256 KiB
} djinn_events SEC(".maps");

// Load-time defaults in .rodata so signed orchestrators like Helix Cyber
// (cyberd) can configure ports via shirudo.shield `rodata` before verification.
// If userspace writes a non-zero ssh_port into djinn_config_map[0], that
// runtime config takes precedence.
const volatile __u16 default_ssh_port = 22;
const volatile __u16 default_tripwire_port = 2375;

static __always_inline void emit_event(__u32 kind, struct bpf_sk_lookup *ctx,
				       __u32 reason, __u32 hits)
{
	struct djinn_event *ev = bpf_ringbuf_reserve(&djinn_events, sizeof(*ev), 0);
	if (!ev)
		return;

	ev->ts_ns = bpf_ktime_get_ns();
	ev->kind = kind;
	ev->src_ip4 = ctx->remote_ip4;
	ev->src_port = (__u16)__builtin_bswap16((__u16)ctx->remote_port);
	ev->dst_port = (__u16)ctx->local_port;
	ev->reason = reason;
	ev->hits = hits;

	bpf_ringbuf_submit(ev, 0);
}

SEC("sk_lookup")
int djinn_portal(struct bpf_sk_lookup *ctx)
{
	__u32 zero = 0;
	struct djinn_config *cfg;
	__u16 ssh_port = default_ssh_port;
	__u16 tripwire_port = default_tripwire_port;

	if (ctx->family != AF_INET || ctx->protocol != IPPROTO_TCP)
		return SK_PASS;

	cfg = bpf_map_lookup_elem(&djinn_config_map, &zero);
	if (cfg && cfg->ssh_port != 0) {
		ssh_port = cfg->ssh_port;
		tripwire_port = cfg->tripwire_port;
	}

	__u32 src_ip = ctx->remote_ip4;

	// 1. Canary port tripwire: mark the probing IP in-kernel, then return
	// SK_PASS so the kernel sends a normal TCP RST (nothing listens here).
	if (tripwire_port != 0 && ctx->local_port == tripwire_port) {
		struct djinn_entry *existing = bpf_map_lookup_elem(&djinn_trapped_ips, &src_ip);
		if (!existing) {
			struct djinn_entry entry = {
				.captured_ns = bpf_ktime_get_ns(),
				.reason = REASON_TRIPWIRE,
				.hits = 0,
			};
			bpf_map_update_elem(&djinn_trapped_ips, &src_ip, &entry, BPF_ANY);
			emit_event(EV_TRIPWIRE_HIT, ctx, REASON_TRIPWIRE, 0);
		}
		return SK_PASS;
	}

	// 2. SSH portal: only intercept connections to the configured SSH port.
	if (ctx->local_port != ssh_port)
		return SK_PASS;

	struct djinn_entry *trapped = bpf_map_lookup_elem(&djinn_trapped_ips, &src_ip);
	if (!trapped) {
		emit_event(EV_NORMAL_SSH, ctx, 0, 0);
		return SK_PASS;
	}

	// Trapped djinn detected: look up the hidden Microverse listener socket
	// and transparently assign this connection to it.
	struct bpf_sock *sk = bpf_map_lookup_elem(&djinn_sockmap, &zero);
	if (!sk)
		return SK_PASS;

	long err = bpf_sk_assign(ctx, sk, 0);
	bpf_sk_release(sk);
	if (err == 0) {
		__sync_fetch_and_add(&trapped->hits, 1);
		emit_event(EV_DJINN_CAPTURED, ctx, trapped->reason, trapped->hits);
	}

	return SK_PASS;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
