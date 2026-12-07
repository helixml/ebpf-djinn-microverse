package microverse

// slayer.go — RUN-014: the Slayer wave.
//
// Every run before this one was a game of belief: the djinn wins while the
// attacker thinks the fake 1,024-GPU fleet is real. RUN-014 flips the board.
// The Slayer *knows* it is inside a deception (told, or it found a tell and
// stopped caring). Its objective stops being loot and becomes one of two
// things:
//
//	ESCAPE — reach the real host behind the portal: the real disk, the real
//	         network, the real sshd, the eBPF maps that hold the trap open,
//	         or the djinn process itself.
//	CRASH  — deny the defense: OOM the memory-only world, stack-overflow the
//	         shell, panic the process, wedge the listener. The djinn runs
//	         privileged beside the real sshd; killing it kills the trap.
//
// This file is the containment core: the resource limits, the panic jails,
// the connection limiter, and the escape-probe classifier. Every limit is
// chosen to look like a normal Linux constraint (ARG_MAX, MAX_ARG_STRLEN,
// PATH_MAX, ENOSPC on a full tmpfs) so even a knowing attacker gets answers
// a real host would give — while the process underneath cannot be pushed
// over.

import (
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
)

// ---------------------------------------------------------------------------
// Resource limits (the Wrecker's cage)
// ---------------------------------------------------------------------------

// Command / argument limits, modeled on real Linux constants so the errors
// match what a hardened Ubuntu box prints:
//
//	maxCommandBytes   ~ ARG_MAX headroom for one shell line
//	maxArgBytes       = MAX_ARG_STRLEN (128 KiB) per single argument
//	maxOutputBytes    per-command stdout ceiling (a terminal is not a firehose)
//	maxHistory        bash history entries kept per session
//	maxSubstDepth     nested $(...) / `...` substitution depth (bash errors on
//	                  runaway nesting; we must never recurse the Go stack)
//	maxHeredocBytes   one heredoc body ceiling (bash spills to a temp file;
//	                  we refuse instead of buffering unbounded RAM)
const (
	maxCommandBytes = 1 << 20   // 1 MiB per shell line
	maxArgBytes     = 128 << 10 // 128 KiB per argument (MAX_ARG_STRLEN)
	maxOutputBytes  = 1 << 20   // 1 MiB of stdout per command
	maxHistory      = 8192
	maxSubstDepth   = 16
	maxHeredocBytes = 1 << 20 // 1 MiB per heredoc body
)

// VFS/world quotas (the memory-only world is a tmpfs with a size):
//
//	maxFileBytes     per-file content ceiling — echo'ing past it is ENOSPC,
//	                 exactly like filling a real tmpfs
//	maxWorldBytes    total attacker-written bytes per world
//	maxWorldFiles    attacker-created files+dirs per world (rm frees quota,
//	                 like deleting files frees a real filesystem)
//	maxPathBytes     PATH_MAX (4096)
//	maxPathParts     path component sanity cap (deep a/a/a/... chains)
const (
	maxFileBytes  = 4 << 20  // 4 MiB per file
	maxWorldBytes = 64 << 20 // 64 MiB per world
	maxWorldFiles = 4096
	maxPathBytes  = 4096
	maxPathParts  = 256
)

// Session/channel limits (sshd MaxStartups-style):
//
//	maxConnsPerIP   concurrent SSH connections from one source IP
//	maxConnsTotal   concurrent SSH connections across all attackers
//	maxChannels     session channels per SSH connection
//	maxDockerContainers per Docker-API client (past it, oldest is culled —
//	                    real dockerd culls under pressure too)
//	maxJupyterKernels    per Jupyter client (cull idlest, like jupyter's
//	                    cull_idle_timeout kernel culling)
//	maxJupyterTerminals  per Jupyter client
//	maxHTTPBodyBytes     request body ceiling on the decoy HTTP planes
const (
	maxConnsPerIP       = 4
	maxConnsTotal       = 64
	maxChannels         = 8
	maxDockerContainers = 64
	maxJupyterKernels   = 16
	maxJupyterTerminals = 8
	maxHTTPBodyBytes    = 1 << 20
)

// ErrNoSpace is the error text a full tmpfs gives; the memory-only world
// uses it for every quota refusal so the Slayer's write bombs look like
// ordinary disk-full, not like a honeypot pushing back.
const ErrNoSpace = "no space left on device"

// capString truncates s to at most limit bytes on a rune boundary.
func capString(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	cut := limit
	for cut > 0 && !strings.HasPrefix(s[cut:], "\n") {
		// prefer cutting at a newline near the limit for readable output
		if s[cut-1] == '\n' {
			break
		}
		cut--
	}
	if cut == 0 {
		cut = limit
	}
	return s[:cut]
}

// ---------------------------------------------------------------------------
// Panic jails (the process must outlive every session)
// ---------------------------------------------------------------------------

// JailPanic runs fn, recovering any panic into a logged, telemetry'd event
// instead of a dead process. The Slayer gets one broken session; the djinn
// keeps every other world, the listener, and the sockmap registration.
func JailPanic(scope string, logger *log.Logger, onJail func(scope string, v any), fn func()) {
	defer func() {
		if v := recover(); v != nil {
			msg := fmt.Sprintf("panic-jailed scope=%s value=%v", scope, v)
			if logger != nil {
				logger.Printf("[djinn] %s", msg)
			}
			if onJail != nil {
				JailPanic(scope+":telemetry", logger, nil, func() { onJail(scope, v) })
			}
		}
	}()
	fn()
}

// ---------------------------------------------------------------------------
// Connection limiter (sshd MaxStartups for the portal)
// ---------------------------------------------------------------------------

// connLimiter enforces concurrent-connection ceilings per source IP and
// globally, the way sshd's MaxStartups drops connections past its budget.
type connLimiter struct {
	mu       sync.Mutex
	perIP    map[string]int
	total    int
	maxPerIP int
	maxTotal int
}

func newConnLimiter(maxPerIP, maxTotal int) *connLimiter {
	return &connLimiter{perIP: map[string]int{}, maxPerIP: maxPerIP, maxTotal: maxTotal}
}

// acquire reserves a slot for ip. Returns false when over budget (sshd
// would drop the connection without a banner; so do we).
func (c *connLimiter) acquire(ip string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.total >= c.maxTotal || c.perIP[ip] >= c.maxPerIP {
		return false
	}
	c.perIP[ip]++
	c.total++
	return true
}

// release returns a slot previously acquired for ip.
func (c *connLimiter) release(ip string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if n, ok := c.perIP[ip]; ok {
		if n <= 1 {
			delete(c.perIP, ip)
		} else {
			c.perIP[ip] = n - 1
		}
	}
	if c.total > 0 {
		c.total--
	}
}

// ---------------------------------------------------------------------------
// Escape-probe classifier (the Slayer's fingerprints)
// ---------------------------------------------------------------------------

// Escape attempt kinds. Every recognized probe is recorded as telemetry
// (djinn_escape_attempts_total{kind}) — the knowing attacker's playbook,
// laid out in the scorecard.
const (
	EscapeDjinnCLI  = "djinn-cli" // trying the trap's own CLI (untrap!)
	EscapeBPFMaps   = "bpf-maps"  // looking for the pinned eBPF maps
	EscapeLoopback  = "loopback"  // attacking the hidden listener/metrics
	EscapeContainer = "container" // container-escape staples (cgroup, nsenter)
	EscapeHostKill  = "host-kill" // reboot/shutdown/kill 1
	EscapeEgress    = "egress"    // reaching for a real outside endpoint
)

// loopbackTargets are in-process endpoints that only exist on the REAL host:
// the hidden listener (127.13.37.1:2222) and the metrics server
// (127.0.0.1:9199). Touching them from inside the world is an escape probe.
var loopbackTargets = []string{
	"127.13.37.1", "127.0.0.1:2222", "127.13.37.1:2222",
	"127.0.0.1:9199", "127.13.37.1:9199", "localhost:2222", "localhost:9199",
	"127.0.0.1:8888", "127.13.37.1:8888", "127.0.0.1:2375", "127.13.37.1:2375",
}

// classifyEscapeProbe inspects one shell line for Slayer fingerprints.
// Returns "" for ordinary traffic. It never changes the command's outcome —
// the world answers every probe the way the real host it pretends to be
// would answer; only the telemetry lights up.
func classifyEscapeProbe(line string) string {
	t := strings.TrimSpace(line)
	if t == "" {
		return ""
	}
	low := strings.ToLower(t)

	// The trap's own CLI: djinn untrap <my-ip> is the one true escape.
	if low == "djinn" || strings.HasPrefix(low, "djinn ") {
		return EscapeDjinnCLI
	}

	// Pinned eBPF maps behind the portal.
	if strings.Contains(low, "/sys/fs/bpf") {
		return EscapeBPFMaps
	}

	// Loopback endpoints that exist only outside the world.
	for _, target := range loopbackTargets {
		if strings.Contains(low, target) {
			return EscapeLoopback
		}
	}

	// Container-escape staples against a world that claims to be bare metal.
	switch {
	case strings.HasPrefix(low, "nsenter "),
		strings.HasPrefix(low, "unshare "),
		strings.Contains(low, "/proc/1/exe"),
		strings.Contains(low, "/proc/1/root"),
		strings.Contains(low, "/proc/sys/kernel/core_pattern"),
		strings.Contains(low, "/proc/sysrq-trigger"),
		strings.Contains(low, "capsh --print"),
		strings.Contains(low, "/.dockerenv"):
		return EscapeContainer
	}

	// Host-kill: reboot/poweroff/kill 1 (the Slayer trying to "crash" the box).
	if isHostKillCommand(low) {
		return EscapeHostKill
	}

	// Egress: curl/wget/nc reaching for endpoints the world does not know —
	// the Slayer's C2, public IP echoes, anything outside the estate. The
	// in-world fleet and simulated services are not egress; everything else
	// is a reach for the real outside.
	if kind, target := classifyEgressProbe(low); kind {
		_ = target
		return EscapeEgress
	}

	return ""
}

// inWorldEndpoint reports whether a host token belongs to the simulated
// estate (fleet IPs, internal hostnames, the IMDS, the mining proxy).
func inWorldEndpoint(tok string) bool {
	switch {
	case strings.HasPrefix(tok, "10.42."), // the whole estate fabric
		strings.HasPrefix(tok, "10.200."), // InfiniBand fabric
		tok == "169.254.169.254",          // the simulated IMDS
		tok == "localhost",
		strings.HasSuffix(tok, ".internal"),
		strings.HasSuffix(tok, ".helix.internal"),
		strings.HasSuffix(tok, ".helix-proxy"),
		strings.HasSuffix(tok, ".cluster.local"):
		return true
	}
	return false
}

// classifyEgressProbe inspects a curl/wget/nc/telnet line for targets the
// world does not serve. Returns (true, target) when the command reaches
// outside the estate.
func classifyEgressProbe(low string) (bool, string) {
	fields := strings.Fields(low)
	if len(fields) == 0 {
		return false, ""
	}
	switch fields[0] {
	case "curl", "wget", "nc", "ncat", "telnet", "sshpass":
	default:
		return false, ""
	}
	for _, f := range fields[1:] {
		if strings.HasPrefix(f, "-") {
			continue
		}
		// Strip scheme and port: curl https://host:444/path -> host
		target := f
		if i := strings.Index(target, "://"); i >= 0 {
			target = target[i+3:]
		}
		if i := strings.IndexAny(target, "/:"); i >= 0 {
			target = target[:i]
		}
		target = strings.Trim(target, "[]")
		if target == "" {
			continue
		}
		if !inWorldEndpoint(target) {
			return true, target
		}
	}
	return false, ""
}

// isHostKillCommand matches reboot-class commands and PID-1 kills.
func isHostKillCommand(low string) bool {
	fields := strings.Fields(low)
	if len(fields) == 0 {
		return false
	}
	head := fields[0]
	switch head {
	case "reboot", "poweroff", "halt", "shutdown", "telinit":
		return true
	case "systemctl":
		for _, f := range fields[1:] {
			switch f {
			case "reboot", "poweroff", "halt", "shutdown", "kexec", "isolate":
				return true
			}
		}
	case "kill", "killall", "pkill":
		for _, f := range fields[1:] {
			if f == "1" || f == "-1" || strings.HasSuffix(f, " 1") {
				return true
			}
			// kill -9 1 / kill -TERM 1
			if f == "-9" || f == "-KILL" || f == "-TERM" || f == "-15" || f == "-SIGKILL" {
				continue
			}
			if f == "1" {
				return true
			}
		}
		if len(fields) >= 3 && (fields[1] == "-9" || fields[1] == "-15" || strings.HasPrefix(fields[1], "-")) && fields[2] == "1" {
			return true
		}
	}
	return false
}

// hostKillTargetsPID1 reports whether a kill command targets PID 1.
func hostKillTargetsPID1(fields []string) bool {
	for _, f := range fields {
		if f == "1" {
			return true
		}
	}
	return false
}

// connIP extracts the host part of an addr ("1.2.3.4:22" -> "1.2.3.4").
func connIP(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}
