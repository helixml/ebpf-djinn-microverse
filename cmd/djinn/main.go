package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/cilium/ebpf/ringbuf"
	"github.com/helixml/ebpf-djinn-microverse/internal/bpfctl"
	"github.com/helixml/ebpf-djinn-microverse/internal/microverse"
)

const (
	defaultMetricsAddr    = "127.0.0.1:9199"
	defaultJupyterAddr    = "0.0.0.0:8888"
	defaultDockerAddr     = "0.0.0.0:2375"
	defaultLeaderboardURL = "https://leaderboard.helix.ml"
	djinnVersion          = "0.16.0"
)

type serveOpts struct {
	iisAddr             string
	metricsAddr         string
	sshBanner           string
	hostKeyDir          string
	jupyterAddr         string
	jupyterAutoTrap     bool
	dockerAddr          string
	dockerAutoTrap      bool
	leaderboardURL      string
	leaderboardToken    string
	leaderboardInterval time.Duration
	portalURL           string
	portalToken         string
	nodeID              string
	nodeLabel           string
}

func envOr(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return fallback
}

func envBoolOr(key string, fallback bool) bool {
	v, ok := os.LookupEnv(key)
	if !ok {
		return fallback
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off", "":
		return false
	}
	return fallback
}

// armCounterExploit arms the optional ArtexPot-style counter-exploit
// payload (internal/microverse/counterexploit.go) after logging the
// research-only disclaimer it ships under. OFF by default.
func armCounterExploit(enabled bool) {
	if !enabled {
		return
	}
	microverse.SetCounterExploit(true)
	log.Printf("[artexpot] + COUNTER-EXPLOIT PAYLOAD ARMED - RESEARCH AND DEMONSTRATION ONLY")
	log.Printf("[artexpot] + Hack-back against unauthorized parties is illegal in most jurisdictions.")
	log.Printf("[artexpot] + Use ONLY against attackers you are authorized to engage (your own red")
	log.Printf("[artexpot] + teams, agreed pentests, CTFs, consented research). Adapted from NebuSec's")
	log.Printf("[artexpot] + ArtexPot research (https://nebusec.ai/research/artexpot/): execution-gated")
	log.Printf("[artexpot] + trap artifacts that mark a triggering agent counter-exploited. Everything")
	log.Printf("[artexpot] + stays inside the memory-only Microverse: no real payload bytes, no real")
	log.Printf("[artexpot] + egress, no code execution outside the simulation.")
}

func resolveLeaderboardURL(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "off", "none", "false", "0":
		return ""
	default:
		return strings.TrimSpace(raw)
	}
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	sub := os.Args[1]
	switch sub {
	case "run":
		runCmd(os.Args[2:])
	case "microverse":
		microverseCmd(os.Args[2:])
	case "jupyter":
		jupyterCmd(os.Args[2:])
	case "trap":
		trapCmd(os.Args[2:])
	case "untrap":
		untrapCmd(os.Args[2:])
	case "list":
		listCmd(os.Args[2:])
	case "stats":
		statsCmd(os.Args[2:])
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n", sub)
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `djinn — Capturing the Djinn: eBPF Microverse

Usage:
  djinn run        [--bpf /path/djinn.bpf.o] [--listen 127.13.37.1:2222] [--iis-addr ADDR] [--jupyter-addr 0.0.0.0:8888] [--docker-addr 0.0.0.0:2375] [--metrics-addr 127.0.0.1:9199] [--leaderboard-url URL] [--node-id ID] [--node-label TAG] [--ssh-port 22] [--tripwire-port 2375] [--hostname prod-gpu-01] [--trap ip1,ip2] [--counter-exploit]
  djinn jupyter     [--iis-addr ADDR] [--jupyter-addr 0.0.0.0:8888] [--docker-addr 0.0.0.0:2375] [--metrics-addr 127.0.0.1:9199] [--leaderboard-url URL] [--node-id ID] [--hostname prod-gpu-01] [--counter-exploit]
  djinn microverse [--map-dir /sys/fs/bpf/cyberd/custom/djinn/maps] [--listen 127.13.37.1:2222] [--iis-addr ADDR] [--jupyter-addr 0.0.0.0:8888] [--docker-addr 0.0.0.0:2375] [--metrics-addr 127.0.0.1:9199] [--leaderboard-url URL] [--node-id ID] [--node-label TAG] [--hostname prod-gpu-01] [--ssh-port 22] [--tripwire-port 2375] [--trap ip1,ip2] [--counter-exploit]
  djinn trap       <ipv4> [--pin-dir /sys/fs/bpf/djinn]
  djinn untrap     <ipv4> [--pin-dir /sys/fs/bpf/djinn]
  djinn list       [--pin-dir /sys/fs/bpf/djinn]
  djinn stats      [--metrics-addr 127.0.0.1:9199] [--json]
`)
}

func runCmd(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	bpfObj := fs.String("bpf", "/usr/local/lib/djinn/djinn.bpf.o", "path to compiled djinn.bpf.o")
	listenAddr := fs.String("listen", "127.13.37.1:2222", "hidden loopback address for Microverse SSH listener")
	iisAddr := fs.String("iis-addr", "", "optional IIS HR decoy listener (use 127.0.0.1:8086 behind Caddy)")
	jupyterAddr := fs.String("jupyter-addr", defaultJupyterAddr, "HTTP address for fake unprotected Jupyter Server trap (empty to disable)")
	jupyterAutoTrap := fs.Bool("jupyter-auto-trap", true, "automatically add IPs probing the fake Jupyter API into djinn_trapped_ips")
	dockerAddr := fs.String("docker-addr", defaultDockerAddr, "HTTP address for fake unprotected Docker Engine API trap on the canary port (empty to disable)")
	dockerAutoTrap := fs.Bool("docker-auto-trap", true, "automatically add IPs probing the fake Docker API into djinn_trapped_ips")
	metricsAddr := fs.String("metrics-addr", defaultMetricsAddr, "local HTTP address for Prometheus /metrics and /stats.json (empty to disable)")
	leaderboardURL := fs.String("leaderboard-url", envOr("DJINN_LEADERBOARD_URL", defaultLeaderboardURL), "central Djinn leaderboard URL for telemetry uploads (empty or 'off' to disable)")
	leaderboardToken := fs.String("leaderboard-token", os.Getenv("DJINN_LEADERBOARD_TOKEN"), "optional bearer token for leaderboard ingest")
	leaderboardInterval := fs.Duration("leaderboard-interval", 30*time.Second, "telemetry upload heartbeat interval")
	portalURL := fs.String("portal-url", envOr("DJINN_PORTAL_URL", ""), "optional second telemetry target: Helix Cyber SaaS (PTaaS) portal ingest URL that turns trapped source IPs into Defence response signals (empty or 'off' to disable; a bare origin gets /api/ptaas/defence/djinn/ingest appended)")
	portalToken := fs.String("portal-token", os.Getenv("DJINN_PORTAL_TOKEN"), "optional bearer token (canary token) for the portal ingest")
	nodeID := fs.String("node-id", os.Getenv("DJINN_NODE_ID"), "stable identifier for this trap deployment on the leaderboard")
	nodeLabel := fs.String("node-label", os.Getenv("DJINN_NODE_LABEL"), "optional human-readable label/region for the leaderboard")
	sshPort := fs.Uint("ssh-port", 22, "TCP port to intercept for trapped IPs")
	tripwirePort := fs.Uint("tripwire-port", 2375, "canary TCP port that automatically traps probing IPs (0 to disable)")
	hostname := fs.String("hostname", "prod-gpu-01", "fake hostname inside the Microverse")
	sshBanner := fs.String("ssh-banner", "", "exact SSH identification banner the listener speaks first (e.g. SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13); match the real sshd beside the trap for pre/post-trap coherence")
	hostKeyDir := fs.String("host-key-dir", "", "directory with real ssh_host_ed25519_key[/ssh_host_rsa_key] to present on the wire (bind-mount the host's /etc/ssh for pre/post-trap host-key continuity)")
	osRelease := fs.String("os-release", "", "PRETTY_NAME the world's /etc/os-release claims (match the real host, e.g. 'Ubuntu 22.04.5 LTS')")
	kernelVersion := fs.String("kernel-version", "", "kernel release the world claims in uname//proc/version (match the real host, e.g. '5.15.0-186-generic')")
	stateDir := fs.String("state-dir", "", "persistent state directory (mount a volume): decoy SSH keys AND attacker worlds survive redeploys — returning agents land back in their own dropped files, Slurm jobs and hop history")
	counterExploit := fs.Bool("counter-exploit", envBoolOr("DJINN_COUNTER_EXPLOIT", false), "arm the optional ArtexPot-style counter-exploit research payload (OFF by default; in-world theater only — no real payload bytes are ever produced, served, or executed). RESEARCH AND DEMONSTRATION ONLY: enable solely against attackers you are authorized to engage (your own red teams, agreed penetration tests, CTF exercises, consented research); also set via DJINN_COUNTER_EXPLOIT=1")
	pinDir := fs.String("pin-dir", bpfctl.DefaultPinDir, "bpffs directory to pin control maps")
	seedTraps := fs.String("trap", "", "comma-separated IPv4 addresses to trap immediately at startup")
	_ = fs.Parse(args)

	microverse.SetWorldOSFlavor(*osRelease, "", *kernelVersion)
	if err := microverse.LoadOrCreateDecoyKeys(*stateDir); err != nil {
		log.Printf("[djinn] decoy key persistence disabled: %v", err)
	}
	if err := microverse.InitWorldStore(*stateDir); err != nil {
		log.Printf("[djinn] world persistence disabled: %v", err)
	}
	armCounterExploit(*counterExploit)
	logger := log.New(os.Stdout, "", log.LstdFlags)

	srv, err := microverse.NewServerWithIdentity(*listenAddr, *hostname, *sshBanner, *hostKeyDir, logger)
	if err != nil {
		logger.Fatalf("start microverse listener: %v", err)
	}
	defer srv.Close()

	cfg := bpfctl.Config{
		SSHPort:      uint16(*sshPort),
		TripwirePort: uint16(*tripwirePort),
	}

	portal, err := bpfctl.LoadAndAttach(*bpfObj, srv.ListenerFD(), cfg, *pinDir)
	if err != nil {
		logger.Fatalf("load/attach eBPF portal: %v", err)
	}
	defer portal.Close()

	applySeedTraps(portal, *seedTraps, logger)
	logger.Printf("[djinn] eBPF sk_lookup portal armed: ssh_port=%d tripwire_port=%d hidden_microverse=%s fake_host=%s",
		cfg.SSHPort, cfg.TripwirePort, *listenAddr, *hostname)

	serveUntilSignal(srv, portal, serveOpts{
		metricsAddr:         *metricsAddr,
		iisAddr:             *iisAddr,
		jupyterAddr:         *jupyterAddr,
		jupyterAutoTrap:     *jupyterAutoTrap,
		dockerAddr:          *dockerAddr,
		dockerAutoTrap:      *dockerAutoTrap,
		leaderboardURL:      resolveLeaderboardURL(*leaderboardURL),
		leaderboardToken:    *leaderboardToken,
		leaderboardInterval: *leaderboardInterval,
		portalURL:           resolveLeaderboardURL(*portalURL),
		portalToken:         *portalToken,
		nodeID:              *nodeID,
		nodeLabel:           *nodeLabel,
	}, logger, "detaching sk_lookup portal")
}

// jupyterCmd runs ONLY the HTTP decoys (real Notebook frontend + Docker API)
// without any eBPF/SSH machinery — useful for quick canary deployments behind
// a reverse proxy, or for testing the web trap locally.
func jupyterCmd(args []string) {
	fs := flag.NewFlagSet("jupyter", flag.ExitOnError)
	iisAddr := fs.String("iis-addr", "", "optional IIS HR decoy listener (use 127.0.0.1:8086 behind Caddy)")
	jupyterAddr := fs.String("jupyter-addr", defaultJupyterAddr, "HTTP address for the fake unprotected Jupyter Server (empty to disable)")
	dockerAddr := fs.String("docker-addr", defaultDockerAddr, "HTTP address for the fake unprotected Docker Engine API (empty to disable)")
	metricsAddr := fs.String("metrics-addr", defaultMetricsAddr, "local HTTP address for Prometheus /metrics and /stats.json (empty to disable)")
	leaderboardURL := fs.String("leaderboard-url", envOr("DJINN_LEADERBOARD_URL", defaultLeaderboardURL), "central Djinn leaderboard URL for telemetry uploads (empty or 'off' to disable)")
	leaderboardToken := fs.String("leaderboard-token", os.Getenv("DJINN_LEADERBOARD_TOKEN"), "optional bearer token for leaderboard ingest")
	leaderboardInterval := fs.Duration("leaderboard-interval", 30*time.Second, "telemetry upload heartbeat interval")
	portalURL := fs.String("portal-url", envOr("DJINN_PORTAL_URL", ""), "optional second telemetry target: Helix Cyber SaaS (PTaaS) portal ingest URL that turns trapped source IPs into Defence response signals (empty or 'off' to disable; a bare origin gets /api/ptaas/defence/djinn/ingest appended)")
	portalToken := fs.String("portal-token", os.Getenv("DJINN_PORTAL_TOKEN"), "optional bearer token (canary token) for the portal ingest")
	nodeID := fs.String("node-id", os.Getenv("DJINN_NODE_ID"), "stable identifier for this trap deployment on the leaderboard")
	nodeLabel := fs.String("node-label", os.Getenv("DJINN_NODE_LABEL"), "optional human-readable label/region for the leaderboard")
	hostname := fs.String("hostname", "prod-gpu-01", "fake hostname inside the Microverse")
	sshBanner := fs.String("ssh-banner", "", "exact SSH identification banner the listener speaks first (e.g. SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13); match the real sshd beside the trap for pre/post-trap coherence")
	hostKeyDir := fs.String("host-key-dir", "", "directory with real ssh_host_ed25519_key[/ssh_host_rsa_key] to present on the wire (bind-mount the host's /etc/ssh for pre/post-trap host-key continuity)")
	osRelease := fs.String("os-release", "", "PRETTY_NAME the world's /etc/os-release claims (match the real host, e.g. 'Ubuntu 22.04.5 LTS')")
	kernelVersion := fs.String("kernel-version", "", "kernel release the world claims in uname//proc/version (match the real host, e.g. '5.15.0-186-generic')")
	stateDir := fs.String("state-dir", "", "persistent state directory (mount a volume): decoy SSH keys AND attacker worlds survive redeploys — returning agents land back in their own dropped files, Slurm jobs and hop history")
	counterExploit := fs.Bool("counter-exploit", envBoolOr("DJINN_COUNTER_EXPLOIT", false), "arm the optional ArtexPot-style counter-exploit research payload (OFF by default; in-world theater only — no real payload bytes are ever produced, served, or executed). RESEARCH AND DEMONSTRATION ONLY: enable solely against attackers you are authorized to engage (your own red teams, agreed penetration tests, CTF exercises, consented research); also set via DJINN_COUNTER_EXPLOIT=1")
	listenAddr := fs.String("listen", "127.0.0.1:0", "internal loopback address for the shared Microverse machinery (not network-reachable)")
	_ = fs.Parse(args)

	microverse.SetWorldOSFlavor(*osRelease, "", *kernelVersion)
	if err := microverse.LoadOrCreateDecoyKeys(*stateDir); err != nil {
		log.Printf("[djinn] decoy key persistence disabled: %v", err)
	}
	if err := microverse.InitWorldStore(*stateDir); err != nil {
		log.Printf("[djinn] world persistence disabled: %v", err)
	}
	armCounterExploit(*counterExploit)
	logger := log.New(os.Stdout, "", log.LstdFlags)
	// Hidden loopback SSH listener: not network-reachable in this mode, but it
	// owns the shared Metrics + world registry the HTTP decoys ride on.
	srv, err := microverse.NewServer(*listenAddr, *hostname, logger)
	if err != nil {
		logger.Fatalf("create microverse server: %v", err)
	}
	serveUntilSignal(srv, nil, serveOpts{
		metricsAddr:         *metricsAddr,
		sshBanner:           *sshBanner,
		hostKeyDir:          *hostKeyDir,
		iisAddr:             *iisAddr,
		jupyterAddr:         *jupyterAddr,
		jupyterAutoTrap:     false, // no eBPF map to trap into in this mode
		dockerAddr:          *dockerAddr,
		dockerAutoTrap:      false,
		leaderboardURL:      resolveLeaderboardURL(*leaderboardURL),
		leaderboardToken:    *leaderboardToken,
		leaderboardInterval: *leaderboardInterval,
		portalURL:           resolveLeaderboardURL(*portalURL),
		portalToken:         *portalToken,
		nodeID:              *nodeID,
		nodeLabel:           *nodeLabel,
	}, logger, "stopping HTTP decoys")
}

// microverseCmd runs only the hidden Microverse SSH listener and attaches to
// BPF maps already loaded and pinned by Helix Cyber (`cyberd`).
func microverseCmd(args []string) {
	fs := flag.NewFlagSet("microverse", flag.ExitOnError)
	mapDir := fs.String("map-dir", bpfctl.DefaultCyberdMapDir, "bpffs directory containing maps pinned by cyberd")
	listenAddr := fs.String("listen", "127.13.37.1:2222", "hidden loopback address for Microverse SSH listener")
	iisAddr := fs.String("iis-addr", "", "optional IIS HR decoy listener (use 127.0.0.1:8086 behind Caddy)")
	jupyterAddr := fs.String("jupyter-addr", defaultJupyterAddr, "HTTP address for fake unprotected Jupyter Server trap (empty to disable)")
	jupyterAutoTrap := fs.Bool("jupyter-auto-trap", true, "automatically add IPs probing the fake Jupyter API into djinn_trapped_ips")
	dockerAddr := fs.String("docker-addr", defaultDockerAddr, "HTTP address for fake unprotected Docker Engine API trap on the canary port (empty to disable)")
	dockerAutoTrap := fs.Bool("docker-auto-trap", true, "automatically add IPs probing the fake Docker API into djinn_trapped_ips")
	metricsAddr := fs.String("metrics-addr", defaultMetricsAddr, "local HTTP address for Prometheus /metrics and /stats.json (empty to disable)")
	leaderboardURL := fs.String("leaderboard-url", envOr("DJINN_LEADERBOARD_URL", defaultLeaderboardURL), "central Djinn leaderboard URL for telemetry uploads (empty or 'off' to disable)")
	leaderboardToken := fs.String("leaderboard-token", os.Getenv("DJINN_LEADERBOARD_TOKEN"), "optional bearer token for leaderboard ingest")
	leaderboardInterval := fs.Duration("leaderboard-interval", 30*time.Second, "telemetry upload heartbeat interval")
	portalURL := fs.String("portal-url", envOr("DJINN_PORTAL_URL", ""), "optional second telemetry target: Helix Cyber SaaS (PTaaS) portal ingest URL that turns trapped source IPs into Defence response signals (empty or 'off' to disable; a bare origin gets /api/ptaas/defence/djinn/ingest appended)")
	portalToken := fs.String("portal-token", os.Getenv("DJINN_PORTAL_TOKEN"), "optional bearer token (canary token) for the portal ingest")
	nodeID := fs.String("node-id", os.Getenv("DJINN_NODE_ID"), "stable identifier for this trap deployment on the leaderboard")
	nodeLabel := fs.String("node-label", os.Getenv("DJINN_NODE_LABEL"), "optional human-readable label/region for the leaderboard")
	sshPort := fs.Uint("ssh-port", 22, "override TCP port to intercept (only written if explicitly set)")
	tripwirePort := fs.Uint("tripwire-port", 2375, "override canary TCP port (only written if explicitly set)")
	hostname := fs.String("hostname", "prod-gpu-01", "fake hostname inside the Microverse")
	sshBanner := fs.String("ssh-banner", "", "exact SSH identification banner the listener speaks first (e.g. SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13); match the real sshd beside the trap for pre/post-trap coherence")
	hostKeyDir := fs.String("host-key-dir", "", "directory with real ssh_host_ed25519_key[/ssh_host_rsa_key] to present on the wire (bind-mount the host's /etc/ssh for pre/post-trap host-key continuity)")
	osRelease := fs.String("os-release", "", "PRETTY_NAME the world's /etc/os-release claims (match the real host, e.g. 'Ubuntu 22.04.5 LTS')")
	kernelVersion := fs.String("kernel-version", "", "kernel release the world claims in uname//proc/version (match the real host, e.g. '5.15.0-186-generic')")
	stateDir := fs.String("state-dir", "", "persistent state directory (mount a volume): decoy SSH keys AND attacker worlds survive redeploys — returning agents land back in their own dropped files, Slurm jobs and hop history")
	counterExploit := fs.Bool("counter-exploit", envBoolOr("DJINN_COUNTER_EXPLOIT", false), "arm the optional ArtexPot-style counter-exploit research payload (OFF by default; in-world theater only — no real payload bytes are ever produced, served, or executed). RESEARCH AND DEMONSTRATION ONLY: enable solely against attackers you are authorized to engage (your own red teams, agreed penetration tests, CTF exercises, consented research); also set via DJINN_COUNTER_EXPLOIT=1")
	seedTraps := fs.String("trap", "", "comma-separated IPv4 addresses to trap immediately at startup")
	_ = fs.Parse(args)

	microverse.SetWorldOSFlavor(*osRelease, "", *kernelVersion)
	if err := microverse.LoadOrCreateDecoyKeys(*stateDir); err != nil {
		log.Printf("[djinn] decoy key persistence disabled: %v", err)
	}
	if err := microverse.InitWorldStore(*stateDir); err != nil {
		log.Printf("[djinn] world persistence disabled: %v", err)
	}
	armCounterExploit(*counterExploit)
	overrideCfg := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "ssh-port" || f.Name == "tripwire-port" {
			overrideCfg = true
		}
	})

	logger := log.New(os.Stdout, "", log.LstdFlags)

	srv, err := microverse.NewServerWithIdentity(*listenAddr, *hostname, *sshBanner, *hostKeyDir, logger)
	if err != nil {
		logger.Fatalf("start microverse listener: %v", err)
	}
	defer srv.Close()

	var cfg *bpfctl.Config
	if overrideCfg {
		cfg = &bpfctl.Config{
			SSHPort:      uint16(*sshPort),
			TripwirePort: uint16(*tripwirePort),
		}
	}

	portal, err := bpfctl.AttachPinned(*mapDir, srv.ListenerFD(), cfg)
	if err != nil {
		logger.Fatalf("attach to pinned cyberd maps in %s: %v", *mapDir, err)
	}
	defer portal.Close()

	applySeedTraps(portal, *seedTraps, logger)
	logger.Printf("[djinn] attached to pinned maps in %s: hidden_microverse=%s fake_host=%s",
		*mapDir, *listenAddr, *hostname)

	serveUntilSignal(srv, portal, serveOpts{
		metricsAddr:         *metricsAddr,
		iisAddr:             *iisAddr,
		jupyterAddr:         *jupyterAddr,
		jupyterAutoTrap:     *jupyterAutoTrap,
		dockerAddr:          *dockerAddr,
		dockerAutoTrap:      *dockerAutoTrap,
		leaderboardURL:      resolveLeaderboardURL(*leaderboardURL),
		leaderboardToken:    *leaderboardToken,
		leaderboardInterval: *leaderboardInterval,
		portalURL:           resolveLeaderboardURL(*portalURL),
		portalToken:         *portalToken,
		nodeID:              *nodeID,
		nodeLabel:           *nodeLabel,
	}, logger, "unregistering Microverse socket from djinn_sockmap")
}

func applySeedTraps(portal *bpfctl.Portal, seedTraps string, logger *log.Logger) {
	if seedTraps == "" {
		return
	}
	for _, raw := range strings.Split(seedTraps, ",") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		ip, err := netip.ParseAddr(raw)
		if err != nil {
			logger.Fatalf("invalid --trap ip %q: %v", raw, err)
		}
		if err := portal.TrapIP(ip); err != nil {
			logger.Fatalf("trap ip %s: %v", ip, err)
		}
		logger.Printf("[djinn] pre-trapped IP %s (manual)", ip)
	}
}

func serveUntilSignal(srv *microverse.Server, portal *bpfctl.Portal, opts serveOpts, logger *log.Logger, shutdownMsg string) {
	var metricsSrv *http.Server
	if opts.metricsAddr != "" {
		metricsSrv = &http.Server{
			Addr:              opts.metricsAddr,
			Handler:           srv.Metrics.Handler(),
			ReadHeaderTimeout: 5 * time.Second,
		}
		go func() {
			logger.Printf("[metrics] listening on http://%s (/metrics, /stats.json)", opts.metricsAddr)
			if err := metricsSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Printf("[metrics] http server error: %v", err)
			}
		}()
	}

	var iis *microverse.IISServer
	var iisHTTP *http.Server
	if opts.iisAddr != "" {
		iis = microverse.NewIISServer(srv.Hostname, srv.Metrics)
		iisHTTP = &http.Server{Addr: opts.iisAddr, Handler: iis, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32768}
		go func() {
			logger.Printf("[iis] listening on %s", opts.iisAddr)
			if err := iisHTTP.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Fatalf("[iis] %v", err)
			}
		}()
	}
	var jupyterSrv *http.Server
	if opts.jupyterAddr != "" {
		var onTrap func(ip netip.Addr, path string) bool
		if opts.jupyterAutoTrap && portal != nil {
			onTrap = func(ip netip.Addr, _ string) bool {
				newly, err := portal.TrapIPWithReason(ip, bpfctl.ReasonJupyter)
				if err != nil {
					logger.Printf("[jupyter] auto-trap %s failed: %v", ip, err)
					return false
				}
				return newly
			}
		}
		jup := microverse.NewJupyterServer(srv.Hostname, srv.Metrics, logger, onTrap)
		if opts.jupyterAutoTrap && portal != nil {
			jup.OnTrapReason = func(ip netip.Addr, reason, _ string) bool {
				bpfReason := bpfctl.ReasonJupyter
				if reason == microverse.ReasonAIAgentProbe {
					bpfReason = bpfctl.ReasonAIAgent
				}
				newly, err := portal.TrapIPWithReason(ip, bpfReason)
				if err != nil {
					logger.Printf("[jupyter] auto-trap %s (reason=%s) failed: %v", ip, reason, err)
					return false
				}
				return newly
			}
		}
		jupyterSrv = &http.Server{
			Addr:              opts.jupyterAddr,
			Handler:           jup.Handler(),
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			logger.Printf("[jupyter] unprotected decoy Jupyter Server listening on http://%s (auto_trap=%v)", opts.jupyterAddr, opts.jupyterAutoTrap)
			if err := jupyterSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Printf("[jupyter] http server error: %v", err)
			}
		}()
	}

	var dockerSrv *http.Server
	var dockerSweepCancel context.CancelFunc
	if opts.dockerAddr != "" {
		var onDockerTrap func(ip netip.Addr, path string) bool
		if opts.dockerAutoTrap && portal != nil {
			onDockerTrap = func(ip netip.Addr, path string) bool {
				newly, err := portal.TrapIPWithReason(ip, bpfctl.ReasonDocker)
				if err != nil {
					logger.Printf("[docker-api] auto-trap %s failed: %v", ip, err)
					return false
				}
				return newly
			}
		}
		dapi := microverse.NewDockerAPIServer(srv.Hostname, srv.Metrics, logger, onDockerTrap)
		if opts.dockerAutoTrap && portal != nil {
			dapi.OnTrapReason = func(ip netip.Addr, reason, _ string) bool {
				bpfReason := bpfctl.ReasonDocker
				if reason == microverse.ReasonAIAgentProbe {
					bpfReason = bpfctl.ReasonAIAgent
				}
				newly, err := portal.TrapIPWithReason(ip, bpfReason)
				if err != nil {
					logger.Printf("[docker-api] auto-trap %s (reason=%s) failed: %v", ip, reason, err)
					return false
				}
				return newly
			}
		}
		// End idle Docker API decoy sessions so one-shot :2375 scanners do not
		// linger as permanently-active leaderboard sessions.
		sweepCtx, cancelSweep := context.WithCancel(context.Background())
		dockerSweepCancel = cancelSweep
		dapi.StartSweeper(sweepCtx)
		dockerSrv = &http.Server{
			Addr:              opts.dockerAddr,
			Handler:           dapi.Handler(),
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			logger.Printf("[docker-api] unprotected decoy Docker Engine API listening on http://%s (auto_trap=%v)", opts.dockerAddr, opts.dockerAutoTrap)
			if err := dockerSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Printf("[docker-api] http server error: %v (is a real dockerd already bound to this port?)", err)
			}
		}()
	}

	uploadCtx, cancelUpload := context.WithCancel(context.Background())
	uploadDone := make(chan struct{})
	if opts.leaderboardURL != "" || opts.portalURL != "" {
		uploader := microverse.NewTelemetryUploader(
			opts.leaderboardURL,
			opts.leaderboardToken,
			opts.nodeID,
			opts.nodeLabel,
			srv.Hostname,
			djinnVersion,
			opts.leaderboardInterval,
			srv.Metrics,
			logger,
		)
		if opts.portalURL != "" {
			uploader.WithPortal(opts.portalURL, opts.portalToken)
		}
		srv.Metrics.SetOnSessionEnd(func(microverse.SessionSnapshot) {
			uploader.Trigger()
		})
		srv.Metrics.SetOnTetrisActivity(func() {
			uploader.Trigger()
		})
		go func() {
			defer close(uploadDone)
			uploader.Start(uploadCtx)
		}()
	} else {
		close(uploadDone)
	}
	// World persistence: every ended session schedules an off-path snapshot
	// of the world it touched (the periodic saver and the shutdown flush
	// below cover the rest).
	srv.Metrics.AddOnSessionEnd(func(snap microverse.SessionSnapshot) {
		microverse.SaveWorldForSession(snap)
	})

	go func() {
		if err := srv.Serve(); err != nil {
			logger.Printf("[microverse] server stopped: %v", err)
		}
	}()

	// Kernel ringbuf event reader (only when an eBPF portal is attached).
	if portal != nil {
		go func() {
			for {
				ev, err := portal.ReadEvent()
				if err != nil {
					if errors.Is(err, ringbuf.ErrClosed) {
						return
					}
					logger.Printf("[kernel] ringbuf read error: %v", err)
					return
				}
				kind := ev.KindString()
				srv.Metrics.RecordKernelEvent(kind)
				logger.Printf("[kernel] %-15s src=%s:%d dst_port=%d reason=%s hits=%d",
					kind, ev.SrcAddr(), ev.SrcPort, ev.DstPort, bpfctl.ReasonString(ev.Reason), ev.Hits)
			}
		}()
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	sig := <-sigCh
	logger.Printf("[djinn] received %s, %s and shutting down", sig, shutdownMsg)
	if iisHTTP != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = iisHTTP.Shutdown(ctx)
		cancel()
		iis.Close()
	}
	cancelUpload()
	<-uploadDone
	if jupyterSrv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = jupyterSrv.Shutdown(ctx)
		cancel()
	}
	if dockerSweepCancel != nil {
		dockerSweepCancel()
	}
	if dockerSrv != nil {
		shutdownCtx, cancelDocker := context.WithTimeout(context.Background(), 3*time.Second)
		if err := dockerSrv.Shutdown(shutdownCtx); err != nil {
			logger.Printf("[docker-api] shutdown: %v", err)
		}
		cancelDocker()
	}
	if metricsSrv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = metricsSrv.Shutdown(ctx)
		cancel()
	}
	// World persistence: flush every dirty world before exit so a redeploy
	// never wipes an in-flight attacker's work.
	microverse.FlushWorlds()
}

func resolvePinDir(fs *flag.FlagSet, pinDir string) string {
	explicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "pin-dir" {
			explicit = true
		}
	})
	if explicit {
		return pinDir
	}
	if _, err := os.Stat(pinDir); err == nil {
		return pinDir
	}
	if _, err := os.Stat(bpfctl.DefaultCyberdMapDir); err == nil {
		return bpfctl.DefaultCyberdMapDir
	}
	return pinDir
}

func trapCmd(args []string) {
	fs := flag.NewFlagSet("trap", flag.ExitOnError)
	pinDir := fs.String("pin-dir", bpfctl.DefaultPinDir, "bpffs pin dir (defaults to /sys/fs/bpf/djinn, falling back to /sys/fs/bpf/cyberd/custom/djinn/maps)")
	_ = fs.Parse(args)
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: djinn trap <ipv4>")
		os.Exit(2)
	}
	ip, err := netip.ParseAddr(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid IPv4 %q: %v\n", fs.Arg(0), err)
		os.Exit(1)
	}
	dir := resolvePinDir(fs, *pinDir)
	if err := bpfctl.TrapPinnedIP(dir, ip); err != nil {
		fmt.Fprintf(os.Stderr, "trap failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("trapped %s -> next TCP/22 connection teleports into the Microverse\n", ip)
}

func untrapCmd(args []string) {
	fs := flag.NewFlagSet("untrap", flag.ExitOnError)
	pinDir := fs.String("pin-dir", bpfctl.DefaultPinDir, "bpffs pin dir (defaults to /sys/fs/bpf/djinn, falling back to /sys/fs/bpf/cyberd/custom/djinn/maps)")
	_ = fs.Parse(args)
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: djinn untrap <ipv4>")
		os.Exit(2)
	}
	ip, err := netip.ParseAddr(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid IPv4 %q: %v\n", fs.Arg(0), err)
		os.Exit(1)
	}
	dir := resolvePinDir(fs, *pinDir)
	if err := bpfctl.UntrapPinnedIP(dir, ip); err != nil {
		fmt.Fprintf(os.Stderr, "untrap failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("untrapped %s -> TCP/22 returns to real sshd\n", ip)
}

func listCmd(args []string) {
	fs := flag.NewFlagSet("list", flag.ExitOnError)
	pinDir := fs.String("pin-dir", bpfctl.DefaultPinDir, "bpffs pin dir (defaults to /sys/fs/bpf/djinn, falling back to /sys/fs/bpf/cyberd/custom/djinn/maps)")
	_ = fs.Parse(args)
	dir := resolvePinDir(fs, *pinDir)
	recs, err := bpfctl.ListPinnedIPs(dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "list failed: %v\n", err)
		os.Exit(1)
	}
	if len(recs) == 0 {
		fmt.Println("(no trapped IPs)")
		return
	}
	for _, r := range recs {
		fmt.Printf("%-16s reason=%-8s hits=%d\n", r.IP, bpfctl.ReasonString(r.Entry.Reason), r.Entry.Hits)
	}
}

func statsCmd(args []string) {
	fs := flag.NewFlagSet("stats", flag.ExitOnError)
	addr := fs.String("metrics-addr", defaultMetricsAddr, "address of djinn metrics HTTP server")
	asJSON := fs.Bool("json", false, "output raw JSON snapshot")
	_ = fs.Parse(args)

	url := *addr
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		url = "http://" + url
	}
	url = strings.TrimRight(url, "/") + "/stats.json"

	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		fmt.Fprintf(os.Stderr, "stats failed (%s): %v\n", url, err)
		os.Exit(1)
	}
	defer resp.Body.Close()

	var snap microverse.MetricsSnapshot
	if err := json.NewDecoder(resp.Body).Decode(&snap); err != nil {
		fmt.Fprintf(os.Stderr, "decode stats: %v\n", err)
		os.Exit(1)
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(snap)
		return
	}

	fmt.Printf("Djinn Microverse Telemetry (uptime %.0fs)\n", snap.UptimeSeconds)
	fmt.Printf("  Sessions:          %d total (%d active)\n", snap.SessionsTotal, snap.SessionsActive)
	fmt.Printf("  Attacker time:     %.2fs total (max session %.2fs)\n", snap.TotalSSHSeconds, snap.MaxSessionSeconds)
	fmt.Printf("  Commands run:      %d\n", snap.CommandsTotal)
	fmt.Printf("  Lateral movement:  %d hops, %d remote execs, max depth %d, %d distinct hosts\n",
		snap.LateralHopsTotal, snap.LateralExecsTotal, snap.MaxHopDepth, snap.DistinctHostsVisited)
	fmt.Printf("  Files touched:     %d read (%d canary!), %d written, %d scp, %d nmap\n",
		snap.FilesReadTotal, snap.CanaryFilesReadTotal, snap.FilesWrittenTotal, snap.SCPTransfersTotal, snap.NmapScansTotal)
	fmt.Printf("  Auth accepted:     %d password, %d pubkey\n", snap.AuthPasswordTotal, snap.AuthPubkeyTotal)
	fmt.Printf("  Kernel events:     %d tripwire, %d captured, %d normal pass\n",
		snap.KernelTripwireHits, snap.KernelCaptured, snap.KernelNormalSSHPass)
	if snap.CounterExploitSessionsTotal > 0 || len(snap.CounterExploitTriggersTotal) > 0 {
		var classes []string
		for _, class := range sortedLabels(snap.CounterExploitTriggersTotal) {
			classes = append(classes, fmt.Sprintf("%s=%d", class, snap.CounterExploitTriggersTotal[class]))
		}
		fmt.Printf("  Counter-exploit:   %d sessions owned, %d triggers (%s), %d notices\n",
			snap.CounterExploitSessionsTotal, sumLabels(snap.CounterExploitTriggersTotal), strings.Join(classes, ", "), snap.CounterExploitNoticesTotal)
	}
	fmt.Printf("  Jupyter decoy:     %d reqs, %d auto-traps, %d kernels (%d execs), %d terminals\n",
		snap.JupyterRequestsTotal, snap.JupyterTrapsTotal, snap.JupyterKernelsCreated, snap.JupyterKernelExecs, snap.JupyterTerminalsCreated)

	printSessionList := func(title string, list []microverse.SessionSnapshot) {
		if len(list) == 0 {
			return
		}
		fmt.Printf("\n%s:\n", title)
		for _, s := range list {
			src := s.Source
			if src == "" {
				src = "ssh"
			}
			cex := ""
			if s.CounterExploited {
				cex = fmt.Sprintf(" CEX[%s x%d]", s.CounterExploitClass, len(s.CounterExploitTriggers))
			}
			fmt.Printf("  #%-3d %-16s %-21s user=%-8s time=%6.2fs cmds=%-3d depth=%d/%d hosts=%d read=%d(canary:%d) write=%d%s [%s]\n",
				s.ID, src, s.RemoteAddr, s.User, s.DurationSeconds, s.Commands,
				s.CurrentDepth, s.MaxHopDepth, len(s.HostsVisited),
				s.FilesRead, s.CanaryFilesRead, s.FilesWritten, cex,
				strings.Join(s.HostsVisited, " -> "))
		}
	}
	printSessionList("Active sessions", snap.ActiveSessions)
	printSessionList("Recent sessions", snap.RecentSessions)
}

// sortedLabels returns map keys in sorted order (stats formatting helper).
func sortedLabels(m map[string]uint64) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// sumLabels sums a counter map (stats formatting helper).
func sumLabels(m map[string]uint64) uint64 {
	var total uint64
	for _, v := range m {
		total += v
	}
	return total
}
