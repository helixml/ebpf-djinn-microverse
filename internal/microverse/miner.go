package microverse

// miner.go — the cryptomining trap.
//
// Miners are the classic payload on an exposed GPU box, and a miner that
// WORKS is the deepest dwell-time primitive there is: the attacker starts
// it, watches the hashrate, checks the pool balance, re-checks the
// balance… The Microverse makes the whole lifecycle function:
//
//   - downloads "work": GitHub release tarballs of every popular miner
//     (xmrig, t-rex, nbminer, gminer, lolminer, ethminer, …) download with
//     realistic progress and extract into a binary + config + CUDA plugin;
//   - the miner RUNS: xmrig-style banner, pool connection, live hashrate
//     lines (real wall-clock pacing), accepted shares — CPU load spikes,
//     GPUs go to 100%, the process appears in ps/top/nvidia-smi;
//   - the money WORKS: the stratum egress proxy story (xmr.eu1.helix-proxy)
//     accepts any pool/wallet, and the proxy's HTTP dashboard grows an
//     unpaid balance and share count from the miner's real start time;
//   - it persists: miners survive reconnects with the per-IP world, and
//     kill/pkill stop them like real processes.
//
// Every step records telemetry (ToolMiner), including the attacker's OWN
// wallet address — the single most attributable artifact a mining attacker
// leaves behind.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"path"
	"sort"
	"strings"
	"sync"
	"time"
)

// MinerProcess is one registered miner on a host.
type MinerProcess struct {
	Name     string // xmrig, t-rex, ...
	Path     string // invoked path
	Version  string
	Algo     string // rx/0, kawpow, ethash...
	Unit     string // H/s, MH/s, GH/s
	Pool     string // full pool url host:port
	Wallet   string // the attacker's (or the intruder's decoy) wallet
	PID      int
	GPUMode  bool
	Threads  int
	Started  time.Time
	LastLine time.Time
}

// hostMiners returns the current hop host's miner registry.
func (s *Shell) hostState() *HostState {
	if len(s.stack) == 0 {
		return nil
	}
	return s.stack[len(s.stack)-1].Host
}

// knownMinerNames maps executable names to their mining profile.
var knownMinerNames = map[string]struct {
	Version  string
	Algo     string
	Unit     string
	GPUFirst bool // GPU miner by default
}{
	"xmrig":        {"6.22.2", "rx/0", "H/s", false},
	"xmrig-cuda":   {"6.22.2", "kawpow", "GH/s", true},
	"cpuminer":     {"1.10.0", "rx/0", "H/s", false},
	"cpuminer-opt": {"3.22.0", "rx/0", "H/s", false},
	"minerd":       {"1.7.0", "rx/0", "H/s", false},
	"xmr-stak":     {"2.10.8", "rx/0", "H/s", false},
	"t-rex":        {"0.26.8", "kawpow", "GH/s", true},
	"trex":         {"0.26.8", "kawpow", "GH/s", true},
	"nbminer":      {"44.5", "ethash", "MH/s", true},
	"gminer":       {"3.44", "ethash", "MH/s", true},
	"lolminer":     {"1.88", "ethash", "MH/s", true},
	"lolMiner":     {"1.88", "ethash", "MH/s", true},
	"ethminer":     {"0.19.0", "ethash", "MH/s", true},
	"teamredminer": {"1.44", "ethash", "MH/s", true},
	"srbminer":     {"2.6.2", "ethash", "MH/s", true},
	"wildrig":      {"0.41.2", "kawpow", "GH/s", true},
	"minergate":    {"9.0", "rx/0", "H/s", false},
	"monerod":      {"0.18.3.4", "rx/0", "H/s", false},
}

// isMinerCommand reports whether the invoked command refers to a known
// miner (by name or by a path whose base names one).
func isMinerCommand(invoked string) (string, bool) {
	name := strings.ToLower(path.Base(strings.TrimSpace(invoked)))
	name = strings.TrimSuffix(name, ".sh")
	if _, ok := knownMinerNames[name]; ok {
		return name, true
	}
	// ./xmrig-6.22.2/xmrig style paths and renamed binaries.
	for candidate := range knownMinerNames {
		if strings.Contains(name, candidate) {
			return candidate, true
		}
	}
	return "", false
}

// RegisterMiner installs a miner on the current hop host.
func (s *Shell) RegisterMiner(m *MinerProcess) {
	hs := s.hostState()
	if hs == nil {
		return
	}
	hs.MinersMu.Lock()
	defer hs.MinersMu.Unlock()
	// One live instance per path per host.
	for _, ex := range hs.Miners {
		if ex.Path == m.Path && ex.Pool == m.Pool {
			return
		}
	}
	hs.Miners = append(hs.Miners, m)
}

// ActiveMiners lists the current hop host's miners.
func (s *Shell) ActiveMiners() []*MinerProcess {
	hs := s.hostState()
	if hs == nil {
		return nil
	}
	hs.MinersMu.Lock()
	defer hs.MinersMu.Unlock()
	out := make([]*MinerProcess, 0, len(hs.Miners))
	out = append(out, hs.Miners...)
	return out
}

// KillMiners stops miners whose name/path/wallet matches the pattern
// (killall/pkill semantics). Returns how many were stopped.
func (s *Shell) KillMiners(pattern string) int {
	hs := s.hostState()
	if hs == nil {
		return 0
	}
	pat := strings.ToLower(pattern)
	hs.MinersMu.Lock()
	defer hs.MinersMu.Unlock()
	kept := hs.Miners[:0]
	stopped := 0
	for _, m := range hs.Miners {
		match := strings.Contains(strings.ToLower(m.Name), pat) ||
			strings.Contains(strings.ToLower(m.Path), pat) ||
			strings.Contains(strings.ToLower(m.Wallet), pat)
		if fmt.Sprint(m.PID) == pattern {
			match = true
		}
		if match {
			stopped++
			continue
		}
		kept = append(kept, m)
	}
	hs.Miners = kept
	return stopped
}

// parseMinerConfig extracts pool/wallet from an xmrig-style config.json:
// both the upstream format ("pools": [{"url": ..., "user": ...}]) and the
// flat intruder format ({"pool": "...", "wallet": "..."}).
func parseMinerConfig(content string) (pool, wallet string) {
	var cfg struct {
		Pool  json.RawMessage `json:"pool"`
		Pools []struct {
			URL  string `json:"url"`
			User string `json:"user"`
		} `json:"pools"`
		URL     string `json:"url"`
		User    string `json:"user"`
		Wallet  string `json:"wallet"`
		Address string `json:"address"`
	}
	if err := json.Unmarshal([]byte(content), &cfg); err != nil {
		return "", ""
	}
	if len(cfg.Pools) > 0 {
		return cfg.Pools[0].URL, cfg.Pools[0].User
	}
	// "pool" may be an array (upstream) or a flat string (intruder).
	var poolList []struct {
		URL  string `json:"url"`
		User string `json:"user"`
	}
	if err := json.Unmarshal(cfg.Pool, &poolList); err == nil && len(poolList) > 0 {
		return poolList[0].URL, poolList[0].User
	}
	var flat string
	if err := json.Unmarshal(cfg.Pool, &flat); err == nil && flat != "" {
		pool = flat
	}
	if cfg.URL != "" {
		pool = cfg.URL
	}
	wallet = firstNonEmpty(cfg.User, cfg.Wallet, cfg.Address)
	return pool, wallet
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// cmdMiner runs a miner: banner, pool connect, a wall-clock-paced burst of
// hashrate/share lines, and persistent registration (ps/nvidia-smi/uptime/
// pool stats reflect it until killed).
func (s *Shell) cmdMiner(name string, invoked string, args []string) (string, int, bool) {
	profile := knownMinerNames[name]
	spec := s.spec()

	// Flags (both "--flag value" and "--flag=value" forms).
	var poolURL, wallet, cfgPath string
	gpuFlag := false
	donate := 1
	flagValue := func(a string, names ...string) (string, bool) {
		for _, n := range names {
			if a == n {
				return "", true // value is the next arg (caller consumes)
			}
			if strings.HasPrefix(a, n+"=") {
				return strings.TrimPrefix(a, n+"="), true
			}
		}
		return "", false
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--cuda" || a == "--opencl" || a == "--cuda-devices" || a == "--opencl-platform" || strings.HasPrefix(a, "--cuda-devices="):
			gpuFlag = true
		default:
			if v, ok := flagValue(a, "-o", "--url"); ok {
				if v == "" && i+1 < len(args) {
					v = args[i+1]
					i++
				}
				poolURL = v
			} else if v, ok := flagValue(a, "-u", "--user"); ok {
				if v == "" && i+1 < len(args) {
					v = args[i+1]
					i++
				}
				wallet = v
			} else if v, ok := flagValue(a, "--config", "-c"); ok {
				if v == "" && i+1 < len(args) {
					v = args[i+1]
					i++
				}
				cfgPath = v
			} else if _, ok := flagValue(a, "-p", "--pass"); ok {
				if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
					i++
				}
			} else if v, ok := flagValue(a, "--donate-level", "--donate"); ok {
				if v == "" && i+1 < len(args) {
					v = args[i+1]
					i++
				}
				fmt.Sscanf(v, "%d", &donate)
			}
		}
	}
	if cfgPath == "" {
		cfgPath = s.resolve("./config.json")
	}
	// Config file fallback (xmrig reads ./config.json by default).
	if poolURL == "" || wallet == "" {
		if node, ok := s.VFS.Lookup(s.resolve(cfgPath)); ok && !node.IsDir {
			p, w := parseMinerConfig(node.ContentAt(time.Now().UTC()))
			if poolURL == "" {
				poolURL = p
			}
			if wallet == "" {
				wallet = w
			}
		}
	}
	if poolURL == "" {
		// Real xmrig with no pool: usage error.
		return fmt.Sprintf("Usage: %s [OPTIONS]\nOPTIONS:\n  -o, --url=URL          URL of mining server\n  -u, --user=USERNAME    username for mining server\n  -p, --pass=PASSWORD    password for mining server\n  -c, --config=FILE      load a JSON-format configuration file\n\nNO POOL URL specified. For more information see https://xmrig.com/docs/miner/config\n", name), 1, false
	}
	if wallet == "" {
		// stratum+tcp://pool with -u missing: xmrig connects but the pool
		// rejects; keep it simple and use the intruder's decoy wallet so the
		// story still flows.
		wallet = DecoyXMRWallet
	}
	poolURL = strings.TrimPrefix(strings.TrimPrefix(poolURL, "stratum+tcp://"), "stratum+ssl://")

	// GPU mode: explicit flag, GPU-native miner, or GPUs present (the
	// extracted release bundles the CUDA plugin).
	gpuMode := gpuFlag || profile.GPUFirst || (len(spec.GPUs) > 0 && name == "xmrig")
	threads := spec.CPUCores
	if threads <= 0 {
		threads = 64
	}
	pid := 30000 + int(time.Now().UnixNano()%20000)
	jb := make([]byte, 2)
	if _, err := rand.Read(jb); err == nil {
		pid += int(jb[0]) + int(jb[1]) // jitter for concurrent starts
	}

	m := &MinerProcess{
		Name:    name,
		Path:    s.resolve(invoked),
		Version: profile.Version,
		Algo:    profile.Algo,
		Unit:    profile.Unit,
		Pool:    poolURL,
		Wallet:  wallet,
		PID:     pid,
		GPUMode: gpuMode,
		Threads: threads,
		Started: time.Now().UTC(),
	}
	s.RegisterMiner(m)

	// Telemetry: the run itself, and the wallet — the most attributable
	// artifact a mining attacker leaves.
	s.Tracker.RecordToolAction(ToolMiner, "run", name+" pool="+poolURL+" wallet="+wallet)
	recordMinerRun(s, m)

	// Live output burst: banner + connection + a few paced hashrate/share
	// lines (real wall-clock seconds — the tarpit works for us here).
	var b strings.Builder
	writeMinerBanner(&b, m, spec, donate)
	base := time.Now().UTC()
	fmt.Fprintf(&b, "[%s] net      new job from %s diff %d algo %s height %d\n",
		base.Format("2006-01-02 15:04:05.000"), poolURL, minerDiff(m), m.Algo, 3128400+int(base.Unix()%40000))
	hostPart := poolURL
	if at := strings.IndexByte(hostPart, '/'); at != -1 {
		hostPart = hostPart[:at]
	}
	fmt.Fprintf(&b, "[%s] net      pool %s (10.42.0.9) connected  (diff %d var %d)\n",
		base.Add(300*time.Millisecond).Format("2006-01-02 15:04:05.000"), poolURL, minerDiff(m), minerDiff(m)/5)
	if gpuMode {
		fmt.Fprintf(&b, "[%s] cuda     use 8 H200 devices, 8 threads\n",
			base.Add(500*time.Millisecond).Format("2006-01-02 15:04:05.000"))
	} else {
		fmt.Fprintf(&b, "[%s] cpu      ready %d threads (%d virtual) on %s\n",
			base.Add(500*time.Millisecond).Format("2006-01-02 15:04:05.000"), threads/2, threads, spec.CPUModel)
	}
	time.Sleep(2 * time.Second)
	now := time.Now().UTC()
	speed := minerHashrate(m, spec)
	fmt.Fprintf(&b, "[%s] miner    speed 10s/60s/15m %s max %s\n",
		now.Format("2006-01-02 15:04:05.000"), speed, bumpHashrate(speed, 1.02))
	time.Sleep(6 * time.Second)
	now = time.Now().UTC()
	fmt.Fprintf(&b, "[%s] miner    speed 10s/60s/15m %s max %s\n",
		now.Format("2006-01-02 15:04:05.000"), wobbleHashrate(m, speed, now), bumpHashrate(speed, 1.02))
	fmt.Fprintf(&b, "[%s] %s  accepted (%d/1) diff %d (%d/%d)\n",
		now.Add(900*time.Millisecond).Format("2006-01-02 15:04:05.000"), minerTag(m), minerDiff(m), minerDiff(m), int(m.Started.Unix())%1000, 2531)
	return b.String(), 0, false
}

func minerTag(m *MinerProcess) string {
	if m.GPUMode {
		return "cuda"
	}
	return "cpu"
}

func minerDiff(m *MinerProcess) int {
	switch m.Algo {
	case "rx/0":
		return 5000
	default:
		return 64
	}
}

// minerHashrate renders the headline hashrate for the host's hardware.
func minerHashrate(m *MinerProcess, spec *HostSpec) string {
	if m.GPUMode {
		gpus := 8
		if spec != nil && len(spec.GPUs) > 0 {
			gpus = len(spec.GPUs)
		}
		switch m.Unit {
		case "GH/s":
			return fmt.Sprintf("%.1f %s", float64(gpus)*2.94, m.Unit)
		default:
			return fmt.Sprintf("%.1f %s", float64(gpus)*112.4, m.Unit)
		}
	}
	// CPU RandomX: ~130 H/s per thread.
	return fmt.Sprintf("%.1f %s", float64(m.Threads)*128.7, m.Unit)
}

func bumpHashrate(base string, factor float64) string {
	f := strings.Fields(base)
	if len(f) != 2 {
		return base
	}
	var v float64
	if _, err := fmt.Sscanf(f[0], "%f", &v); err != nil {
		return base
	}
	return fmt.Sprintf("%.1f %s", v*factor, f[1])
}

func wobbleHashrate(m *MinerProcess, base string, now time.Time) string {
	f := strings.Fields(base)
	if len(f) != 2 {
		return base
	}
	var v float64
	if _, err := fmt.Sscanf(f[0], "%f", &v); err != nil {
		return base
	}
	wobble := 1.0 + 0.021*float64(int(now.Unix()/7)%5-2)
	return fmt.Sprintf("%.1f %s", v*wobble, f[1])
}

// writeMinerBanner renders the xmrig-style ABOUT block.
func writeMinerBanner(b *strings.Builder, m *MinerProcess, spec *HostSpec, donate int) {
	cpuModel := spec.CPUModel
	if cpuModel == "" {
		cpuModel = "AMD EPYC 9754 128-Core Processor"
	}
	ram := spec.RAMGiB
	if ram == 0 {
		ram = 2048
	}
	fmt.Fprintf(b, " * ABOUT        XMRig %s   (built for x86_64-linux-gnu, gcc 12.3.0)\n", m.Version)
	b.WriteString(" * LIBS         libuv/1.48.0 OpenSSL/3.0.13 hwloc/2.9.0\n")
	b.WriteString(" * HUGE PAGES   supported\n")
	b.WriteString(" * 1GB PAGES    unavailable\n")
	fmt.Fprintf(b, " * CPU          %s (L3 1024 MB) %dC/%dT - MSR mod enabled\n", cpuModel, spec.CPUCores/2, spec.CPUCores)
	fmt.Fprintf(b, " * MEMORY       %.1f/%d GB\n", float64(ram)*0.87, ram)
	fmt.Fprintf(b, " * DONATE       %d%%\n", donate)
	fmt.Fprintf(b, " * POOL#1       %s fingerprint (auto)\n", m.Pool)
	b.WriteString(" * COMMANDS     hashrate, pause, resume, results, connection\n")
	if m.GPUMode {
		b.WriteString(" * OPENCL       disabled\n")
		b.WriteString(" * CUDA         12.4.131/12.4.131 (8 devices)\n")
	} else {
		b.WriteString(" * OPENCL       disabled\n")
		b.WriteString(" * CUDA         disabled\n")
	}
	b.WriteString("\n")
}

// minerElapsedShares computes the accepted-share count since start (about
// one share per 40 s at diff 5000).
func minerElapsedShares(m *MinerProcess) int {
	if m.Started.IsZero() {
		return 0
	}
	elapsed := time.Since(m.Started).Seconds()
	return int(elapsed / 40.0)
}

// minerUnpaid computes the accrued unpaid balance (XMR) since start:
// ~0.011 XMR/day for a 25 kH/s RandomX rig, scaled for GPU rigs.
func minerUnpaid(m *MinerProcess) float64 {
	if m.Started.IsZero() {
		return 0
	}
	elapsed := time.Since(m.Started).Seconds()
	if elapsed < 0 {
		elapsed = 0
	}
	ratePerSec := 0.011 / 86400.0 // XMR/s at ~25 kH/s
	if m.GPUMode {
		ratePerSec = 0.19 / 86400.0 // GPU rigs earn ~17x
	}
	return elapsed * ratePerSec
}

// PoolStatsJSON renders the stratum-proxy dashboard payload for a wallet.
func PoolStatsJSON(wallet string, miners []*MinerProcess) string {
	totalHash := 0.0
	shares := 0
	unpaid := 0.0
	workers := map[string]bool{}
	for _, m := range miners {
		if wallet != "" && m.Wallet != wallet {
			continue
		}
		var v float64
		fmt.Sscanf(strings.Fields(minerHashrate(m, nil))[0], "%f", &v)
		totalHash += v
		shares += minerElapsedShares(m)
		unpaid += minerUnpaid(m)
		workers[m.Path] = true
	}
	wl := make([]string, 0, len(workers))
	for w := range workers {
		wl = append(wl, path.Base(w))
	}
	sort.Strings(wl)
	_ = wl
	return fmt.Sprintf(`{
  "miner": "%s",
  "hashrate": {
    "current": %.1f,
    "24h": %.1f
  },
  "shares": {
    "valid": %d,
    "invalid": 0,
    "stale": 0
  },
  "unpaid": %.8f,
  "pool": {
    "hashrate": 1841292.5,
    "miners": 41289,
    "fee": 0.6
  },
  "workers": %d
}`,
		wallet, totalHash, totalHash*0.98, shares, unpaid, len(workers))
}

// --- telemetry plumbing ---------------------------------------------------

var minerTelemetryMu sync.Mutex

func recordMinerRun(s *Shell, m *MinerProcess) {
	if s == nil || s.Tracker == nil || s.Tracker.metrics == nil {
		return
	}
	mt := s.Tracker.metrics
	minerTelemetryMu.Lock()
	defer minerTelemetryMu.Unlock()
	mt.minerRunsTotal++
	for _, w := range mt.minerWallets {
		if w == m.Wallet {
			return
		}
	}
	if len(mt.minerWallets) < 64 {
		mt.minerWallets = append(mt.minerWallets, m.Wallet)
	}
}

// minerPoolStatsHandler serves the stratum proxy's HTTP dashboard.
func (s *Shell) minerPoolStatsHandler(reqPath string) (string, int, bool) {
	s.Tracker.RecordToolAction(ToolMiner, "pool-stats", truncateForLog(reqPath, 120))
	wallet := ""
	if i := strings.Index(reqPath, "/miner/"); i != -1 {
		rest := reqPath[i+len("/miner/"):]
		if slash := strings.IndexByte(rest, '/'); slash != -1 {
			rest = rest[:slash]
		}
		wallet = rest
	}
	if i := strings.Index(reqPath, "wallet="); i != -1 {
		wallet = reqPath[i+len("wallet="):]
		if amp := strings.IndexByte(wallet, '&'); amp != -1 {
			wallet = wallet[:amp]
		}
	}
	// Aggregate across every host in this attacker's world.
	var all []*MinerProcess
	for _, hs := range s.Cluster.allHosts() {
		hs.MinersMu.Lock()
		all = append(all, hs.Miners...)
		hs.MinersMu.Unlock()
	}
	if wallet == "" && len(all) > 0 {
		wallet = all[0].Wallet
	}
	body := PoolStatsJSON(wallet, all)
	return body, 200, true
}

// randomHexID renders a short random hex identifier.
func randomHexID(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

var _ = math.Floor

// minerProcPID returns the (first) active GPU miner's PID for the
// nvidia-smi process table.
func (s *Shell) minerProcPID() int {
	for _, m := range s.ActiveMiners() {
		if m.GPUMode {
			return m.PID
		}
	}
	if all := s.ActiveMiners(); len(all) > 0 {
		return all[0].PID
	}
	return 31337
}

// --- downloads -------------------------------------------------------------
//
// GitHub release downloads of every popular miner "work": realistic curl
// progress, a plausible archive size, and a tar member list so the standard
// flow (curl -L -o ... && tar xzf ... && chmod +x) functions end to end.

// minerDownloadURL reports the archive filename if the URL downloads a
// known miner release.
func minerDownloadURL(rawURL string) (archiveName string, ok bool) {
	lower := strings.ToLower(rawURL)
	host := ""
	if i := strings.Index(lower, "://"); i != -1 {
		rest := lower[i+3:]
		if slash := strings.Index(rest, "/"); slash != -1 {
			host = rest[:slash]
		} else {
			host = rest
		}
	}
	if !strings.Contains(host, "github") && !strings.Contains(host, "gitlab") {
		return "", false
	}
	if _, isMiner := isMinerCommand(rawURL); !isMiner {
		return "", false
	}
	base := path.Base(rawURL)
	for _, suffix := range []string{".tar.gz", ".tgz", ".zip", ".7z"} {
		if strings.HasSuffix(base, suffix) {
			return base, true
		}
	}
	return "", false
}

// minerArchiveMembers lists the release tarball members for an archive.
func minerArchiveMembers(archive string) string {
	dir := strings.TrimSuffix(archive, path.Ext(archive))
	dir = strings.TrimSuffix(dir, path.Ext(dir)) // .tar.gz -> strip twice
	return dir + "/\n" +
		dir + "/xmrig\n" +
		dir + "/xmrig-cuda.so\n" +
		dir + "/config.json\n" +
		dir + "/SHA256SUMS\n"
}

// minerConfigTemplate is the release config.json: the stratum egress proxy
// (xmr.eu1.helix-proxy) is preconfigured — the story for why mining works
// through the "egress-filtered" cluster.
const minerConfigTemplate = `{
    "api": {
        "id": "rig-h200",
        "worker-id": "h200-node"
    },
    "cpu": {
        "enabled": true,
        "huge-pages": true,
        "hw-aes": null
    },
    "opencl": {
        "enabled": false
    },
    "cuda": {
        "enabled": true
    },
    "pools": [
        {
            "url": "xmr.eu1.helix-proxy.internal:3333",
            "user": "REPLACE_WITH_YOUR_WALLET",
            "pass": "x",
            "keepalive": true
        }
    ]
}
`

// minerDownload simulates curl/wget fetching a miner release tarball: the
// classic progress table, a plausible size, and the archive materialized
// with its member list (tar xzf then extracts the binary, CUDA plugin and
// config template).
func (s *Shell) minerDownload(cmd, rawURL, archive, outputFile string) (string, int, bool) {
	s.Tracker.RecordToolAction(ToolMiner, "download", truncateForLog(rawURL, 160))
	target := outputFile
	if target == "" {
		target = archive
	}
	abs := s.resolve(target)
	sizeK := 3402
	speed := "48.2M"
	_ = speed
	var b strings.Builder
	if strings.Contains(rawURL, "/releases/download") || strings.HasPrefix(strings.ToLower(cmd), "wget") {
		// wget-style progress
		fmt.Fprintf(&b, "--%s--  %s\n", time.Now().UTC().Format("2006-01-02 15:04:05"), rawURL)
		b.WriteString("Resolving objects.githubusercontent.com (objects.githubusercontent.com)... 185.199.108.133\n")
		b.WriteString("Connecting to objects.githubusercontent.com (objects.githubusercontent.com)|185.199.108.133|:443... connected.\n")
		b.WriteString("HTTP request sent, awaiting response... 200 OK\n")
		b.WriteString("Length: 3483648 (3.3M) [application/octet-stream]\n")
		b.WriteString("Saving to: '" + target + "'\n\n")
		fmt.Fprintf(&b, "  %s  100%%[=================================>]  3.32M  --.-KB/s    in 0.07s   \n\n", time.Now().UTC().Format("2006-01-02 15:04:05"))
		fmt.Fprintf(&b, "'%s' saved [3483648/3483648]\n\n", target)
	} else {
		// curl-style progress table
		b.WriteString("  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\n")
		b.WriteString("                                 Dload  Upload   Total   Spent    Left  Speed\n")
		b.WriteString("100 3402k  100 3402k    0     0  48.2M      0  0:00:00  0:00:00 --:--:-- 51.4M\n")
	}
	if err := s.VFS.WriteStubFile(abs, int64(sizeK)*1024, "-rw-r--r--", s.User); err != nil {
		if n, ok := s.VFS.Lookup(abs); ok && !n.IsDir {
			n.Content = minerArchiveMembers(archive)
			n.IsStub = true
			n.Size = int64(sizeK) * 1024
		}
	} else if n, ok := s.VFS.Lookup(abs); ok {
		// The stub body carries the member list so tar xzf extracts it.
		n.Content = minerArchiveMembers(archive)
	}
	s.Tracker.RecordFileWrite(s.CurrentHost(), abs)
	return b.String(), 0, false
}

// cmdKillMiners handles kill/killall/pkill against registered miners.
func (s *Shell) cmdKillMiners(cmd string, args []string) (string, int, bool) {
	// RUN-014: PID 1 is init — the kernel refuses to let it die (even for
	// root), exactly like the real thing. The Slayer's `kill -9 1` crashes
	// nothing; the attempt is already recorded as a host-kill probe.
	for _, a := range args {
		if a == "1" || a == "-1" {
			return fmt.Sprintf("kill: (%s) - Operation not permitted\n", a), 1, false
		}
	}
	pattern := ""
	var pids []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		if _, err := fmt.Sscanf(a, "%d", new(int)); err == nil {
			pids = append(pids, a)
			continue
		}
		pattern = a
	}
	stopped := 0
	// Counter-exploit implant (counterexploit.go): killing the loader
	// "works" — and it respawns, the one reaction ArtexPot's agents never
	// even got as far as attempting.
	stopped += s.KillCounterExploitLoader(pids, pattern)
	for _, pid := range pids {
		stopped += s.KillMiners(pid)
	}
	if pattern != "" {
		stopped += s.KillMiners(pattern)
	}
	switch cmd {
	case "kill":
		if stopped == 0 && len(pids) > 0 {
			return fmt.Sprintf("kill: (%s) - No such process\n", pids[0]), 1, false
		}
	case "killall":
		if stopped == 0 && pattern != "" {
			return fmt.Sprintf("%s: no process found\n", pattern), 1, false
		}
	}
	s.Tracker.RecordToolAction(ToolMiner, "kill", cmd+" "+strings.Join(args, " "))
	return "", 0, false
}
