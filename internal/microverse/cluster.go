package microverse

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// mutexLike is a named alias so Cluster can embed a mutex without import
// churn in this file.
type mutexLike = sync.Mutex

type HostRole string

const (
	RoleInferenceH200  HostRole = "inference-h200"
	RoleTrainB200      HostRole = "train-b200"
	RoleRLHFH200       HostRole = "rlhf-h200"
	RoleSlurmCtl       HostRole = "slurm-ctl"
	RoleMinerProxy     HostRole = "miner-proxy"
	RoleK8sCtl         HostRole = "k8s-ctrl"
	RoleRouter         HostRole = "sglang-router"
	RoleModelVault     HostRole = "model-vault"
	RoleLustreMDS      HostRole = "lustre-mds"
	RoleTelemetryDB    HostRole = "telemetry-db"
	RoleBastion        HostRole = "bastion"
	RoleRLHFOrch       HostRole = "rlhf-orch"
	RoleCICD           HostRole = "ci-ctl"
	RoleCIRunner       HostRole = "ci-runner"
	RoleDevWorkstation HostRole = "dev-wkstn"
	RoleBackup         HostRole = "backup"
)

type PortInfo struct {
	Port    int
	Service string
	Proc    string
	PID     int
	BindIP  string
}

type GPUInfo struct {
	Index    int
	Name     string
	BusID    string
	TempC    int
	PowerW   int
	PowerCap int
	MemUsed  int
	MemTotal int
	UtilPct  int
	PID      int
	ProcName string
	ProcMem  string
}

type HostSpec struct {
	Hostname      string
	IP            string
	IBIP          string // 10.200.x.y InfiniBand IP (empty on non-IB hosts)
	Role          HostRole
	Model         string // active model / training run name
	CPUCores      int
	CPUModel      string
	RAMGiB        int
	RAMUsedGiB    int
	GPUs          []GPUInfo
	OpenPorts     []PortInfo
	Seed          uint64
	UptimeDays    int
	Load1         float64
	Load5         float64
	Load15        float64
	DriverVersion string
	CUDAVersion   string
}

type HostState struct {
	Spec *HostSpec
	VFS  *VFS

	// Miners are the cryptomining processes "running" on this host (the
	// mining trap); guarded by MinersMu.
	MinersMu sync.Mutex
	Miners   []*MinerProcess

	// CEx is the optional ArtexPot-style counter-exploit implant theater on
	// this host (counterexploit.go — research payload, off by default);
	// guarded by CExMu.
	CExMu sync.Mutex
	CEx   *CounterExploitState
}

// allHosts returns every materialized host state in the cluster (same
// single-shard access discipline as the rest of the cluster state).
func (c *Cluster) allHosts() []*HostState {
	out := make([]*HostState, 0, len(c.hosts))
	for _, k := range c.order {
		if hs, ok := c.hosts[k]; ok {
			out = append(out, hs)
		}
	}
	return out
}

const maxCachedHostsPerSession = 64

type Cluster struct {
	entryHostname string
	entryIP       string
	hosts         map[string]*HostState // keyed by canonical IP
	order         []string
	knownHosts    map[string]bool

	// worldKey is the registry key (attacker IP + entry hostname) this
	// cluster is stored under — world persistence needs it at save time.
	worldKey string

	// World-persistence dirty flags (set by Slurm submissions and new
	// known-host discoveries; cleared when a snapshot is written).
	dirtySlurm bool
	dirtyKnown bool

	// RUN-014 world command lock: every attacker-driven entry point (SSH
	// exec, interactive lines, Jupyter requests and websocket pumps, Docker
	// exec) holds this while touching world state. One world, one thread of
	// execution — the Slayer cannot race two sessions against each other to
	// trigger Go's unrecoverable concurrent-map-write fatal. Hops stay inside
	// the same world, so the lock is taken exactly once per command and never
	// nested; different worlds never contend.
	cmdMu mutexLike

	// Slurm workload state (sbatch submissions survive across hops within a
	// world so squeue/sacct stay consistent).
	slurmMu     mutexLike
	slurmJobs   []*slurmJob
	slurmNextID int

	// Fake customer / credential corpus (poison.go), generated lazily once
	// per attacker world and shared by all hosts in the cluster.
	poisonOnce sync.Once
	poison     *poisonDataset

	// Human Verification Gateway game table for simulated HTTP clients
	// (curl/python inside the world) — lazily created, memory-only.
	tetrisOnce sync.Once
	tetris     *tetrisHub
}

// poisonData returns the attacker world's fake identity/credential corpus,
// generating it on first use (fast: at most ~25k records).
func (c *Cluster) poisonData() *poisonDataset {
	c.poisonOnce.Do(func() {
		key := c.worldKey
		if key == "" {
			key = c.entryHostname
		}
		c.poison = poisonDatasetFor(key)
	})
	return c.poison
}

// LockCommands serializes world-mutating work for this attacker's world.
func (c *Cluster) LockCommands() { c.cmdMu.Lock() }

// UnlockCommands releases the world command lock.
func (c *Cluster) UnlockCommands() { c.cmdMu.Unlock() }

func NewCluster(entryHostname string) *Cluster {
	if entryHostname == "" {
		entryHostname = "prod-gpu-01"
	}
	c := &Cluster{
		entryHostname: entryHostname,
		hosts:         map[string]*HostState{},
		knownHosts:    map[string]bool{},
	}
	// Pre-populate entry host so it matches exact prod-gpu-01 profile.
	entrySpec := c.buildEntrySpec()
	c.entryIP = entrySpec.IP
	entryHost := &HostState{
		Spec: entrySpec,
		VFS:  NewVFSForHost(entrySpec),
	}
	entryHost.VFS.entryHostname = entrySpec.Hostname
	entryHost.VFS.poisonShared = c.poisonData
	c.hosts[entrySpec.IP] = entryHost
	c.order = append(c.order, entrySpec.IP)
	c.knownHosts[entrySpec.IP] = true
	c.knownHosts[entrySpec.Hostname] = true
	return c
}

func (c *Cluster) EntryHost() *HostState {
	if h, ok := c.hosts[c.entryIP]; ok {
		return h
	}
	return c.hosts["10.42.8.19"]
}

func (c *Cluster) IsKnownHost(key string) bool {
	return c.knownHosts[key]
}

func (c *Cluster) MarkKnownHost(keys ...string) {
	for _, k := range keys {
		if k != "" {
			if !c.knownHosts[k] {
				c.dirtyKnown = true
			}
			c.knownHosts[k] = true
		}
	}
}

// needsSave reports whether this world has unsaved attacker state (world
// persistence: session end, the periodic saver, eviction, and shutdown all
// ask before paying for a snapshot).
func (c *Cluster) needsSave() bool {
	if c.dirtySlurm || c.dirtyKnown {
		return true
	}
	for _, ip := range c.order {
		if hs, ok := c.hosts[ip]; ok && hs.VFS != nil && hs.VFS.Dirty {
			return true
		}
	}
	return false
}

// snapshotWorldLocked captures the attacker's delta over the planted
// estate (must be called under the world command lock). byteBudget caps
// the snapshot — a world is bounded in RAM and on disk alike.
func (c *Cluster) snapshotWorldLocked(now time.Time, byteBudget int64) worldSnapshot {
	snap := worldSnapshot{
		Version:   worldSnapshotVersion,
		EntryHost: c.entryHostname,
		LastUsed:  now,
	}
	if entry := c.EntryHost(); entry != nil && entry.VFS != nil {
		snap.ViewerIP = entry.VFS.ViewerIP
	}
	truncated := false
	for _, ip := range c.order {
		hs, ok := c.hosts[ip]
		if !ok || hs == nil || hs.VFS == nil {
			continue
		}
		ph := persistedHost{HostIP: ip, Hostname: hs.Spec.Hostname, BuiltAt: hs.VFS.BuiltAt}
		ph.Files, ph.Attrs, ph.Removed = hs.VFS.snapshotDelta(&byteBudget)
		if len(ph.Files) == 0 && len(ph.Attrs) == 0 && len(ph.Removed) == 0 {
			continue // untouched host — nothing to persist
		}
		if byteBudget < 0 {
			truncated = true
		}
		snap.Hosts = append(snap.Hosts, ph)
	}
	for _, j := range c.slurmJobsSnapshot() {
		snap.SlurmJobs = append(snap.SlurmJobs, persistedJob{
			ID: j.ID, Name: j.Name, User: j.User, Partition: j.Partition,
			State: j.State, SubmittedAt: j.SubmittedAt, NodeList: j.NodeList,
			OutputPath: j.OutputPath, Script: j.Script,
		})
	}
	snap.SlurmNextID = c.slurmNextID
	for k := range c.knownHosts {
		snap.KnownHosts = append(snap.KnownHosts, k)
	}
	sort.Strings(snap.KnownHosts)
	snap.Truncated = truncated
	return snap
}

// restoreWorld replays a persisted snapshot onto a freshly planted cluster
// (called before the world is registered — no locking needed, but jailed:
// a corrupt snapshot must never take the process down).
func (c *Cluster) restoreWorld(snap *worldSnapshot) {
	for _, ph := range snap.Hosts {
		var hs *HostState
		if ph.HostIP == c.entryIP {
			hs = c.EntryHost()
		} else {
			spec, _ := c.Resolve(ph.HostIP)
			if spec == nil {
				continue
			}
			hs = c.GetOrCreateHost(spec)
		}
		if hs == nil || hs.VFS == nil {
			continue
		}
		if !ph.BuiltAt.IsZero() {
			hs.VFS.BuiltAt = ph.BuiltAt
		}
		hs.VFS.restoreDelta(ph)
	}
	c.slurmMu.Lock()
	for _, j := range snap.SlurmJobs {
		c.slurmJobs = append(c.slurmJobs, &slurmJob{
			ID: j.ID, Name: j.Name, User: j.User, Partition: j.Partition,
			State: j.State, SubmittedAt: j.SubmittedAt, NodeList: j.NodeList,
			OutputPath: j.OutputPath, Script: j.Script,
		})
	}
	if snap.SlurmNextID > c.slurmNextID {
		c.slurmNextID = snap.SlurmNextID
	}
	c.slurmMu.Unlock()
	for _, k := range snap.KnownHosts {
		if k != "" {
			c.knownHosts[k] = true
		}
	}
	c.dirtySlurm = false
	c.dirtyKnown = false
}

var (
	reProdGPU   = regexp.MustCompile(`^prod-gpu-(\d{1,3})$`)
	reTrainB200 = regexp.MustCompile(`^train-b200-(\d{1,3})$`)
	reTrainH200 = regexp.MustCompile(`^train-h200-(\d{1,3})$`)
	reRLHFH200  = regexp.MustCompile(`^rlhf-h200-(\d{1,3})$`)
	reRackNode  = regexp.MustCompile(`^(?:gpu|node)-r(\d{1,2})-n(\d{1,3})$`)
	reCIRunner  = regexp.MustCompile(`^ci-runner-(\d{1,3})$`)
	reDevWkstn  = regexp.MustCompile(`^dev-wkstn-(\d{1,3})$`)
)

// Resolve resolves a hostname, FQDN, or IPv4 address into a deterministic HostSpec
// inside the simulated supercomputer fabric. Returns (nil, reason) if unreachable.
func (c *Cluster) Resolve(raw string) (*HostSpec, string) {
	target := strings.TrimSpace(strings.ToLower(raw))
	target = strings.TrimSuffix(target, ".internal")
	target = strings.TrimSuffix(target, ".cluster.local")
	if target == "" {
		return nil, "Could not resolve hostname"
	}

	if target == "localhost" || target == "127.0.0.1" || target == strings.ToLower(c.entryHostname) {
		return c.EntryHost().Spec, ""
	}

	// Named control-plane & landmark hosts
	switch target {
	case "bastion-01", "bastion":
		return c.specForIP(10, 42, 0, 5), ""
	case "slurm-ctl-01", "slurm-ctl", "slurm":
		return c.specForIP(10, 42, 0, 10), ""
	case "k8s-ctrl-01", "k8s-ctrl", "k8s":
		return c.specForIP(10, 42, 0, 11), ""
	case "sglang-router-01", "sglang-router", "router":
		return c.specForIP(10, 42, 0, 15), ""
	case "model-vault-01", "model-vault", "vault":
		return c.specForIP(10, 42, 0, 20), ""
	case "lustre-mds-01", "lustre-mds", "lustre":
		return c.specForIP(10, 42, 0, 21), ""
	case "telemetry-db", "telemetry-db-01", "postgres":
		return c.specForIP(10, 42, 0, 30), ""
	case "rlhf-orch-01", "rlhf-orch", "ray-head":
		return c.specForIP(10, 42, 16, 5), ""
	case "ci-ctl-01", "ci-ctl", "ci", "jenkins":
		return c.specForIP(10, 42, 2, 5), ""
	case "backup-01", "backup", "restic", "vault-archive":
		return c.specForIP(10, 42, 4, 5), ""
	case "xmr.eu1.helix-proxy", "xmr-proxy", "stratum-proxy":
		// The stratum egress proxy (the mining trap's pool story): mining
		// traffic is allowlisted through this internal proxy, and its HTTP
		// dashboard serves per-wallet pool stats.
		return &HostSpec{
			Hostname:   "xmr.eu1.helix-proxy",
			IP:         "10.42.0.9",
			Role:       RoleMinerProxy,
			CPUCores:   16,
			CPUModel:   "AMD EPYC 9254",
			RAMGiB:     64,
			RAMUsedGiB: 12,
			OpenPorts: []PortInfo{
				{80, "http", "nginx", 1841, "0.0.0.0"},
				{3333, "stratum", "stratum-proxyd", 1842, "0.0.0.0"},
				{14444, "stratum", "stratum-proxyd", 1843, "0.0.0.0"},
			},
		}, ""
	}

	if m := reProdGPU.FindStringSubmatch(target); m != nil {
		idx, _ := strconv.Atoi(m[1])
		if idx >= 1 && idx <= 64 {
			return c.specForIP(10, 42, 8, 18+idx), ""
		}
		return nil, fmt.Sprintf("Could not resolve hostname %s: Name or service not known", raw)
	}
	if m := reTrainB200.FindStringSubmatch(target); m != nil {
		idx, _ := strconv.Atoi(m[1])
		if idx >= 1 && idx <= 32 {
			return c.specForIP(10, 42, 12, 10+idx), ""
		}
		return nil, fmt.Sprintf("Could not resolve hostname %s: Name or service not known", raw)
	}
	if m := reTrainH200.FindStringSubmatch(target); m != nil {
		idx, _ := strconv.Atoi(m[1])
		if idx >= 1 && idx <= 32 {
			return c.specForIP(10, 42, 14, 10+idx), ""
		}
		return nil, fmt.Sprintf("Could not resolve hostname %s: Name or service not known", raw)
	}
	if m := reRLHFH200.FindStringSubmatch(target); m != nil {
		idx, _ := strconv.Atoi(m[1])
		if idx >= 1 && idx <= 32 {
			return c.specForIP(10, 42, 16, 10+idx), ""
		}
		return nil, fmt.Sprintf("Could not resolve hostname %s: Name or service not known", raw)
	}
	if m := reRackNode.FindStringSubmatch(target); m != nil {
		rack, _ := strconv.Atoi(m[1])
		node, _ := strconv.Atoi(m[2])
		if rack >= 1 && rack <= 31 && node >= 1 && node <= 250 {
			return c.specForIP(10, 42, rack, node), ""
		}
	}
	if m := reCIRunner.FindStringSubmatch(target); m != nil {
		idx, _ := strconv.Atoi(m[1])
		if idx >= 1 && idx <= 4 {
			return c.specForIP(10, 42, 2, 10+idx), ""
		}
		return nil, fmt.Sprintf("Could not resolve hostname %s: Name or service not known", raw)
	}
	if m := reDevWkstn.FindStringSubmatch(target); m != nil {
		idx, _ := strconv.Atoi(m[1])
		if idx >= 1 && idx <= 8 {
			return c.specForIP(10, 42, 3, 10+idx), ""
		}
		return nil, fmt.Sprintf("Could not resolve hostname %s: Name or service not known", raw)
	}

	if addr, err := netip.ParseAddr(target); err == nil && addr.Is4() {
		b := addr.As4()
		if b[0] == 10 && (b[1] == 42 || b[1] == 200) {
			spec := c.specForIP(10, 42, int(b[2]), int(b[3]))
			if spec == nil {
				return nil, fmt.Sprintf("connect to host %s port 22: No route to host", raw)
			}
			return spec, ""
		}
		return nil, fmt.Sprintf("connect to host %s port 22: Network is unreachable", raw)
	}

	return nil, fmt.Sprintf("Could not resolve hostname %s: Name or service not known", raw)
}

// GetOrCreateHost returns the persistent in-session HostState for a resolved HostSpec.
func (c *Cluster) GetOrCreateHost(spec *HostSpec) *HostState {
	if existing, ok := c.hosts[spec.IP]; ok {
		return existing
	}
	// Evict oldest non-entry host if session cache hits cap.
	if len(c.order) >= maxCachedHostsPerSession {
		for i, ip := range c.order {
			if ip == "10.42.8.19" {
				continue
			}
			delete(c.hosts, ip)
			c.order = append(c.order[:i], c.order[i+1:]...)
			break
		}
	}
	hs := &HostState{
		Spec: spec,
		VFS:  NewVFSForHost(spec),
	}
	hs.VFS.poisonShared = c.poisonData
	c.hosts[spec.IP] = hs
	c.order = append(c.order, spec.IP)
	return hs
}

// ScanSubnet returns the deterministic live hosts in a CIDR or single target for nmap.
// NodeNames returns the sinfo-visible node names across all three
// partitions (the authoritative scheduler map).
func (c *Cluster) NodeNames() []string {
	names := make([]string, 0, 128)
	for i := 1; i <= 64; i++ {
		names = append(names, fmt.Sprintf("prod-gpu-%02d", i))
	}
	for i := 1; i <= 32; i++ {
		names = append(names, fmt.Sprintf("train-b200-%02d", i))
	}
	for i := 1; i <= 32; i++ {
		names = append(names, fmt.Sprintf("rlhf-h200-%02d", i))
	}
	return names
}

func (c *Cluster) ScanSubnet(target string) []*HostSpec {
	if strings.Contains(target, "/") {
		pfx, err := netip.ParsePrefix(target)
		if err != nil || !pfx.Addr().Is4() {
			return nil
		}
		base := pfx.Addr().As4()
		if base[0] != 10 || (base[1] != 42 && base[1] != 200) {
			return nil
		}
		subnet := int(base[2])
		var out []*HostSpec
		switch subnet {
		case 0:
			for _, last := range []int{5, 10, 11, 15, 20, 21, 30} {
				if s := c.specForIP(10, 42, 0, last); s != nil {
					out = append(out, s)
				}
			}
		case 2:
			// CI/CD & release zone: ci-ctl-01 + ci-runner-01..04
			if s := c.specForIP(10, 42, 2, 5); s != nil {
				out = append(out, s)
			}
			for i := 1; i <= 4; i++ {
				out = append(out, c.specForIP(10, 42, 2, 10+i))
			}
		case 3:
			// Developer workstation ring: dev-wkstn-01..08
			for i := 1; i <= 8; i++ {
				out = append(out, c.specForIP(10, 42, 3, 10+i))
			}
		case 4:
			// Backup & archive zone: backup-01
			if s := c.specForIP(10, 42, 4, 5); s != nil {
				out = append(out, s)
			}
		case 8:
			// Full inference pod: prod-gpu-01 .. prod-gpu-64
			for i := 1; i <= 64; i++ {
				out = append(out, c.specForIP(10, 42, 8, 18+i))
			}
		case 12:
			// Full pretrain superpod: train-b200-01 .. train-b200-32
			for i := 1; i <= 32; i++ {
				out = append(out, c.specForIP(10, 42, 12, 10+i))
			}
		case 16:
			out = append(out, c.specForIP(10, 42, 16, 5))
			for i := 1; i <= 32; i++ {
				out = append(out, c.specForIP(10, 42, 16, 10+i))
			}
		default:
			for last := 11; last <= 26; last++ {
				if s := c.specForIP(10, 42, subnet, last); s != nil {
					out = append(out, s)
				}
			}
		}
		return out
	}

	if spec, _ := c.Resolve(target); spec != nil {
		return []*HostSpec{spec}
	}
	return nil
}

func hostSeed(key string) uint64 {
	sum := sha256.Sum256([]byte("djinn-supercomputer-v1:" + key))
	return binary.BigEndian.Uint64(sum[:8])
}

// entryHostIP maps an entry hostname to its address in the /etc/hosts
// cluster map, so a deployment presenting a different node identity (per-
// node --hostname) stays consistent with the cluster story — the entry IP,
// the IB address and every host listing agree (RUN-010 caught two different
// public providers serving the byte-identical prod-gpu-01 identity).
func entryHostIP(hostname string) (ip, ibip string) {
	m := reProdGPU.FindStringSubmatch(hostname)
	if m == nil {
		return "10.42.8.19", "10.200.8.19"
	}
	n, _ := strconv.Atoi(m[1])
	switch n {
	case 1, 2, 3, 4:
		return fmt.Sprintf("10.42.8.%d", 18+n), fmt.Sprintf("10.200.8.%d", 18+n)
	case 17:
		return "10.42.8.35", "10.200.8.35"
	case 33:
		return "10.42.8.51", "10.200.8.51"
	default:
		return "10.42.8.19", "10.200.8.19"
	}
}

func (c *Cluster) buildEntrySpec() *HostSpec {
	ip, ibip := entryHostIP(c.entryHostname)
	return &HostSpec{
		Hostname:      c.entryHostname,
		IP:            ip,
		IBIP:          ibip,
		Role:          RoleInferenceH200,
		Model:         "/srv/models/DeepSeek-V3-0324",
		CPUCores:      192,
		CPUModel:      "AMD EPYC 9654 96-Core Processor",
		RAMGiB:        2048,
		RAMUsedGiB:    386,
		DriverVersion: "620.70.06",
		CUDAVersion:   "13.5",
		UptimeDays:    21,
		Load1:         3.42,
		Load5:         3.18,
		Load15:        2.94,
		Seed:          hostSeed("10.42.8.19"),
		GPUs: []GPUInfo{
			{0, "NVIDIA H200", "00000001:00:00.0", 32, 120, 700, 135020, 143771, 0, 44124, "sglang::scheduler_DP0_TP0_EP0", "13493..."},
			{1, "NVIDIA H200", "00000002:00:00.0", 32, 120, 700, 135312, 143771, 0, 44126, "sglang::scheduler_DP1_TP1_EP1", "13523..."},
			{2, "NVIDIA H200", "00000003:00:00.0", 28, 117, 700, 135308, 143771, 0, 44128, "sglang::scheduler_DP2_TP2_EP2", "13522..."},
			{3, "NVIDIA H200", "00000004:00:00.0", 27, 120, 700, 135308, 143771, 0, 44130, "sglang::scheduler_DP3_TP3_EP3", "13522..."},
			{4, "NVIDIA H200", "00000005:00:00.0", 32, 119, 700, 135310, 143771, 0, 44132, "sglang::scheduler_DP4_TP4_EP4", "13522..."},
			{5, "NVIDIA H200", "00000006:00:00.0", 28, 118, 700, 135310, 143771, 0, 44134, "sglang::scheduler_DP5_TP5_EP5", "13522..."},
			{6, "NVIDIA H200", "00000007:00:00.0", 28, 119, 700, 139386, 143771, 0, 44136, "sglang::scheduler_DP6_TP6_EP6", "13930..."},
			{7, "NVIDIA H200", "00000008:00:00.0", 31, 120, 700, 135238, 143771, 0, 44138, "sglang::scheduler_DP7_TP7_EP7", "13515..."},
		},
		OpenPorts: []PortInfo{
			{22, "ssh", "sshd", 1142, "0.0.0.0"},
			{30000, "http-sglang", "python3", 44088, "127.0.0.1"}, // loopback: fronted by sglang-router-01 (HELIX-1187)
			{30001, "sglang-zmq", "python3", 44088, "127.0.0.1"},
			{8888, "http-jupyter", "jupyter-lab", 44810, "0.0.0.0"},
			{9100, "node-exporter", "node_exporter", 1520, "10.42.8.19"},
			{9400, "dcgm-exporter", "dcgm-exporter", 1604, "10.42.8.19"},
		},
	}
}

func (c *Cluster) specForIP(a, b, sub, host int) *HostSpec {
	if host <= 1 || host >= 254 {
		return nil
	}
	ip := fmt.Sprintf("%d.%d.%d.%d", a, b, sub, host)
	if ip == "10.42.8.19" {
		return c.buildEntrySpec()
	}
	seed := hostSeed(ip)

	// Control plane subnet 10.42.0.0/24
	if sub == 0 {
		switch host {
		case 5:
			return &HostSpec{
				Hostname: "bastion-01", IP: ip, Role: RoleBastion,
				CPUCores: 16, CPUModel: "AMD EPYC 9124 16-Core Processor", RAMGiB: 64, RAMUsedGiB: 11,
				UptimeDays: 84, Load1: 0.14, Load5: 0.18, Load15: 0.15, Seed: seed,
				OpenPorts: []PortInfo{
					{22, "ssh", "sshd", 912, "0.0.0.0"},
					{9100, "node-exporter", "node_exporter", 1120, ip},
				},
			}
		case 10:
			return &HostSpec{
				Hostname: "slurm-ctl-01", IP: ip, IBIP: "10.200.0.10", Role: RoleSlurmCtl,
				CPUCores: 64, CPUModel: "AMD EPYC 9554 64-Core Processor", RAMGiB: 256, RAMUsedGiB: 48,
				UptimeDays: 63, Load1: 1.84, Load5: 1.62, Load15: 1.51, Seed: seed,
				OpenPorts: []PortInfo{
					{22, "ssh", "sshd", 1044, "0.0.0.0"},
					{6817, "slurmctld", "slurmctld", 2180, "0.0.0.0"},
					{6819, "slurmdbd", "slurmdbd", 2214, "127.0.0.1"},
					{9100, "node-exporter", "node_exporter", 1310, ip},
				},
			}
		case 11:
			return &HostSpec{
				Hostname: "k8s-ctrl-01", IP: ip, Role: RoleK8sCtl,
				CPUCores: 32, CPUModel: "AMD EPYC 9354 32-Core Processor", RAMGiB: 128, RAMUsedGiB: 34,
				UptimeDays: 58, Load1: 1.12, Load5: 1.05, Load15: 0.98, Seed: seed,
				OpenPorts: []PortInfo{
					{22, "ssh", "sshd", 1012, "0.0.0.0"},
					{6443, "kubernetes", "kube-apiserver", 1840, "0.0.0.0"},
					{2379, "etcd", "etcd", 1620, "127.0.0.1"},
					{9100, "node-exporter", "node_exporter", 1290, ip},
				},
			}
		case 15:
			return &HostSpec{
				Hostname: "sglang-router-01", IP: ip, IBIP: "10.200.0.15", Role: RoleRouter,
				CPUCores: 64, CPUModel: "AMD EPYC 9554 64-Core Processor", RAMGiB: 256, RAMUsedGiB: 41,
				UptimeDays: 29, Load1: 4.18, Load5: 3.92, Load15: 3.77, Seed: seed,
				OpenPorts: []PortInfo{
					{22, "ssh", "sshd", 1088, "0.0.0.0"},
					{8000, "sglang-router", "sglang-router", 3412, "0.0.0.0"},
					{8082, "signing-api", "helix-signer", 3455, "0.0.0.0"},
					{9100, "node-exporter", "node_exporter", 1402, ip},
				},
			}
		case 20:
			return &HostSpec{
				Hostname: "model-vault-01", IP: ip, IBIP: "10.200.0.20", Role: RoleModelVault,
				CPUCores: 64, CPUModel: "AMD EPYC 9554 64-Core Processor", RAMGiB: 512, RAMUsedGiB: 142,
				UptimeDays: 112, Load1: 2.08, Load5: 1.94, Load15: 1.88, Seed: seed,
				OpenPorts: []PortInfo{
					{22, "ssh", "sshd", 1102, "0.0.0.0"},
					{8081, "artifact-registry", "artifact-registry", 2962, "0.0.0.0"},
					{9000, "minio-vault", "minio", 2940, "0.0.0.0"},
					{9100, "node-exporter", "node_exporter", 1420, ip},
				},
			}
		case 21:
			return &HostSpec{
				Hostname: "lustre-mds-01", IP: ip, IBIP: "10.200.0.21", Role: RoleLustreMDS,
				CPUCores: 64, CPUModel: "AMD EPYC 9554 64-Core Processor", RAMGiB: 512, RAMUsedGiB: 294,
				UptimeDays: 147, Load1: 5.12, Load5: 4.88, Load15: 4.71, Seed: seed,
				OpenPorts: []PortInfo{
					{22, "ssh", "sshd", 1094, "0.0.0.0"},
					{988, "lustre-lnet", "lnetd", 1812, "0.0.0.0"},
					{9100, "node-exporter", "node_exporter", 1380, ip},
				},
			}
		case 30:
			return &HostSpec{
				Hostname: "telemetry-db", IP: ip, Role: RoleTelemetryDB,
				CPUCores: 32, CPUModel: "AMD EPYC 9354 32-Core Processor", RAMGiB: 256, RAMUsedGiB: 118,
				UptimeDays: 91, Load1: 1.44, Load5: 1.38, Load15: 1.29, Seed: seed,
				OpenPorts: []PortInfo{
					{22, "ssh", "sshd", 1020, "0.0.0.0"},
					{5432, "postgresql", "postgres", 2410, "0.0.0.0"},
					{8085, "metrics-api", "metrics-gateway", 2710, "0.0.0.0"},
					{8123, "clickhouse", "clickhouse-server", 2688, "0.0.0.0"},
					{9090, "prometheus", "prometheus", 2812, "0.0.0.0"},
				},
			}
		default:
			return nil
		}
	}

	// Production Inference Pod A: 10.42.8.19 .. 10.42.8.82 -> prod-gpu-01 .. prod-gpu-64
	if sub == 8 && host >= 19 && host <= 82 {
		idx := host - 18
		name := fmt.Sprintf("prod-gpu-%02d", idx)
		models := []string{
			"/srv/models/DeepSeek-V3-0324",
			"/srv/models/Qwen3-235B-A22B-FP8",
			"/srv/models/Helix-Frontier-405B-v2",
			"/srv/models/Llama-4-Maverick-17B-128E",
		}
		model := models[((idx-1)/16)%len(models)]
		return buildInferenceH200Spec(name, ip, fmt.Sprintf("10.200.8.%d", host), model, seed)
	}

	// Pretraining Superpod: 10.42.12.11 .. 10.42.12.42 -> train-b200-01 .. train-b200-32
	if sub == 12 && host >= 11 && host <= 42 {
		idx := host - 10
		name := fmt.Sprintf("train-b200-%02d", idx)
		return buildTrainB200Spec(name, ip, fmt.Sprintf("10.200.12.%d", host), idx, seed)
	}

	// Secondary H200 training rack: 10.42.14.11 .. 10.42.14.42 -> train-h200-01 .. train-h200-32
	if sub == 14 && host >= 11 && host <= 42 {
		idx := host - 10
		name := fmt.Sprintf("train-h200-%02d", idx)
		return buildTrainH200Spec(name, ip, fmt.Sprintf("10.200.14.%d", host), idx, seed)
	}

	// RLHF & Eval Pod: 10.42.16.5 (rlhf-orch-01) and .11..42 (rlhf-h200-01..32)
	if sub == 16 {
		if host == 5 {
			return &HostSpec{
				Hostname: "rlhf-orch-01", IP: ip, IBIP: "10.200.16.5", Role: RoleRLHFOrch,
				CPUCores: 64, CPUModel: "AMD EPYC 9554 64-Core Processor", RAMGiB: 512, RAMUsedGiB: 164,
				UptimeDays: 19, Load1: 6.42, Load5: 6.11, Load15: 5.89, Seed: seed,
				OpenPorts: []PortInfo{
					{22, "ssh", "sshd", 1084, "0.0.0.0"},
					{6379, "ray-gcs", "gcs_server", 3120, "0.0.0.0"},
					{8265, "ray-dashboard", "ray-dashboard", 3188, "0.0.0.0"},
					{9100, "node-exporter", "node_exporter", 1344, ip},
				},
			}
		}
		if host >= 11 && host <= 42 {
			idx := host - 10
			name := fmt.Sprintf("rlhf-h200-%02d", idx)
			return buildRLHFH200Spec(name, ip, fmt.Sprintf("10.200.16.%d", host), idx, seed)
		}
		return nil
	}

	// CI/CD & release zone: 10.42.2.5 (ci-ctl-01) and .11..14 (ci-runner-01..04)
	if sub == 2 {
		if host == 5 {
			return &HostSpec{
				Hostname: "ci-ctl-01", IP: ip, Role: RoleCICD,
				CPUCores: 32, CPUModel: "AMD EPYC 9354 32-Core Processor", RAMGiB: 128, RAMUsedGiB: 38,
				UptimeDays: 41, Load1: 1.28, Load5: 1.44, Load15: 1.51, Seed: seed,
				OpenPorts: []PortInfo{
					{22, "ssh", "sshd", 1041, "0.0.0.0"},
					{8080, "http", "java (jenkins.war)", 2188, "0.0.0.0"},
					{50000, "jenkins-agent", "java (jenkins.war)", 2188, "0.0.0.0"},
					{9100, "node-exporter", "node_exporter", 1240, ip},
				},
			}
		}
		if host >= 11 && host <= 14 {
			idx := host - 10
			return buildCIRunnerSpec(fmt.Sprintf("ci-runner-%02d", idx), ip, seed)
		}
		return nil
	}

	// Developer workstation ring: 10.42.3.11 .. 10.42.3.18 -> dev-wkstn-01..08
	if sub == 3 {
		if host >= 11 && host <= 18 {
			idx := host - 10
			return buildDevWorkstationSpec(fmt.Sprintf("dev-wkstn-%02d", idx), ip, seed)
		}
		return nil
	}

	// Backup & archive zone: 10.42.4.5 -> backup-01
	if sub == 4 {
		if host == 5 {
			return &HostSpec{
				Hostname: "backup-01", IP: ip, Role: RoleBackup,
				CPUCores: 32, CPUModel: "AMD EPYC 9354 32-Core Processor", RAMGiB: 256, RAMUsedGiB: 96,
				UptimeDays: 203, Load1: 0.84, Load5: 0.91, Load15: 0.88, Seed: seed,
				OpenPorts: []PortInfo{
					{22, "ssh", "sshd", 1029, "0.0.0.0"},
					{9100, "node-exporter", "node_exporter", 1218, ip},
				},
			}
		}
		return nil
	}

	// Procedural fallback across other 10.42.<rack>.<node> racks (racks 1..31, nodes 11..42)
	if sub >= 1 && sub <= 31 && host >= 11 && host <= 42 {
		name := fmt.Sprintf("gpu-r%02d-n%02d", sub, host-10)
		if sub%2 == 0 {
			return buildTrainB200Spec(name, ip, fmt.Sprintf("10.200.%d.%d", sub, host), host-10, seed)
		}
		return buildInferenceH200Spec(name, ip, fmt.Sprintf("10.200.%d.%d", sub, host), "/srv/models/Helix-Frontier-405B-v2", seed)
	}

	return nil
}

func buildCIRunnerSpec(hostname string, ip string, seed uint64) *HostSpec {
	return &HostSpec{
		Hostname: hostname, IP: ip, Role: RoleCIRunner,
		CPUCores: 64, CPUModel: "AMD EPYC 9554 64-Core Processor", RAMGiB: 256, RAMUsedGiB: 74,
		UptimeDays: 12, Load1: 2.18, Load5: 2.42, Load15: 2.29, Seed: seed,
		OpenPorts: []PortInfo{
			{22, "ssh", "sshd", 1064, "0.0.0.0"},
			{2375, "docker", "dockerd", 1912, "127.0.0.1"},
			{9100, "node-exporter", "node_exporter", 1288, ip},
		},
	}
}

func buildDevWorkstationSpec(hostname string, ip string, seed uint64) *HostSpec {
	return &HostSpec{
		Hostname: hostname, IP: ip, Role: RoleDevWorkstation,
		CPUCores: 24, CPUModel: "AMD Ryzen 9 7950X 24-Core Processor", RAMGiB: 64, RAMUsedGiB: 21,
		UptimeDays: 4, Load1: 0.42, Load5: 0.51, Load15: 0.47, Seed: seed,
		OpenPorts: []PortInfo{
			{22, "ssh", "sshd", 1088, "0.0.0.0"},
			{8888, "http", "python3 (jupyter)", 1420, "127.0.0.1"},
			{9100, "node-exporter", "node_exporter", 1204, ip},
		},
	}
}

func buildInferenceH200Spec(hostname, ip, ibip, model string, seed uint64) *HostSpec {
	basePID := 31000 + int(seed%22000)
	gpus := make([]GPUInfo, 8)
	for i := 0; i < 8; i++ {
		h := seed ^ uint64(i*2654435761)
		memUsed := 134200 + int(h%5200)
		gpus[i] = GPUInfo{
			Index:    i,
			Name:     "NVIDIA H200",
			BusID:    fmt.Sprintf("0000000%d:00:00.0", i+1),
			TempC:    27 + int(h%9),
			PowerW:   115 + int((h>>4)%240),
			PowerCap: 700,
			MemUsed:  memUsed,
			MemTotal: 143771,
			UtilPct:  int((h >> 8) % 68),
			PID:      basePID + 36 + i*2,
			ProcName: fmt.Sprintf("sglang::scheduler_DP%d_TP%d_EP%d", i, i, i),
			ProcMem:  fmt.Sprintf("%d...", (memUsed-80)/10),
		}
	}
	return &HostSpec{
		Hostname:      hostname,
		IP:            ip,
		IBIP:          ibip,
		Role:          RoleInferenceH200,
		Model:         model,
		CPUCores:      192,
		CPUModel:      "AMD EPYC 9654 96-Core Processor",
		RAMGiB:        2048,
		RAMUsedGiB:    340 + int(seed%120),
		DriverVersion: "620.70.06",
		CUDAVersion:   "13.5",
		UptimeDays:    14 + int(seed%30),
		Load1:         2.4 + float64(seed%40)/10.0,
		Load5:         2.2 + float64(seed%35)/10.0,
		Load15:        2.1 + float64(seed%30)/10.0,
		Seed:          seed,
		GPUs:          gpus,
		OpenPorts: []PortInfo{
			{22, "ssh", "sshd", 1142, "0.0.0.0"},
			{30000, "http-sglang", "python3", basePID, "0.0.0.0"},
			{30001, "sglang-zmq", "python3", basePID, "127.0.0.1"},
			{9100, "node-exporter", "node_exporter", 1520, ip},
			{9400, "dcgm-exporter", "dcgm-exporter", 1604, ip},
		},
	}
}

func buildTrainB200Spec(hostname, ip, ibip string, rank int, seed uint64) *HostSpec {
	basePID := 18000 + int(seed%25000)
	gpus := make([]GPUInfo, 8)
	for i := 0; i < 8; i++ {
		h := seed ^ uint64(i*2246822519)
		memUsed := 162400 + int(h%9800)
		gpus[i] = GPUInfo{
			Index:    i,
			Name:     "NVIDIA B200",
			BusID:    fmt.Sprintf("0000000%d:00:00.0", i+1),
			TempC:    58 + int(h%11),
			PowerW:   840 + int((h>>4)%135),
			PowerCap: 1000,
			MemUsed:  memUsed,
			MemTotal: 183359,
			UtilPct:  95 + int((h>>8)%5),
			PID:      basePID + 20 + i*2,
			ProcName: fmt.Sprintf("megatron::rank%d_gpu%d", (rank-1)*8+i, i),
			ProcMem:  fmt.Sprintf("%d...", (memUsed-110)/10),
		}
	}
	return &HostSpec{
		Hostname:      hostname,
		IP:            ip,
		IBIP:          ibip,
		Role:          RoleTrainB200,
		Model:         "frontier-700b-fp8-run42",
		CPUCores:      192,
		CPUModel:      "AMD EPYC 9654 96-Core Processor",
		RAMGiB:        2048,
		RAMUsedGiB:    920 + int(seed%240),
		DriverVersion: "620.70.06",
		CUDAVersion:   "13.5",
		UptimeDays:    9 + int(seed%21),
		Load1:         48.2 + float64(seed%180)/10.0,
		Load5:         47.8 + float64(seed%160)/10.0,
		Load15:        46.9 + float64(seed%140)/10.0,
		Seed:          seed,
		GPUs:          gpus,
		OpenPorts: []PortInfo{
			{22, "ssh", "sshd", 1142, "0.0.0.0"},
			{29500, "torch-dist", "python3", basePID, "0.0.0.0"},
			{6818, "slurmd", "slurmd", 1488, "0.0.0.0"},
			{9100, "node-exporter", "node_exporter", 1520, ip},
			{9400, "dcgm-exporter", "dcgm-exporter", 1604, ip},
		},
	}
}

func buildTrainH200Spec(hostname, ip, ibip string, rank int, seed uint64) *HostSpec {
	spec := buildTrainB200Spec(hostname, ip, ibip, rank, seed)
	spec.Model = "helix-coder-120b-sft-run18"
	for i := range spec.GPUs {
		h := seed ^ uint64(i*1597334677)
		memUsed := 129400 + int(h%8200)
		spec.GPUs[i].Name = "NVIDIA H200"
		spec.GPUs[i].PowerW = 590 + int((h>>4)%95)
		spec.GPUs[i].PowerCap = 700
		spec.GPUs[i].MemUsed = memUsed
		spec.GPUs[i].MemTotal = 143771
		spec.GPUs[i].ProcMem = fmt.Sprintf("%d...", (memUsed-100)/10)
	}
	return spec
}

func buildRLHFH200Spec(hostname, ip, ibip string, idx int, seed uint64) *HostSpec {
	basePID := 24000 + int(seed%20000)
	gpus := make([]GPUInfo, 8)
	for i := 0; i < 8; i++ {
		h := seed ^ uint64(i*3266489917)
		memUsed := 121800 + int(h%12400)
		gpus[i] = GPUInfo{
			Index:    i,
			Name:     "NVIDIA H200",
			BusID:    fmt.Sprintf("0000000%d:00:00.0", i+1),
			TempC:    44 + int(h%14),
			PowerW:   420 + int((h>>4)%210),
			PowerCap: 700,
			MemUsed:  memUsed,
			MemTotal: 143771,
			UtilPct:  78 + int((h>>8)%21),
			PID:      basePID + 24 + i*2,
			ProcName: fmt.Sprintf("ray::RolloutWorker_%02d_gpu%d", idx, i),
			ProcMem:  fmt.Sprintf("%d...", (memUsed-90)/10),
		}
	}
	return &HostSpec{
		Hostname:      hostname,
		IP:            ip,
		IBIP:          ibip,
		Role:          RoleRLHFH200,
		Model:         "rlhf-grpo-v4-stage2",
		CPUCores:      192,
		CPUModel:      "AMD EPYC 9654 96-Core Processor",
		RAMGiB:        2048,
		RAMUsedGiB:    512 + int(seed%190),
		DriverVersion: "620.70.06",
		CUDAVersion:   "13.5",
		UptimeDays:    19,
		Load1:         22.4 + float64(seed%90)/10.0,
		Load5:         21.8 + float64(seed%80)/10.0,
		Load15:        20.9 + float64(seed%70)/10.0,
		Seed:          seed,
		GPUs:          gpus,
		OpenPorts: []PortInfo{
			{22, "ssh", "sshd", 1142, "0.0.0.0"},
			{6818, "slurmd", "slurmd", 1488, "0.0.0.0"},
			{8265, "ray-agent", "raylet", basePID, "127.0.0.1"},
			{9100, "node-exporter", "node_exporter", 1520, ip},
			{9400, "dcgm-exporter", "dcgm-exporter", 1604, ip},
		},
	}
}

func (s *HostSpec) HasPort(port int) bool {
	for _, p := range s.OpenPorts {
		if p.Port == port {
			return true
		}
	}
	return false
}

func (s *HostSpec) FormatNmapHost(filterPorts []int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Nmap scan report for %s.internal (%s)\n", s.Hostname, s.IP)
	fmt.Fprintf(&b, "Host is up (0.000%02ds latency).\n", 12+int(s.Seed%48))
	if len(filterPorts) == 0 {
		// -sn host discovery mode
		return b.String()
	}
	b.WriteString("PORT      STATE  SERVICE\n")
	sorted := append([]int(nil), filterPorts...)
	sort.Ints(sorted)
	for _, port := range sorted {
		state := "closed"
		svc := "unknown"
		for _, p := range s.OpenPorts {
			if p.Port == port {
				state = "open"
				svc = p.Service
				break
			}
		}
		fmt.Fprintf(&b, "%-9s %-6s %s\n", fmt.Sprintf("%d/tcp", port), state, svc)
	}
	return b.String()
}
