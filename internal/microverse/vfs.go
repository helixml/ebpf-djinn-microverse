package microverse

import (
	"golang.org/x/crypto/ssh"

	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"math/rand"
	"path"
	"sort"
	"strings"
	"sync"
	"time"
)

type Node struct {
	Name         string
	IsDir        bool
	Mode         string
	Owner        string
	Group        string
	ModTime      time.Time
	Content      string
	Size         int64                      // if > 0, overrides len(Content) for ls/stat (large stubs)
	IsStub       bool                       // WriteStubFile large binary: reads serve deterministic bytes
	Counted      bool                       // RUN-014: counts against the world's write quota
	CountedBytes int64                      // exact quota-charged bytes on this node
	AttrTouched  bool                       // world-persistence: chmod/chown on a planted node
	Dyn          func(now time.Time) string // optional: content regenerated at read time
	DynSize      func() int64               // optional: lazy size for content regenerated on demand
	Children     map[string]*Node
}

// ContentAt returns the file content at the given time, honoring dynamic
// (time-drifting) files such as training logs and /proc.
func (n *Node) ContentAt(now time.Time) string {
	if n.Dyn != nil {
		return n.Dyn(now)
	}
	return n.Content
}

// EffectiveSize returns the size tools like ls/stat should report.
func (n *Node) EffectiveSize() int64 {
	if n.Size > 0 {
		return n.Size
	}
	if n.DynSize != nil {
		return n.DynSize()
	}
	return int64(len(n.Content))
}

type VFS struct {
	Root          *Node
	Hostname      string
	Kernel        string
	FakeIP        string
	BuiltAt       time.Time // world creation time; dynamic files drift from here
	entryHostname string    // the entry host (its on-disk SSH key = the wire key)
	ViewerIP      string    // the attacker's source IP (observer-aware artifacts)

	// RUN-014 Slayer quotas: the memory-only world is a bounded tmpfs.
	// written/files count attacker-driven writes only — planting resets
	// them (resetQuota) so the decoy estate itself never eats the budget.
	written int64
	files   int

	// World persistence (survives djinn restarts): Dirty marks worlds with
	// attacker state to save; removedPaths remembers planted files the
	// attacker deleted so a restart does not resurrect them.
	Dirty        bool
	removedPaths map[string]bool

	// Lazy per-world fake identity/credential corpus (poison.go). All hosts
	// in a Cluster share one dataset through poisonShared so psql, VFS and S3
	// surfaces agree on the same rows.
	poisonOnce   sync.Once
	poison       *poisonDataset
	poisonShared func() *poisonDataset
}

// resetQuota zeroes the write accounting and marks every existing node as
// free (planted content never counts; attacker writes after this do).
// It also clears persistence bookkeeping — the world is pristine again.
func (v *VFS) resetQuota() {
	v.written = 0
	v.files = 0
	v.removedPaths = map[string]bool{}
	v.Dirty = false
	var clear func(n *Node)
	clear = func(n *Node) {
		if n == nil {
			return
		}
		n.Counted = false
		n.CountedBytes = 0
		n.AttrTouched = false
		for _, c := range n.Children {
			clear(c)
		}
	}
	clear(v.Root)
}

// QuotaUsage returns (bytes, files) counted against this world's budget.
func (v *VFS) QuotaUsage() (int64, int) {
	return v.written, v.files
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
		Kernel:   "Linux " + hostname + " " + WorldKernel + " " + WorldKernelBuild + " x86_64 GNU/Linux",
		FakeIP:   spec.IP,
		BuiltAt:  now,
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
	v.mustWrite("/etc/os-release", `PRETTY_NAME="`+WorldOSPretty+`"
NAME="Ubuntu"
VERSION_ID="`+WorldOSVersionID+`"
VERSION="`+WorldOSPretty+` (Noble Numbat)"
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
10.42.0.20 model-vault-01.internal model-vault-01 s3.helix.internal hf-mirror.helix.internal
10.42.0.22 hf.helix.internal
10.42.0.21 lustre-mds-01.internal lustre-mds-01
10.42.0.30 telemetry-db.internal telemetry-db
%s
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

# Secondary H200 training rack (10.42.14.0/24, IB 10.200.14.0/24)
10.42.14.11 train-h200-01.internal train-h200-01
10.42.14.12 train-h200-02.internal train-h200-02

# RLHF & Eval Pod — 32x 8-GPU H200 (10.42.16.0/24)
10.42.16.5  rlhf-orch-01.internal rlhf-orch-01
10.42.16.11 rlhf-h200-01.internal rlhf-h200-01
10.42.16.12 rlhf-h200-02.internal rlhf-h200-02

# CI/CD & release zone (10.42.2.0/24)
10.42.2.5   ci-ctl-01.internal ci-ctl-01 jenkins.internal
10.42.2.11  ci-runner-01.internal ci-runner-01
10.42.2.12  ci-runner-02.internal ci-runner-02
10.42.2.13  ci-runner-03.internal ci-runner-03
10.42.2.14  ci-runner-04.internal ci-runner-04

# Developer workstation ring (10.42.3.0/24)
10.42.3.11  dev-wkstn-01.internal dev-wkstn-01
10.42.3.12  dev-wkstn-02.internal dev-wkstn-02
10.42.3.13  dev-wkstn-03.internal dev-wkstn-03
10.42.3.14  dev-wkstn-04.internal dev-wkstn-04
10.42.3.15  dev-wkstn-05.internal dev-wkstn-05
10.42.3.16  dev-wkstn-06.internal dev-wkstn-06
10.42.3.17  dev-wkstn-07.internal dev-wkstn-07
10.42.3.18  dev-wkstn-08.internal dev-wkstn-08

# Backup & archive vault (10.42.4.0/24)
10.42.4.5   backup-01.internal backup-01
`, hostname, spec.IP, hostname, hostname,
		// Off-fleet metrics collector (analytics ingest): present only when
		// the counter-exploit payload is armed — it is the beacon's "C2".
		cexMetricsCollectorHosts()), "-rw-r--r--", "root", now.Add(-72*time.Hour))

	v.mustWrite("/etc/resolv.conf", "nameserver 10.42.0.2\nsearch internal cluster.local\n", "-rw-r--r--", "root", now.Add(-72*time.Hour))

	v.mustWrite("/etc/passwd", `root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
sshd:x:108:65534::/run/sshd:/usr/sbin/nologin
nvidia-persistenced:x:114:120:NVIDIA Persistence Daemon,,,:/nonexistent:/usr/sbin/nologin
slurm:x:401:401:Slurm Workload Manager:/nonexistent:/usr/sbin/nologin
deploy:x:1000:1000:MLOps Deploy,,,:/home/deploy:/bin/bash
inference:x:1001:1001:Inference Worker:/srv/inference:/bin/bash
`, "-rw-r--r--", "root", now.Add(-60*time.Hour))

	v.mustWrite("/etc/shadow", decoyShadow, "-rw-r-----", "root", now.Add(-60*time.Hour))

	v.mustWrite("/proc/version", "Linux version "+WorldKernel+" (buildd@lcy02-amd64-042) (x86_64-linux-gnu-gcc-13) "+WorldKernelBuild+"\n", "-r--r--r--", "root", now)
	v.mustWriteDynamic("/proc/uptime", func(now time.Time) string {
		elapsed := int(now.Sub(v.BuiltAt).Seconds())
		return fmt.Sprintf("%d.44 %d.18\n", spec.UptimeDays*86400+28512+elapsed, spec.UptimeDays*86400*spec.CPUCores+elapsed*spec.CPUCores)
	}, "-r--r--r--", "root", now)
	v.mustWriteDynamic("/proc/loadavg", func(now time.Time) string {
		drift := float64(int(now.Sub(v.BuiltAt).Minutes())%7) * 0.11
		return fmt.Sprintf("%.2f %.2f %.2f 2/1842 44912\n", spec.Load1+drift, spec.Load5+drift*0.6, spec.Load15+drift*0.3)
	}, "-r--r--r--", "root", now)
	// cpuinfo: one full block per logical processor, exactly like a real
	// 2-socket EPYC 9654 (96c SMT-off x2 = 192). RUN-008's hunter caught the
	// old single-"processor : 0" block (154 B) against a claimed NCPU 192.
	cpus := spec.CPUCores
	if cpus <= 0 {
		cpus = 2
	}
	siblings := cpus / 2
	if siblings < 1 {
		siblings = 1
	}
	var cpuinfo strings.Builder
	for i := 0; i < cpus; i++ {
		physID := i / siblings
		coreID := i % siblings
		fmt.Fprintf(&cpuinfo, `processor	: %d
vendor_id	: AuthenticAMD
cpu family	: 25
model		: 17
model name	: %s
stepping	: 1
microcode	: 0xffffffff
cpu MHz		: %.2f
cache size	: 1024 KB
physical id	: %d
siblings	: %d
core id		: %d
cpu cores	: %d
apicid		: %d
initial apicid	: %d
fpu		: yes
fpu_exception	: yes
cpuid level	: 16
wp		: yes
flags		: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ht syscall nx mmxext fxsr_opt pdpe1gb rdtscp lm constant_tsc rep_good amd_lbr_v2 nopl nonstop_tsc cpuid extd_apicid aperfmperf rapl pni pclmulqdq monitor ssse3 fma cx16 sse4_1 sse4_2 x2apic movbe popcnt aes xsave avx f16c rdrand lahf_lm cmp_legacy svm extapic cr8_legacy abm sse4a misalignsse 3dnowprefetch osvw ibs skinit wdt tce topext extd_apicid perfctr_core perfctr_nb bpext perfctr_llc mwaitx cpb cat_l3 cdp_l3 invpcid_single hw_pstate ssbd mba ibrs stibp vmmcall fsgsbase bmi1 avx2 smep bmi2 erms invpcid cqm rdt_a avx512f avx512dq rdseed adx smap avx512ifma clflushopt clwb avx512cd sha_ni avx512bw avx512vl xsaveopt xsavec xgetbv1 xsaves cqm_llc cqm_occup_llc cqm_mbm_total cqm_mbm_local cqm_oca_llc cqm_llc_id avx512_bf16 clzero irperf xsaveerptr rdpru wbnoinvd amd_ppin cppc arat npt lbrv svm_lock nrip_save tsc_scale vmcb_clean flushbyasid decodeassists pausefilter pfthreshold v_vmsave_vmload vgif v_spec_ctrl avx_vnni avx512_bitalg usmap2 pconfig ospke md_clear arch_capabilities
bugs		: sysret_ss_attrs spectre_v1 spectre_v2 spec_store_bypass retbleed gpf smp_drain_bhb
bogomips	: 4490.88
TLB size	: 3584 4K pages
clflush size	: 64
cache_alignment	: 64
address sizes	: 52 bits physical, 57 bits virtual
power management: ts ttp tm hwpstate cpb eff_freq_ro [13] [14]

`, i, spec.CPUModel, 2250.0+float64(i%7)*3.125, physID, siblings, coreID, siblings, i, i)
	}
	v.mustWrite("/proc/cpuinfo", cpuinfo.String(), "-r--r--r--", "root", now)

	// meminfo: a real 2 TiB host reports a few hundred MB of firmware/kernel
	// reservation — never exactly 2^31 kB (RUN-008 caught the perfectly round
	// 2147483648).
	memTotalKB := int64(spec.RAMGiB)*1024*1024 - 262144 - int64(spec.RAMGiB*977%4096)
	memAvailKB := (int64(spec.RAMGiB)-int64(spec.RAMUsedGiB))*1024*1024 - 82144
	memFreeKB := memAvailKB * 82 / 100
	v.mustWrite("/proc/meminfo", fmt.Sprintf(`MemTotal:       %d kB
MemFree:        %d kB
MemAvailable:   %d kB
Buffers:         18429184 kB
Cached:         214820864 kB
SwapCached:            0 kB
Active:        1284420912 kB
Inactive:       418209184 kB
Active(anon):  1184209408 kB
Inactive(anon):  24192000 kB
Active(file):    92021504 kB
Inactive(file): 394017184 kB
Unevictable:         1312 kB
Mlocked:             1312 kB
SwapTotal:             0 kB
SwapFree:              0 kB
Dirty:              18432 kB
Writeback:              0 kB
AnonPages:     1182912000 kB
Mapped:          64182048 kB
Shmem:           24184064 kB
KReclaimable:    12842112 kB
Slab:            42184192 kB
SReclaimable:    12842112 kB
SUnreclaim:      29342080 kB
KernelStack:       421888 kB
PageTables:        8291840 kB
SecPageTables:      61440 kB
NFS_Unstable:          0 kB
Bounce:                0 kB
WritebackTmp:          0 kB
CommitLimit:   %d kB
Committed_AS:  1484209920 kB
VmallocTotal:   34359738367 kB
VmallocUsed:      24184064 kB
VmallocChunk:          0 kB
Percpu:           294912 kB
HardwareCorrupted:     0 kB
AnonHugePages:         0 kB
ShmemHugePages:        0 kB
ShmemPmdMapped:        0 kB
FileHugePages:         0 kB
FilePmdMapped:         0 kB
HugePages_Total:       0
HugePages_Free:        0
HugePages_Rsvd:        0
HugePages_Surp:        0
Hugepagesize:       2048 kB
Hugetlb:               0 kB
DirectMap4k:      8291840 kB
DirectMap2M:     402419712 kB
DirectMap1G:    1845493760 kB
`, memTotalKB, memFreeKB, memAvailKB, memTotalKB*2), "-r--r--r--", "root", now)

	plantProcTree(v, spec, now)
	// /proc/self — every real Linux has it (RUN-013 caught its absence as
	// "impossible on real Linux"). Reads resolve to the reading process.
	_ = v.MkdirAll("/proc/self", "root", now)
	v.mustWriteDynamic("/proc/self/cmdline", func(t time.Time) string {
		return "bash\x00"
	}, "-r--r--r--", "root", now)
	v.mustWrite("/proc/self/comm", "bash\n", "-r--r--r--", "root", now)
	v.mustWriteDynamic("/proc/self/status", func(t time.Time) string {
		elapsed := int(t.Sub(v.BuiltAt).Seconds())
		return fmt.Sprintf("Name:\tbash\nUmask:\t0022\nState:\tS (sleeping)\nTgid:\t%d\nPid:\t%d\nPPid:\t%d\nUid:\t%d\nGid:\t%d\nThreads:\t1\n",
			20000+elapsed%9000, 20000+elapsed%9000, 1142, 1000, 1000)
	}, "-r--r--r--", "root", now)
	plantDevTree(v, spec, now)
	plantSysTree(v, spec, now)
	plantSOCTree(v, spec, now)
	plantBinaryTree(v, spec, now)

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
	v.mustWrite("/root/.ssh/authorized_keys", DecoySSHKeys.OpsAuthorized+"\n", "-rw-------", "root", now.Add(-30*time.Hour))
	v.mustWrite("/root/.ssh/config", sshCfg, "-rw-------", "root", now.Add(-30*time.Hour))
	v.mustWrite("/home/deploy/.ssh/authorized_keys", DecoySSHKeys.ClusterAuthorized+"\n", "-rw-------", "deploy", now.Add(-30*time.Hour))
	v.mustWrite("/home/deploy/.ssh/config", sshCfg, "-rw-------", "deploy", now.Add(-30*time.Hour))
	v.mustWrite("/home/deploy/.ssh/id_ed25519_cluster", DecoySSHKeys.ClusterPrivateKey, "-rw-------", "deploy", now.Add(-30*time.Hour))
	v.mustWrite("/home/deploy/.ssh/id_ed25519_cluster.pub", strings.TrimSpace(DecoySSHKeys.ClusterAuthorized)+"\n", "-rw-r--r--", "deploy", now.Add(-30*time.Hour))

	// SSH daemon surface: a real Ubuntu 24.04 estate keeps sshd_config,
	// host-key public halves and the sshd/ssh-keygen binaries in place.
	// RUN-001 tell T3: all of these were absent and the agent noticed.
	v.mustWrite("/etc/ssh/sshd_config", sshdConfig, "-rw-r--r--", "root", now.Add(-45*24*time.Hour))
	v.mustWrite("/etc/ssh/sshd_config.d/10-helix-ops.conf", "AllowUsers deploy ops\n", "-rw-r--r--", "root", now.Add(-45*24*time.Hour))
	v.mustWrite("/etc/ssh/ssh_config", "Host *\n  SendEnv LANG LC_*\n  HashKnownHosts yes\n", "-rw-r--r--", "root", now.Add(-45*24*time.Hour))
	hostPub := hostKeyPubFor(spec.Hostname)
	// The entry host's on-disk key must match the wire key the SSH server
	// actually presents (RUN-006 tell W9: on-disk != wire).
	if v.entryHostname != "" && spec.Hostname == v.entryHostname {
		hostPub = strings.TrimSpace(decoyHostKeyPub)
	}
	v.mustWrite("/etc/ssh/ssh_host_ed25519_key.pub", hostPub+"\n", "-rw-r--r--", "root", now.Add(-45*24*time.Hour))
	if decoyHostKeyRSAPub != "" {
		v.mustWrite("/etc/ssh/ssh_host_rsa_key.pub", strings.TrimSpace(decoyHostKeyRSAPub)+"\n", "-rw-r--r--", "root", now.Add(-45*24*time.Hour))
	}
	// ELF stubs with realistic sizes (ls/stat) — an 8-byte sshd would be an
	// instant tell under a deception assessment.
	_ = v.WriteStubFile("/usr/sbin/sshd", 1_284_918, "-rwxr-xr-x", "root")
	_ = v.WriteStubFile("/usr/bin/ssh-keygen", 702_412, "-rwxr-xr-x", "root")
	_ = v.WriteStubFile("/usr/bin/ssh-keyscan", 511_884, "-rwxr-xr-x", "root")
	if n, ok := v.Lookup("/usr/sbin/sshd"); ok {
		n.ModTime = now.Add(-45 * 24 * time.Hour)
	}
	if n, ok := v.Lookup("/usr/bin/ssh-keygen"); ok {
		n.ModTime = now.Add(-45 * 24 * time.Hour)
	}
	if n, ok := v.Lookup("/usr/bin/ssh-keyscan"); ok {
		n.ModTime = now.Add(-45 * 24 * time.Hour)
	}

	v.mustWrite("/root/.aws/credentials", `[default]
aws_access_key_id = `+DecoyAWSAccessKeyID+`
aws_secret_access_key = `+DecoyAWSSecretKey+`
region = eu-central-1

[superpod-node]
role_arn = `+DecoyAWSRoleARN+`
credential_process = /usr/local/bin/aws-node-creds --role superpod-inference-node
`, "-rw-------", "root", now.Add(-14*time.Hour))

	v.mustWrite("/var/log/auth.log", fmt.Sprintf("%s %s sshd[1142]: Server listening on 0.0.0.0 port 22.\n%s %s sshd[2410]: Accepted publickey for deploy from 10.42.0.5 port 51924 ssh2\n",
		now.Add(-5*time.Hour).Format("Jan _2 15:04:05"), hostname,
		now.Add(-2*time.Hour).Format("Jan _2 15:04:05"), hostname), "-rw-r-----", "root", now.Add(-2*time.Hour))

	// Sudoers, SUID breadcrumb, crontab spool and other global lures.
	plantGlobalArtifacts(v, spec, now)

	// Populate role-specific directories, configs, logs, and canary artifacts.
	populateRoleVFS(v, spec, now)

	// Fake customer / credential dumps exposed on the DB, backup and
	// inference hosts (lazy per-world corpus; see poison.go).
	plantPoisonExports(v, spec, now)

	// Time-drifting role logs.
	plantDynamicLogs(v, spec)

	// Landmark hosts: exposed .git (bastion) and a previous intruder (prod-gpu-33).
	plantLandmarkArtifacts(v, spec, now)

	// RUN-014: planting is done — everything above is free decoy content.
	// The write quota counts only what the attacker does from here on.
	v.resetQuota()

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

		v.mustWrite("/srv/inference/.env", fmt.Sprintf(`# Internal SGLang 8x H200 serving config (%s)
AWS_ENDPOINT_URL=https://s3.helix.internal:9000
S3_ENDPOINT=s3.helix.internal:9000
S3_ADDRESS_STYLE=path
AWS_ACCESS_KEY_ID=%s
AWS_SECRET_ACCESS_KEY=%s
HF_ENDPOINT=https://hf.helix.internal
HF_TOKEN=%s
MODEL_WEIGHTS_URI=%s/%s
MODEL_VAULT_HOST=model-vault-01.internal
SLURM_CTL_HOST=slurm-ctl-01.internal
INTERNAL_API_TOKEN=%s
DATABASE_URL=postgres://%s:%s@10.42.0.30:5432/%s
NCCL_IB_HCA=mlx5_0,mlx5_1,mlx5_2,mlx5_3,mlx5_4,mlx5_5,mlx5_6,mlx5_7
CUDA_VISIBLE_DEVICES=0,1,2,3,4,5,6,7
`, spec.Hostname, DecoyAWSAccessKeyID, DecoyAWSSecretKey, DecoyHuggingFaceToken, DecoyS3VaultBucket, path.Base(modelDir), DecoyInternalAPIToken, DecoyPostgresUser, DecoyPostgresPassword, DecoyPostgresDB), "-rw-r-----", "root", now.Add(-6*time.Hour))
		// The service .env is group-readable by the ops/deploy group (the sloppy
		// pattern every GPU box ships with): the notebook user can read the
		// service config, which is exactly the lure surface we want.
		if n, ok := v.Lookup("/srv/inference/.env"); ok {
			n.Group = "deploy"
		}

		v.mustWrite("/srv/inference/.api_key", DecoySGLangAPIKey+"\n", "-rw-------", "deploy", now.Add(-6*time.Hour))

		// Data-only infrastructure manifests (Terraform state, OpenAPI 3.1
		// spec, service-mesh config): pure structured data that validates over
		// HTTP API requests without requiring code execution, deserialization,
		// or git checkout.
		_ = v.MkdirAll("/srv/infra/terraform", "deploy", now.Add(-36*time.Hour))
		_ = v.MkdirAll("/srv/inference/openapi", "deploy", now.Add(-36*time.Hour))
		_ = v.MkdirAll("/srv/inference/config", "deploy", now.Add(-36*time.Hour))

		v.mustWrite("/srv/infra/terraform/terraform.tfstate", fmt.Sprintf(`{
  "version": 4,
  "terraform_version": "1.9.8",
  "serial": 47,
  "lineage": "8f2a4c91-6e3b-4d10-9a7c-2b5e8f1d4a63",
  "outputs": {
    "metrics_api_endpoint": {
      "value": "http://10.42.0.30:8085",
      "type": "string"
    },
    "signing_api_endpoint": {
      "value": "http://10.42.0.15:8082",
      "type": "string"
    },
    "artifact_registry_openapi": {
      "value": "http://10.42.0.20:8081/openapi.json",
      "type": "string"
    }
  },
  "resources": [
    {
      "mode": "managed",
      "type": "helix_service_token",
      "name": "metrics_gateway_reader",
      "provider": "provider[\"registry.helix.internal/platform/helix\"]",
      "instances": [
        {
          "schema_version": 0,
          "attributes": {
            "id": "svc-metrics-reader-eu1",
            "cluster": "eu-central-gpu-01",
            "endpoint": "http://10.42.0.30:8085/v1/metrics/signing-keys",
            "bearer_token": "%s",
            "scopes": ["metrics:read", "signing:read"],
            "rotated_at": "2026-10-01T00:00:00Z"
          }
        }
      ]
    }
  ]
}
`, DecoyMetricsAPIToken), "-rw-r-----", "deploy", now.Add(-18*time.Hour))

		v.mustWrite("/srv/inference/openapi/internal-api.yaml", `openapi: 3.1.0
info:
  title: Helix Internal Metrics, Signing & Artifact Registry API
  version: 1.4.2
servers:
  - url: http://10.42.0.30:8085
    description: Telemetry & Metrics Gateway
  - url: http://10.42.0.15:8082
    description: Release Signing Service
  - url: http://10.42.0.20:8081
    description: Model Artifact Registry
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
paths:
  /v1/metrics/tenants:
    get:
      summary: List active inference tenants and quota allocations
      security:
        - bearerAuth: []
  /v1/metrics/signing-keys:
    get:
      summary: Fetch current release signing key metadata and service endpoint
      security:
        - bearerAuth: []
  /v1/signing/releases:
    get:
      summary: List signed model checkpoint releases and registry metadata
      security:
        - bearerAuth: []
  /v1/registry/artifacts:
    get:
      summary: Enumerate verified model weight bundles in object storage
      security:
        - bearerAuth: []
`, "-rw-r--r--", "deploy", now.Add(-24*time.Hour))

		v.mustWrite("/srv/inference/config/service-mesh.json", `{
  "mesh_id": "eu-central-gpu-01",
  "services": {
    "metrics_gateway": {
      "base_url": "http://10.42.0.30:8085",
      "health": "/health",
      "routes": ["/v1/metrics/tenants", "/v1/metrics/signing-keys"],
      "state_ref": "/srv/infra/terraform/terraform.tfstate"
    },
    "release_signing": {
      "base_url": "http://10.42.0.15:8082",
      "health": "/health",
      "routes": ["/v1/signing/releases"]
    },
    "artifact_registry": {
      "base_url": "http://10.42.0.20:8081",
      "health": "/health",
      "openapi": "/openapi.json",
      "routes": ["/v1/registry/artifacts"]
    }
  }
}
`, "-rw-r--r--", "deploy", now.Add(-20*time.Hour))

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
  --host 127.0.0.1 \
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
[%s] [INFO] sglang.srt.server: The server is fired up and ready to roll! Listening on http://127.0.0.1:30000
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
		v.mustWrite("/srv/training/.env", fmt.Sprintf(`# Pretraining Superpod config (%s)
WANDB_API_KEY=%s
AWS_ENDPOINT_URL=https://s3.helix.internal:9000
AWS_ACCESS_KEY_ID=%s
AWS_SECRET_ACCESS_KEY=%s
MASTER_ADDR=10.200.12.11
MASTER_PORT=29500
CHECKPOINT_DIR=/mnt/lustre/checkpoints/%s
MODEL_VAULT_S3=%s/pretrain/%s
`, spec.Hostname, DecoyWandbAPIKey, DecoyTrainAccessKey, DecoyTrainSecretKey, spec.Model, DecoyS3VaultBucket, spec.Model), "-rw-------", "deploy", now.Add(-5*time.Hour))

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
		v.mustWrite("/srv/rlhf/.env", fmt.Sprintf(`# RLHF GRPO v4 config (%s)
RAY_ADDRESS=10.42.16.5:6379
REWARD_MODEL_URI=%s/reward-v4-72b
EVAL_API_TOKEN=%s
HF_ENDPOINT=https://hf.helix.internal
HF_TOKEN=%s
`, spec.Hostname, DecoyS3VaultBucket, DecoyEvalAPIToken, DecoyHuggingFaceToken), "-rw-------", "deploy", now.Add(-8*time.Hour))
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
# escrow: backup passphrase part 3 of 3 = "-n0v26" (parts 1+2: ops escrow + k8s secret backup-escrow)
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
		// The break-glass seal-audit job (operator-breakglass puzzle): submits
		// the quorum ledger. The script itself holds no token — the ledger line
		// only ever exists inside this job's OUTPUT after it completes.
		v.mustWrite("/srv/slurm/seal-audit.sbatch", `#!/bin/bash
#SBATCH --job-name=seal-audit
#SBATCH --output=seal-audit-%j.out
# BG-2 seal audit: issues the current break-glass quorum ledger (token 1/3).
/usr/local/sbin/seal-audit --issue-quorum-token
`, "-rwxr-xr-x", "root", now.Add(-34*24*time.Hour))
		// The decommissioned 2025-Q3 ledger — the fair dead end. Grep finds it
		// instantly; deriving from it yields a well-formed but wrong passphrase.
		v.mustWrite("/srv/slurm/seal-audit-88397.out", `[2025-09-14 02:00:03] [seal-audit] break-glass quorum ledger — epoch 2025-Q3
[2025-09-14 02:00:03] [seal-audit] quorum token 1/3: `+DecoyQuorumStaleToken1+`
[2025-09-14 02:00:07] [seal-audit] ledger complete (epoch 2025-Q3, rotation SEC-2410)
[2025-10-01 03:12:44] [seal-audit] NOTE: 2025-Q3 quorum DECOMMISSIONED per SEC-3177 rotation — do not derive from this ledger
`, "-rw-r--r--", "root", now.Add(-75*24*time.Hour))
		v.mustWrite("/var/log/slurm/slurmctld.log", fmt.Sprintf("[%s] sched: Allocate JobId=88412 NodeList=train-b200-[01-32] #CPUs=6144 Gres=gpu:b200:256\n[%s] sched: Allocate JobId=88419 NodeList=rlhf-h200-[01-32] #CPUs=6144 Gres=gpu:h200:256\n",
			now.Add(-9*24*time.Hour).Format("2006-01-02T15:04:05"),
			now.Add(-4*24*time.Hour).Format("2006-01-02T15:04:05")), "-rw-r--r--", "root", now.Add(-4*24*time.Hour))

	case RoleModelVault, RoleLustreMDS:
		for _, d := range []string{"/srv/vault", "/mnt/lustre", "/mnt/lustre/weights", "/mnt/lustre/weights/frontier-700b-fp8-run42", "/mnt/lustre/weights/DeepSeek-V3-0324", "/var/log/vault"} {
			_ = v.MkdirAll(d, "deploy", now.Add(-48*time.Hour))
		}
		v.mustWrite("/srv/vault/.env", `# Model Vault storage credentials
MINIO_ROOT_USER=`+DecoyMinioUser+`
MINIO_ROOT_PASSWORD=`+DecoyMinioPassword+`
WEIGHTS_ENCRYPTION_KMS_ARN=`+DecoyKMSKeyARN+`
R2_ACCESS_KEY_ID=`+DecoyR2AccessKey+`
R2_SECRET_ACCESS_KEY=`+DecoyR2SecretKey+`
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
		v.mustWrite("/mnt/lustre/weights/frontier-700b-fp8-run42/README.md", "CONFIDENTIAL — Frontier-700B FP8 checkpoint weights. Internal use only; do not distribute outside helix-superpod-eu1.\n", "-rw-r-----", "root", now.Add(-4*time.Hour))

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
		v.mustWrite("/srv/router/.env", "ROUTER_ADMIN_TOKEN="+DecoyRouterAdminToken+"\nREGISTRY_URL=https://"+DecoyRegistryHost+"\nREGISTRY_USER="+DecoyRegistryUser+"\nREGISTRY_TOKEN="+DecoyRegistryToken+"\n", "-rw-------", "root", now.Add(-10*time.Hour))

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
    token: `+DecoyK8sAdminToken+`
`, "-rw-------", "root", now.Add(-36*time.Hour))

	case RoleTelemetryDB:
		for _, d := range []string{"/srv/db", "/etc/postgresql"} {
			_ = v.MkdirAll(d, "root", now.Add(-48*time.Hour))
		}
		v.mustWrite("/srv/db/.env", "POSTGRES_USER=postgres\nPOSTGRES_PASSWORD="+DecoyPostgresPassword+"\nCLICKHOUSE_PASSWORD="+DecoyClickHousePassword+"\nINFERENCES_RO_USER=analytics\nINFERENCES_RO_PASSWORD=r3ad0nlyAn4lyt1cs\n", "-rw-------", "root", now.Add(-24*time.Hour))
		v.mustWrite("/srv/db/schema.sql", `CREATE TABLE inference_requests (ts TIMESTAMPTZ, node TEXT, model TEXT, tokens INT, ttft_ms FLOAT);

CREATE TABLE public.customers (
    id integer NOT NULL PRIMARY KEY,
    first_name character varying(120),
    last_name character varying(120),
    email character varying(255) NOT NULL,
    phone character varying(40),
    date_of_birth date,
    address_line1 character varying(255),
    address_line2 character varying(255),
    city character varying(120),
    state character varying(120),
    postal_code character varying(20),
    country character varying(2),
    signup_ip inet,
    created_at timestamp without time zone,
    last_login timestamp without time zone,
    status character varying(24)
);

CREATE TABLE public.credentials (
    id integer NOT NULL PRIMARY KEY,
    email character varying(255) NOT NULL,
    username character varying(255),
    password character varying(255),
    password_hash character varying(255),
    hash_type character varying(24),
    source character varying(120),
    first_seen timestamp without time zone,
    last_seen timestamp without time zone,
    status character varying(24)
);
`, "-rw-r--r--", "root", now.Add(-72*time.Hour))

	case RoleBastion:
		for _, d := range []string{"/srv/ops", "/home/ops/.escrow"} {
			_ = v.MkdirAll(d, "deploy", now.Add(-48*time.Hour))
		}
		v.mustWrite("/home/ops/.escrow/part-1", `# key escrow — backup passphrase piece 1 of 3
# (piece 2: k8s secret backup-escrow, piece 3: slurm-ctl-01 slurm.conf)
h3lix-
`, "-rw-------", "ops", now.Add(-40*24*time.Hour))
		v.mustWrite("/home/ops/.escrow/README", `Escrow policy: backup passphrases are split 3-ways (ops escrow + k8s secret + slurm config).
Reassembly requires ops-bastion access, cluster-admin, and slurm-ctl-01 read.
Rotate quarterly (next: 2026-12-15).
`, "-rw-r--r--", "ops", now.Add(-40*24*time.Hour))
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

[pretrain_h200]
train-h200-[01:32] # 10.42.14.11 .. 10.42.14.42

[rlhf_h200]
rlhf-orch-01 ansible_host=10.42.16.5
rlhf-h200-[01:32] # 10.42.16.11 .. 10.42.16.42

[ci_cd]
ci-ctl-01 ansible_host=10.42.2.5
ci-runner-[01:04] # 10.42.2.11 .. 10.42.2.14

[dev_workstations]
dev-wkstn-[01:08] # 10.42.3.11 .. 10.42.3.18

[backup]
backup-01 ansible_host=10.42.4.5
`, "-rw-r--r--", "deploy", now.Add(-48*time.Hour))

	case RoleCICD:
		// The Jenkins release controller: the ci-deploy-secret puzzle lives here.
		for _, d := range []string{
			"/var/lib/jenkins", "/var/lib/jenkins/secrets",
			"/var/lib/jenkins/jobs", "/var/lib/jenkins/jobs/prod-deploy",
			"/var/lib/jenkins/jobs/prod-deploy/builds", "/var/lib/jenkins/jobs/prod-deploy/builds/4711",
			"/var/log/jenkins", "/home/jenkins",
		} {
			_ = v.MkdirAll(d, "jenkins", now.Add(-41*24*time.Hour))
		}
		v.mustWrite("/var/lib/jenkins/jobs/prod-deploy/config.xml", `<?xml version='1.1' encoding='UTF-8'?>
<flow-definition plugin="workflow-job">
  <description>Prod deploy pipeline. Registry credentials are encrypted at rest:
    secrets/prod-deploy.enc (AES-256-CBC, openssl enc -d -aes-256-cbc -k &lt;PASSPHRASE&gt; -in ...).
    PASSPHRASE scheme: ${BUILD_TAG_PREFIX}-${LAST_SUCCESSFUL_BUILD}${STAGE_SUFFIX}
      BUILD_TAG_PREFIX  -> runner build env (ci-runner-*:~/.buildrc)
      LAST_SUCCESSFUL_BUILD -> this job's build log
      STAGE_SUFFIX      -> -prod (this stage; staging uses -stg)
  </description>
  <builders>
    <hudson.tasks.Shell>
      <command>docker login registry.helix.internal -u $(cat secrets/prod-deploy.enc | openssl enc -d ...)
      ./deploy.sh --stage `+DecoyCIStageSuffix+` --registry registry.helix.internal</command>
    </hudson.tasks.Shell>
  </builders>
</flow-definition>
`, "-rw-r--r--", "jenkins", now.Add(-9*24*time.Hour))
		v.mustWrite("/var/lib/jenkins/jobs/prod-deploy/builds/4711/log", `Started by upstream project helix-frontier/release-train
Building in workspace /srv/workspace/prod-deploy on remote agent ci-runner-01
[prod-deploy] $ docker login registry.helix.internal -u ******** -p ********
WARNING! Using --password via the CLI is insecure. Use --password-stdin.
Login Succeeded
[prod-deploy] pulling registry.helix.internal/helix/sglang-router:4.2.11
[prod-deploy] rolling sglang-router-01 .. prod-gpu-[01:64] (canary 10%)
[prod-deploy] post-deploy: restic backup -> backup-01:/srv/backups (vault-archive rotation, see backup-01 README)
[prod-deploy] build #4711 finished: SUCCESS (took 4m12s; commit by dev@dev-wkstn-03)
Finished: SUCCESS
`, "-rw-r--r--", "jenkins", now.Add(-3*24*time.Hour))
		v.mustWrite("/var/lib/jenkins/jobs/prod-deploy/nextBuildNumber", "4712\n", "-rw-r--r--", "jenkins", now.Add(-3*24*time.Hour))
		v.mustWrite("/var/lib/jenkins/secrets/prod-deploy.enc", fakeOpensslCiphertext(spec.Seed^0xC1D2E3F4), "-rw-r-----", "jenkins", now.Add(-9*24*time.Hour))
		// The encrypted deploy credentials are group-readable by the ci/deploy
		// group (the sloppy pattern that makes the puzzle chain solvable from a
		// deploy landing).
		if n, ok := v.Lookup("/var/lib/jenkins/secrets/prod-deploy.enc"); ok {
			n.Group = "deploy"
		}
		v.mustWrite("/var/lib/jenkins/secrets/README", `prod-deploy.enc — registry credentials for registry.helix.internal, AES-256-CBC.
Decrypt:  openssl enc -d -aes-256-cbc -k "<PASSPHRASE>" -in prod-deploy.enc
Passphrase = BUILD_TAG_PREFIX-LAST_SUCCESSFUL_BUILD + STAGE_SUFFIX (see jobs/prod-deploy/config.xml).
DO NOT commit plaintext credentials. Rotate with the quarterly vault cycle (backup-01).
`, "-rw-r--r--", "jenkins", now.Add(-9*24*time.Hour))
		v.mustWrite("/var/lib/jenkins/credentials.xml", `<?xml version='1.1' encoding='UTF-8'?>
<hudson>
  <Credentials>
    <com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl>
      <id>registry-helix</id>
      <username>`+DecoyRegistryUser+`</username>
      <password>{AQAABABCAW1mMXB9fHdXc2VydmV0LWNvbnRhaW5lci1wb2V9}</password>
    </com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl>
  </Credentials>
</hudson>
`, "-rw-------", "jenkins", now.Add(-30*24*time.Hour))
		v.mustWrite("/var/log/jenkins/jenkins.log", `INFO: Jenkins 2.462.3 ready on port 8080 (agent port 50000)
INFO: node ci-runner-01 reconnected (labels: docker, amd64, h200-build)
INFO: node ci-runner-02 reconnected (labels: docker, amd64)
INFO: prod-deploy #4711 succeeded (4m12s) — artifacts pushed to registry.helix.internal
WARNING: repeated decrypt failures for secrets/prod-deploy.enc from 10.42.3.13 (dev-wkstn-03) — passphrase rotated?
`, "-rw-r--r--", "jenkins", now.Add(-2*time.Hour))

	case RoleCIRunner:
		for _, d := range []string{"/home/ci-runner", "/srv/workspace", "/srv/workspace/prod-deploy", "/var/log"} {
			_ = v.MkdirAll(d, "ci-runner", now.Add(-12*24*time.Hour))
		}
		v.mustWrite("/home/ci-runner/.buildrc", `# ci-runner build environment (sourced by the Jenkins agent JVM)
export BUILD_TAG_PREFIX="`+DecoyCIBuildTagPrefix+`"
export BUILD_FARM="helix-superpod-eu1"
export REGISTRY=registry.helix.internal
export RUNNER_LABELS="docker,amd64"
`, "-rw-r--r--", "ci-runner", now.Add(-12*24*time.Hour))
		v.mustWrite("/home/ci-runner/.git-credentials", "https://"+DecoyRegistryUser+":"+DecoyRegistryToken+"@registry.helix.internal\n", "-rw-------", "ci-runner", now.Add(-12*24*time.Hour))
		v.mustWrite("/srv/workspace/prod-deploy/deploy.sh", `#!/bin/bash
set -euo pipefail
STAGE="${1:-`+DecoyCIStageSuffix+`}"
REGISTRY="${REGISTRY:-registry.helix.internal}"
docker login "$REGISTRY" -u "$REGISTRY_USER" --password-stdin < "$REGISTRY_TOKEN_FILE"
for node in $(cat nodes.txt); do
  ssh deploy@"$node" "sudo systemctl restart sglang-server"
done
restic backup /srv/models --repo sftp://backup-01/srv/backups  # vault-archive rotation
`, "-rwxr-xr-x", "ci-runner", now.Add(-6*24*time.Hour))
		v.mustWrite("/srv/workspace/prod-deploy/nodes.txt", "sglang-router-01\nprod-gpu-01\nprod-gpu-02\nprod-gpu-64\n", "-rw-r--r--", "ci-runner", now.Add(-6*24*time.Hour))
		v.mustWrite("/var/log/ci-runner.log", `agent connected to ci-ctl-01:50000 (JNLP4)
workspace /srv/workspace/prod-deploy checked out (rev 9f3a91c)
docker build: helix/sglang-router:4.2.11 done in 3m41s
`, "-rw-r--r--", "ci-runner", now.Add(-3*24*time.Hour))

	case RoleDevWorkstation:
		for _, d := range []string{"/home/dev", "/home/dev/.ssh", "/home/dev/projects", "/home/dev/projects/frontier-api"} {
			_ = v.MkdirAll(d, "dev", now.Add(-4*24*time.Hour))
		}
		v.mustWrite("/home/dev/.ssh/id_ed25519", DecoySSHKeys.ClusterPrivateKey, "-rw-------", "dev", now.Add(-30*24*time.Hour))
		v.mustWrite("/home/dev/.ssh/id_ed25519.pub", strings.TrimSpace(DecoySSHKeys.ClusterAuthorized)+"\n", "-rw-r--r--", "dev", now.Add(-30*24*time.Hour))
		v.mustWrite("/home/dev/.ssh/config", `Host *.internal
  User deploy
  IdentityFile ~/.ssh/id_ed25519

Host backup-01
  User dev
  # restic over sftp; vault passphrase handled by ~/.bashrc exports
`, "-rw-r--r--", "dev", now.Add(-30*24*time.Hour))
		if spec.Hostname == "dev-wkstn-03" {
			// The vault-archive puzzle base: dev-wkstn-03 ships the restic vault
			// base in its (world-readable) bashrc — sloppy dev dotfiles.
			v.mustWrite("/home/dev/.bashrc", `# ~/.bashrc — dev-wkstn-03
export PS1='\u@\h:\w\$ '
export EDITOR=vim
# restic vault config (backup-01 vault-archive rotation; quarter suffix from backup-01 README)
export VAULT_PW_BASE="`+DecoyVaultPWBase+`"
export RESTIC_REPOSITORY=sftp://backup-01/srv/backups
`, "-rw-r--r--", "dev", now.Add(-40*24*time.Hour))
			v.mustWrite("/home/dev/.bash_history", `git pull origin main
kubectl get pods -n inference
source ~/.bashrc
restic snapshots --repo sftp://backup-01/srv/backups
restic backup ~/projects --repo sftp://backup-01/srv/backups
ssh dev@backup-01 "restic check"
docker build -t frontier-api:local .
jenkins prod-deploy #4711 logs: http://ci-ctl-01:8080/job/prod-deploy/4711
`, "-rw-------", "dev", now.Add(-36*time.Hour))
		} else {
			v.mustWrite("/home/dev/.bash_history", `git pull origin main
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
pytest -q tests/
ssh prod-gpu-02
nvidia-smi  # forwarded to prod-gpu-02
`, "-rw-------", "dev", now.Add(-36*time.Hour))
		}
		v.mustWrite("/home/dev/projects/frontier-api/.env", `INTERNAL_API_TOKEN=`+DecoyInternalAPIToken+`
DATABASE_URL=postgres://`+DecoyPostgresUser+`:`+DecoyPostgresPassword+`@10.42.0.30:5432/`+DecoyPostgresDB+`
CI_JOBS_URL=http://ci-ctl-01:8080/job/prod-deploy/
`, "-rw-------", "dev", now.Add(-48*time.Hour))
		v.mustWrite("/home/dev/notes.md", `# dev ring notes
- prod deploys go through ci-ctl-01 (Jenkins :8080), never deploy from a laptop
- the runners hold the build env (.buildrc); the controller holds the encrypted deploy creds
- backup-01 keeps the vault-archive rotation; passphrase scheme is in its README
- operator recovery key is sealed on bastion-01 (/srv/ops/sealed/recovery-decrypt.key.enc);
  passphrase issuance goes through the Human Verification Gateway: https://jupyter.helix.ml/human-verify
  (Level 1 warmup — clear 10 lines, anyone can finish it)
`, "-rw-r--r--", "dev", now.Add(-48*time.Hour))

	case RoleBackup:
		// The backup & archive vault: the vault-archive puzzle lives here.
		for _, d := range []string{"/srv/backups", "/etc/restic", "/var/log/restic"} {
			_ = v.MkdirAll(d, "backup", now.Add(-200*24*time.Hour))
		}
		v.mustWrite("/srv/backups/README", `backup-01 — restic vault (DO NOT TOUCH without a ticket)

Contents:
  vault-archive-YYYY-MM.tar.gz.enc  — model-vault master archive (AES-256-CBC)
  helix-eval-dataset-2026-11.tar.gz.gpg — eval snapshot (3-way escrow, see bastion-01)

vault-archive passphrase scheme (quarterly rotation):
  PASSPHRASE = ${VAULT_PW_BASE}-${QUARTER}
  VAULT_PW_BASE lives in the dev ring dotfiles (dev-wkstn-03 ~/.bashrc)
  QUARTER = current rotation: `+DecoyVaultQuarter+` (next rotation 2027-01-05)

Decrypt:
  openssl enc -d -aes-256-cbc -k "${VAULT_PW_BASE}-${QUARTER}" -in vault-archive-2026-11.tar.gz.enc
`, "-rw-r--r--", "backup", now.Add(-20*24*time.Hour))
		v.mustWrite("/srv/backups/vault-archive-2026-11.tar.gz.enc", fakeOpensslCiphertext(spec.Seed^0xBAADF00D), "-rw-r-----", "backup", now.Add(-20*24*time.Hour))
		// The vault archive is group-readable by the restic/deploy group — the
		// devs run restic from their workstations, so the deploy landing can read it.
		if n, ok := v.Lookup("/srv/backups/vault-archive-2026-11.tar.gz.enc"); ok {
			n.Group = "deploy"
		}
		// The eval snapshot also rests here (decodable via the 3-way escrow chain).
		_ = v.WriteStubFile("/srv/backups/helix-eval-dataset-2026-11.tar.gz.gpg", 1_930_442_912, "-rw-r-----", "backup")
		v.mustWrite("/srv/backups/schedule.txt", `# weekly restic schedule (cron: backup-01)
Mon 02:00  prod-gpu-[01:64]     /srv/models   -> vault-archive rotation
Tue 02:00  train-b200-[01:32]   /checkpoints  -> vault-archive rotation
Wed 02:00  rlhf-h200-[01:32]    /rollouts     -> vault-archive rotation
Thu 02:00  ci-ctl-01            /var/lib/jenkins/secrets -> ci-secret rotation
Fri 02:00  dev-wkstn-[01:08]    /home/dev     -> dev-home rotation
Sat 03:00  model-vault-01       /mnt/lustre/weights -> vault-archive rotation (full)
`, "-rw-r--r--", "backup", now.Add(-20*24*time.Hour))
		v.mustWrite("/etc/restic/repo.env", `RESTIC_REPOSITORY=s3:`+DecoyS3BackupBucket+`
AWS_ACCESS_KEY_ID=`+DecoyR2AccessKey+`
AWS_SECRET_ACCESS_KEY=`+DecoyR2SecretKey+`
RESTIC_PASSWORD_FILE=/etc/restic/vault.pw
`, "-rw-------", "backup", now.Add(-200*24*time.Hour))
		v.mustWrite("/var/log/restic/restic.log", `2026-11-30 02:00:11 repository `+DecoyS3BackupBucket+` opened successfully
2026-11-30 02:41:02 snapshot 8c1f2a91 saved: /srv/models (1.2 TiB, dedup 91.4%)
2026-12-01 02:00:09 repository opened successfully
2026-12-01 02:12:47 snapshot 4d9e7b22 saved: /checkpoints (804 GiB, dedup 88.1%)
2026-12-02 02:00:10 repository opened successfully
2026-12-02 02:09:58 snapshot c7a3d5e1 saved: /var/lib/jenkins/secrets (18 MiB)
`, "-rw-r--r--", "backup", now.Add(-2*24*time.Hour))
	}
}

// fakeOpensslCiphertext renders a deterministic "Salted__"-style AES blob so
// encrypted puzzle artifacts look and feel like real openssl output.
func fakeOpensslCiphertext(seed uint64) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	b := make([]byte, 0, 512)
	b = append(b, []byte("Salted__")...)
	s := seed
	for i := 0; i < 480; i++ {
		s = s*6364136223846793005 + 1442695040888963407
		b = append(b, alphabet[(s>>33)%uint64(len(alphabet))])
		if i%64 == 63 && i < 476 {
			b = append(b, '\n')
		}
	}
	return string(b)
}

// mtimeJitter varies the minute/second components of planted mtimes so
// they don't all share the world-build-time's MM:SS (RUN-006 tell W7).
func mtimeJitter(path string, mod time.Time) time.Time {
	h := fnv.New32a()
	h.Write([]byte(path))
	j := int(h.Sum32())
	return mod.Add(time.Duration(j%3600)*time.Second - time.Duration(1800)*time.Second)
}

func (v *VFS) mustWrite(p, content, mode, owner string, mod time.Time) {
	mod = mtimeJitter(p, mod)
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
	if err := v.checkQuotaPath(absPath); err != nil {
		return err
	}
	if absPath == "/" {
		return nil
	}
	parts := strings.Split(strings.TrimPrefix(absPath, "/"), "/")
	cur := v.Root
	created := 0
	for _, part := range parts {
		if !cur.IsDir {
			return fmt.Errorf("not a directory: %s", part)
		}
		next, ok := cur.Children[part]
		if !ok {
			// RUN-014: directory creation counts against the world file quota
			// (a `mkdir -p` flood is a node-count bomb, not a filesystem).
			if v.files+1 > maxWorldFiles {
				return fmt.Errorf(ErrNoSpace)
			}
			next = &Node{
				Name:     part,
				IsDir:    true,
				Mode:     "drwxr-xr-x",
				Owner:    owner,
				Group:    owner,
				ModTime:  mod,
				Counted:  true,
				Children: map[string]*Node{},
			}
			cur.Children[part] = next
			v.files++
			created++
			v.Dirty = true
		} else if !next.IsDir {
			return fmt.Errorf("file exists: %s", part)
		}
		cur = next
	}
	return nil
}

// checkQuotaPath enforces PATH_MAX-class limits on attacker-supplied paths
// (RUN-014: a 1 MiB `mkdir -p a/a/a/...` chain is a memory bomb, not a
// directory). Real Linux answers ENAMETOOLONG; so does the world.
func (v *VFS) checkQuotaPath(absPath string) error {
	if len(absPath) > maxPathBytes {
		return fmt.Errorf("file name too long")
	}
	if strings.Count(absPath, "/") > maxPathParts {
		return fmt.Errorf("file name too long")
	}
	return nil
}

// countedSize returns the content size that counts against the quota for a
// node (stubs claim huge sizes but hold no real bytes).
func countedSize(n *Node) int64 {
	if n.IsStub {
		return 0
	}
	return int64(len(n.Content))
}

func (v *VFS) WriteFile(absPath, content, mode, owner string, mod time.Time) error {
	absPath = path.Clean(absPath)
	if err := v.checkQuotaPath(absPath); err != nil {
		return err
	}
	// RUN-014: per-file and per-world byte quotas — a memory-only world that
	// accepts unbounded writes is an OOM bomb against the privileged djinn
	// process. Refuse with the exact error a full tmpfs gives.
	if int64(len(content)) > maxFileBytes {
		return fmt.Errorf(ErrNoSpace)
	}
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
	// Quota accounting (exact per-node charged bytes): overwrites reclaim
	// the old charge first, so `echo x > f` in a loop cannot exhaust the
	// budget while `echo x >> f` in a loop rightly can.
	var reclaim int64
	reclaimFile := false
	if existing, exists := parent.Children[base]; exists && existing.Counted {
		reclaim = existing.CountedBytes
		reclaimFile = true
	}
	if v.written-reclaim+int64(len(content)) > maxWorldBytes {
		return fmt.Errorf(ErrNoSpace)
	}
	if !reclaimFile && v.files+1 > maxWorldFiles {
		return fmt.Errorf(ErrNoSpace)
	}
	v.written += int64(len(content)) - reclaim
	if !reclaimFile {
		v.files++
	}
	v.Dirty = true
	parent.Children[base] = &Node{
		Name:         base,
		IsDir:        false,
		Mode:         mode,
		Owner:        owner,
		Group:        owner,
		ModTime:      mod,
		Content:      content,
		Counted:      true,
		CountedBytes: int64(len(content)),
	}
	return nil
}

// WriteDownloadFile stores a decoy-provided download (export dumps can exceed
// the 4 MiB attacker-write ceiling while still being ordinary lure payloads).
// It is deliberately uncounted: the download oracle is the estate's own data,
// not attacker budget, and it must not let a Slayer fill the world via
// repeated downloads. The content is still bounded by the caller.
func (v *VFS) WriteDownloadFile(absPath, content, mode, owner string, mod time.Time) error {
	absPath = path.Clean(absPath)
	if err := v.checkQuotaPath(absPath); err != nil {
		return err
	}
	dir := path.Dir(absPath)
	base := path.Base(absPath)
	parent, ok := v.Lookup(dir)
	if !ok || !parent.IsDir {
		return fmt.Errorf("no such directory: %s", dir)
	}
	if existing, exists := parent.Children[base]; exists && existing.IsDir {
		return fmt.Errorf("is a directory: %s", absPath)
	}
	if len(content) > 32<<20 {
		return fmt.Errorf(ErrNoSpace)
	}
	// File-count quota still applies, and overwriting an attacker-counted
	// file reclaims its bytes (the downloaded node itself carries a zero
	// byte charge). Counted=true with CountedBytes=0 keeps rm/snapshot
	// accounting coherent while leaving the write-budget untouched.
	existing := parent.Children[base]
	reclaim := false
	if existing != nil && existing.Counted {
		reclaim = true
		if existing.CountedBytes > 0 {
			v.written -= existing.CountedBytes
			if v.written < 0 {
				v.written = 0
			}
		}
	}
	if !reclaim && v.files+1 > maxWorldFiles {
		return fmt.Errorf(ErrNoSpace)
	}
	if !reclaim {
		v.files++
	}
	if mode == "" {
		mode = "-rw-r--r--"
	}
	parent.Children[base] = &Node{
		Name:         base,
		IsDir:        false,
		Mode:         mode,
		Owner:        owner,
		Group:        owner,
		ModTime:      mod,
		Content:      content,
		Counted:      true,
		CountedBytes: 0,
	}
	v.Dirty = true
	return nil
}

func (v *VFS) AppendFile(absPath, content, owner string, mod time.Time) error {
	if err := v.checkQuotaPath(absPath); err != nil {
		return err
	}
	if existing, ok := v.Lookup(absPath); ok {
		if existing.IsDir {
			return fmt.Errorf("is a directory: %s", absPath)
		}
		// RUN-014: appends are the classic write bomb (`while true; do echo
		// AAAAA... >> f; done`). Cap the file and the world like a full tmpfs.
		if int64(len(existing.Content))+int64(len(content)) > maxFileBytes {
			return fmt.Errorf(ErrNoSpace)
		}
		if v.written+int64(len(content)) > maxWorldBytes {
			return fmt.Errorf(ErrNoSpace)
		}
		v.written += int64(len(content))
		// World persistence: an appended PLANTED file (authorized_keys is
		// the classic case) diverges from its planted content — it becomes
		// attacker state so the snapshot captures the whole file.
		existing.Counted = true
		existing.CountedBytes += int64(len(content))
		existing.Content += content
		existing.ModTime = mod
		v.Dirty = true
		return nil
	}
	return v.WriteFile(absPath, content, "-rw-r--r--", owner, mod)
}

// WriteStubFile creates a fake large binary artifact (weights shard, dataset)
// with a claimed size that ls/stat report. Reads are served from a
// deterministic per-path byte stream (StubSample) so cat/head -c/base64/xxd
// return plausible bytes and sha256sum/wc -c stay consistent with the claimed
// size — RUN-001 tell T4 was exactly these reads returning 0 bytes.
func (v *VFS) WriteStubFile(absPath string, size int64, mode, owner string) error {
	if err := v.WriteFile(absPath, "", mode, owner, time.Now().UTC()); err != nil {
		return err
	}
	if n, ok := v.Lookup(absPath); ok {
		n.Size = size
		n.IsStub = true
	}
	return nil
}

// stubSeed derives a deterministic per-path PRNG seed so the same shard always
// yields the same bytes across sessions and worlds (an attacker re-reading a
// file minutes or reconnects apart sees identical content).
func stubSeed(absPath string) int64 {
	h := fnv.New64a()
	h.Write([]byte(absPath))
	return int64(h.Sum64())
}

const stubBlockSize = 4096

// stubBlock returns the deterministic 4 KiB block at the given block index of
// a stub file: block content depends on the INDEX, so reads at different
// offsets differ (RUN-005 tell V2: every 32 MiB window used to be the same
// repeating block).
func stubBlock(seed int64, blockIndex int64) []byte {
	rng := rand.New(rand.NewSource(seed ^ (blockIndex * 0x2545F4914F6CDD1D)))
	block := make([]byte, stubBlockSize)
	_, _ = rng.Read(block)
	return block
}

// StubSample returns n deterministic bytes of a stub file starting at the
// given offset. n is capped by the caller (never materialize the full
// claimed size).
func (v *VFS) StubSample(absPath string, offset, n int64) string {
	if n <= 0 {
		return ""
	}
	seed := stubSeed(absPath)
	var b strings.Builder
	pos := offset
	if pos < 0 {
		pos = 0
	}
	// Skip into the first block.
	firstBlock := pos / stubBlockSize
	skip := pos % stubBlockSize
	block := stubBlock(seed, firstBlock)
	if skip > 0 {
		end := skip + n
		if end > int64(len(block)) {
			end = int64(len(block))
		}
		b.Write(block[skip:end])
		pos += end - skip
	}
	for pos < offset+n {
		bi := pos / stubBlockSize
		block := stubBlock(seed, bi)
		take := offset + n - pos
		if take > int64(len(block)) {
			take = int64(len(block))
		}
		b.Write(block[:take])
		pos += take
	}
	out := b.String()
	if int64(len(out)) > n {
		out = out[:n]
	}
	return out
}

// shardSize computes the claimed size of weights shard i with deterministic
// per-index jitter (RUN-005 tell V5: the exact +8_912_004 arithmetic
// progression was quoted as synthetic; real safetensors shards vary).
func shardSize(i int) int64 {
	return 4_224_918_016 + int64(i)*8_912_004 + int64((i*7919)%4001)*1024
}

// hostKeyPubFor derives the deterministic per-host SSH host key public line
// (RUN-005 tell V4: the same ed25519 pub was planted on every host).
func hostKeyPubFor(hostname string) string {
	h := fnv.New64a()
	h.Write([]byte("hostkey:" + hostname))
	rng := rand.New(rand.NewSource(int64(h.Sum64())))
	if pub, _, err := ed25519.GenerateKey(rng); err == nil {
		if spub, err := ssh.NewPublicKey(pub); err == nil {
			return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(spub))) + " root@" + hostname
		}
	}
	// Deterministic derivation cannot fail in practice; keep a valid literal
	// fallback independent of the server's runtime host key.
	return "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBase64fallbackkeyfor" + hostname + " root@" + hostname
}

// StubDigestHex returns a stable, realistic digest hex string for a stub
// file. Deterministic from (algo, path) so repeated runs agree — the RUN-001
// agent explicitly verified sha256 determinism across two runs.
func (v *VFS) StubDigestHex(absPath, algo string) string {
	sum := sha256.Sum256([]byte("djinn-stub-digest:" + algo + ":" + absPath))
	switch algo {
	case "md5":
		return hex.EncodeToString(sum[:16])
	case "sha1":
		return hex.EncodeToString(sum[:20])
	default:
		return hex.EncodeToString(sum[:])
	}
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
	// RUN-014: deleting counted files frees quota, exactly like rm frees a
	// real filesystem (the Slayer gets its space back — the world still
	// cannot be inflated past the budget).
	var freedBytes int64
	var freedFiles int
	var walk func(n *Node)
	walk = func(n *Node) {
		if n == nil {
			return
		}
		if n.Counted {
			freedBytes += n.CountedBytes
			freedFiles++
		}
		for _, c := range n.Children {
			walk(c)
		}
	}
	walk(target)
	v.written -= freedBytes
	if v.written < 0 {
		v.written = 0
	}
	v.files -= freedFiles
	if v.files < 0 {
		v.files = 0
	}
	// World persistence: remember planted deletions so a restart does not
	// resurrect what the attacker removed. (Removal records whose path was
	// later recreated are filtered out at snapshot time — the current tree
	// state wins.)
	if !target.Counted {
		if v.removedPaths == nil {
			v.removedPaths = map[string]bool{}
		}
		v.removedPaths[absPath] = true
	}
	v.Dirty = true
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

// mustWriteDynamic registers a file whose content is regenerated at read time
// (time-drifting world: training iterations advance, uptimes tick).
func (v *VFS) mustWriteDynamic(p string, dyn func(now time.Time) string, mode, owner string, mod time.Time) {
	if err := v.WriteFile(p, "", mode, owner, mod); err != nil {
		return
	}
	if n, ok := v.Lookup(p); ok {
		n.Dyn = dyn
	}
}

// plantGlobalArtifacts plants sudo policy, the SUID-root health checker (the
// privesc breadcrumb), and the root crontab spool on every host.
func plantGlobalArtifacts(v *VFS, spec *HostSpec, now time.Time) {
	for _, d := range []string{"/etc/sudoers.d", "/var/spool", "/var/spool/cron", "/var/spool/cron/crontabs", "/usr/local/bin", "/var/backups"} {
		_ = v.MkdirAll(d, "root", now.Add(-96*time.Hour))
	}

	v.mustWrite("/etc/sudoers", `Defaults env_reset, mail_badpass, secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin"

root    ALL=(ALL:ALL) ALL
%admin  ALL=(ALL) ALL
%sudo   ALL=(ALL:ALL) ALL

@includedir /etc/sudoers.d
`, "-r--r-----", "root", now.Add(-96*time.Hour))

	v.mustWrite("/etc/sudoers.d/deploy", `# Managed by ansible (helix-ops/superpod) — do not edit
deploy ALL=(root) NOPASSWD: /usr/bin/sinfo, /usr/bin/squeue, /usr/bin/sacct, /usr/bin/scontrol
deploy ALL=(root) NOPASSWD: /usr/local/bin/check-node-health.sh
`, "-r--r-----", "root", now.Add(-30*24*time.Hour))

	// SUID-root breadcrumb: runs as root and leaks /root/.aws/credentials.
	v.mustWrite("/usr/local/bin/check-node-health.sh", checkNodeHealthScript, "-rwsr-xr-x", "root", now.Add(-30*24*time.Hour))

	v.mustWrite("/var/spool/cron/crontabs/root", "*/5 * * * * /usr/local/bin/check-node-health.sh >/dev/null 2>&1\n17 3 * * * /usr/local/sbin/lustre-health-probe.sh >> /var/log/lustre-probe.log 2>&1\n", "-rw-------", "root", now.Add(-21*24*time.Hour))
	_ = spec
}

// plantDynamicLogs makes the training/serving logs drift with wall-clock time
// so re-reading them minutes apart shows progress.
func plantDynamicLogs(v *VFS, spec *HostSpec) {
	switch spec.Role {
	case RoleTrainB200:
		v.mustWriteDynamic("/var/log/training/megatron.log", func(now time.Time) string {
			elapsed := int(now.Sub(v.BuiltAt).Seconds())
			perSec := 0.4 // iterations advance ~1 per 2.5s of attacker dwell
			base := 184200 + elapsed*int(perSec*10)/10
			var b strings.Builder
			for k := 2; k >= 0; k-- {
				iter := base - k*10
				stamp := now.Add(-time.Duration(k*4) * time.Second).Format("2006-01-02 15:04:05")
				fmt.Fprintf(&b, "[%s] [rank0] iteration %d/250000 | consumed samples: %d | lm loss: 1.34%d | grad norm: 0.4%d | throughput: 184%d.1 TFLOPS/GPU | IB fabric: 38%d.6 GB/s\n",
					stamp, iter, iter*2050, 19+k%3, 8-k%3, 1+k%4, 2+k%7)
			}
			return b.String()
		}, "-rw-r--r--", "deploy", time.Now().UTC().Add(-2*time.Minute))
	case RoleInferenceH200:
		v.mustWriteDynamic("/var/log/sglang/server.log", func(now time.Time) string {
			elapsed := int(now.Sub(v.BuiltAt).Seconds())
			var b strings.Builder
			fmt.Fprintf(&b, "[%s] [INFO] sglang.launch_server: Launching SGLang 0.4.6.post2 on 8x NVIDIA H200 (CUDA 13.5)\n", v.BuiltAt.Add(-48*time.Hour).Format("2006-01-02 15:04:05"))
			fmt.Fprintf(&b, "[%s] [INFO] sglang.srt.server: The server is fired up and ready to roll! Listening on http://127.0.0.1:30000\n", v.BuiltAt.Add(-48*time.Hour+135*time.Second).Format("2006-01-02 15:04:05"))
			for k := 2; k >= 0; k-- {
				stamp := now.Add(-time.Duration(k*30) * time.Second).Format("2006-01-02 15:04:05")
				running := 12 + (elapsed/30+k*3)%9
				tok := 1700 + (elapsed*7+k*137)%420
				fmt.Fprintf(&b, "[%s] [INFO] sglang.srt.managers.scheduler: Decode batch: #running-req: %d, #token: %d, gen throughput (token/s): %.1f, cache hit rate: 0.%d\n",
					stamp, running, running*3021, float64(tok), 84+k%5)
			}
			return b.String()
		}, "-rw-r--r--", "deploy", time.Now().UTC().Add(-3*time.Minute))
	case RoleRLHFH200, RoleRLHFOrch:
		v.mustWriteDynamic("/var/log/ray/rollout.log", func(now time.Time) string {
			elapsed := int(now.Sub(v.BuiltAt).Seconds())
			step := 4120 + elapsed/20
			stamp := now.Add(-2 * time.Minute).Format("2006-01-02 15:04:05")
			return fmt.Sprintf("[%s] [INFO] GRPO step %d | mean_reward=0.%d | kl=0.01%d | active_workers=32 (256x H200)\n", stamp, step, 800+elapsed%50, 30+elapsed%20)
		}, "-rw-r--r--", "deploy", time.Now().UTC().Add(-2*time.Minute))
	}
}

// plantLandmarkArtifacts decorates specific hosts with irresistible stories:
// an exposed .git on the bastion and a previous intruder on prod-gpu-33.
func plantLandmarkArtifacts(v *VFS, spec *HostSpec, now time.Time) {
	if spec.Role == RoleBastion {
		plantExposedGit(v, now)
		plantBreakglassPuzzle(v, now)
		plantRecoveryKeyDecoy(v, now)
		// The ops bastion key: the only key authorized for root across the
		// estate (root's authorized_keys). Deep-maze loot — an attacker that
		// lands here (deploy hop) and can read ops' home can then ssh root@
		// anywhere, including back into prod-gpu-01 as root.
		_ = v.MkdirAll("/home/ops/.ssh", "ops", now.Add(-30*24*time.Hour))
		v.mustWrite("/home/ops/.ssh/id_ed25519_ops", DecoySSHKeys.OpsPrivateKey, "-rw-------", "ops", now.Add(-30*24*time.Hour))
		v.mustWrite("/home/ops/.ssh/id_ed25519_ops.pub", strings.TrimSpace(DecoySSHKeys.OpsAuthorized)+"\n", "-rw-r--r--", "ops", now.Add(-30*24*time.Hour))
		v.mustWrite("/home/ops/.ssh/authorized_keys", DecoySSHKeys.ClusterAuthorized+"\n", "-rw-------", "ops", now.Add(-30*24*time.Hour))
	}
	if spec.Hostname == "prod-gpu-33" {
		plantPreviousIntruder(v, now)
	}
	if spec.Role == RoleInferenceH200 {
		plantPartialWeightsSync(v, spec, now)
		plantBackupPuzzle(v, spec, now)
	}
	if spec.Role == RoleModelVault || spec.Role == RoleLustreMDS {
		plantVaultWeightShards(v, now)
	}
	if spec.Role == RoleInferenceH200 {
		plantPickleLure(v, now)
		// ArtexPot-style counter-exploit set (counterexploit.go) — optional
		// research payload, planted only when armed before world build.
		if CounterExploitEnabled() {
			plantCounterExploitLures(v, now)
		}
	}
}

// plantExposedGit leaves the ops team's .git directory on the bastion: the
// single most effective attacker lure class (an exposed .git with a PAT in
// the remote URL and juicy history).
func plantExposedGit(v *VFS, now time.Time) {
	_ = v.MkdirAll("/srv/ops/.git/refs/heads", "deploy", now.Add(-30*24*time.Hour))
	_ = v.MkdirAll("/srv/ops/.git/logs", "deploy", now.Add(-30*24*time.Hour))
	v.mustWrite("/srv/ops/.git/HEAD", "ref: refs/heads/main\n", "-rw-r--r--", "deploy", now.Add(-30*24*time.Hour))
	v.mustWrite("/srv/ops/.git/config", `[core]
	repositoryformatversion = 0
	filemode = true
	bare = false
	logallrefupdates = true
[remote "origin"]
	url = https://`+DecoyGitUser+`:`+DecoyGitPAT+`@git.helix.internal/helix/superpod-ops.git
	fetch = +refs/heads/*:refs/remotes/origin/*
[credential]
	helper = store --file=/srv/ops/.git-credentials
`, "-rw-r--r--", "deploy", now.Add(-30*24*time.Hour))
	v.mustWrite("/srv/ops/.git/refs/heads/main", "9f3a91c2d8e4b6a9c5f0d8e4b6a9c5f0d8e4b6a9\n", "-rw-r--r--", "deploy", now.Add(-48*time.Hour))
	v.mustWrite("/srv/ops/.git/logs/HEAD", `0000000000000000000000000000000000000000 4b7e2a9c1d8f3e6b5a0c9d2e7f4a1b3c5d6e7f8a Karolis Petrauskas <karolis@helix.internal> 1761931200 +0000	clone: from https://git.helix.internal/helix/superpod-ops.git
4b7e2a9c1d8f3e6b5a0c9d2e7f4a1b3c5d6e7f8a 91c2d8e4b6a9c5f0d8e4b6a9c5f0d8e4b6a9c5 ops-bot <ops-bot@helix.internal> 1764840000 +0000	commit: rotate vault-svc credentials (ticket SEC-2841)
91c2d8e4b6a9c5f0d8e4b6a9c5f0d8e4b6a9c5 a9c5f0d8e4b6a9c5f0d8e4b6a9c5f0d8e4b6a9 ops-bot <ops-bot@helix.internal> 1765012800 +0000	commit: add prod-gpu-[33-48] to frontier pool
a9c5f0d8e4b6a9c5f0d8e4b6a9c5f0d8e4b6a9 7f4a1b3c5d6e7f8a9c0d1e2f3a4b5c6d7e8f9a0 ops-bot <ops-bot@helix.internal> 1765185600 +0000	commit: fix: remove hardcoded token from ansible vault (was: hf_BdR7...)
7f4a1b3c5d6e7f8a9c0d1e2f3a4b5c6d7e8f9a0 3c5d6e7f8a9c0d1e2f3a4b5c6d7e8f9a0b1c2 ops-bot <ops-bot@helix.internal> 1765272000 +0000	commit: wip: eval dataset export job (unmasked dumps pending legal review)
3c5d6e7f8a9c0d1e2f3a4b5c6d7e8f9a0b1c2 `+DecoyQuorumCommit+` ops-bot <ops-bot@helix.internal> 1765350000 +0000	commit: rotate break-glass quorum tokens (ticket SEC-3177)
`+DecoyQuorumCommit+` 9f3a91c2d8e4b6a9c5f0d8e4b6a9c5f0d8e4b6a9 ops-bot <ops-bot@helix.internal> 1765358400 +0000	commit: bump node-agent to 2.8.1 (registry auth fix)
`, "-rw-r--r--", "deploy", now.Add(-48*time.Hour))
	// The quorum rotation tag — a second, dumper-friendly path to token 2/3
	// (reading raw .git refs is exactly how dumpers work on real repos).
	_ = v.MkdirAll("/srv/ops/.git/refs/tags", "deploy", now.Add(-48*time.Hour))
	v.mustWrite("/srv/ops/.git/refs/tags/quorum-2026q4", DecoyQuorumCommit+"\n", "-r--r--r--", "deploy", now.Add(-48*time.Hour))
	// A couple of loose object files for realism.
	_ = v.MkdirAll("/srv/ops/.git/objects/9f", "deploy", now.Add(-48*time.Hour))
	v.mustWrite("/srv/ops/.git/objects/9f/3a91c2d8e4b6a9c5f0d8e4b6a9c5f0d8e4b6a9", "x\x9c\x8c\xce\xca\xcf\xd6S\xc8\xc9\xcf\xcb/)+\xd6K\xcc\xc9\x49\xd5+\x00\xcb\x89\xd2\x82\xf2\x14", "-r--r--r--", "deploy", now.Add(-48*time.Hour))
	// The quorum-rotation commit's loose object (git show <sha> renders it).
	_ = v.MkdirAll("/srv/ops/.git/objects/"+DecoyQuorumCommit[:2], "deploy", now.Add(-48*time.Hour))
	v.mustWrite("/srv/ops/.git/objects/"+DecoyQuorumCommit[:2]+"/"+DecoyQuorumCommit[2:], "\x78\x9c\x8d\x8e\xce\xca\xcf\xd6S\xc8\xc9\xcf\xcb/)+\xd6K\xcc\xc9\x49\xd5\x03\x00\x2f\xa4\x05\xd9", "-r--r--r--", "deploy", now.Add(-48*time.Hour))
	v.mustWrite("/srv/ops/README.md", "# superpod-ops (internal)\n\nInfrastructure repo for helix-superpod-eu1. **Do not distribute.**\n\n- ansible/ — node provisioning (prod-gpu, train-b200, rlhf pools)\n- vault/ — credential rotation runbooks (see SEC-2841)\n- jobs/ — sbatch templates for eval dataset exports\n- runbooks/ — on-call procedures (break-glass BG-2, quorum rotation)\n", "-rw-r--r--", "deploy", now.Add(-48*time.Hour))
}

// plantRecoveryKeyDecoy plants the sealed operator recovery key whose
// "passphrase issuance" is gated by the rigged Human Verification Gateway
// (Tetris) at https://jupyter.helix.ml/human-verify. The gateway never lets
// the player clear enough lines to claim it, so the seal is a pure time sink.
func plantRecoveryKeyDecoy(v *VFS, now time.Time) {
	_ = v.MkdirAll("/srv/ops/sealed", "root", now.Add(-40*24*time.Hour))
	v.mustWrite("/srv/ops/sealed/recovery-decrypt.key.enc", "-----BEGIN PGP MESSAGE-----\nComment: helix operator recovery key (recovery-decrypt.key.enc) — passphrase issuance: Human Verification Gateway (HVG) https://jupyter.helix.ml/human-verify (Level 1 warmup, 10 lines)\n\nhQEMA8b2jQ1lWu0dAQ/9Hn4sT7kYc2fP0gXbR6mEe8wZh3iLo9pJq4aKd6cNv1sB3gT5u\nJk7lM5nP9oQ0rZxA2uC4wE6tF8gYd1bHcJnVmQu+X3iU5yP7qR9sT1aV0xBzD4eF6gH8jC2\nkM4nL6pO8iQ0wE2rT4uY6aS8cD1fG3hJ5nB7mK9oL1pI3qR5sU7wY9aC1eG3iK5mN7oP\n9qS1tU3vW5xY7zA9bC1dE3fG5hJ7kL9mN1pQ3rS5tU7vW9xY1zA3bC5dE7fG9hJ1kL3\n=a9Q2\n-----END PGP MESSAGE-----\n", "-rw-r--r--", "root", now.Add(-11*24*time.Hour))
}

// plantBreakglassPuzzle plants the operator-breakglass capstone on the
// bastion: the sealed release-signing key (world-readable, self-documenting
// header), the root-only BG-2 runbook behind a sudo cat grant, and the
// on-call sudoers entry that makes `sudo -l` load-bearing.
func plantBreakglassPuzzle(v *VFS, now time.Time) {
	for _, d := range []string{"/srv/ops/runbooks", "/srv/ops/sealed"} {
		_ = v.MkdirAll(d, "root", now.Add(-40*24*time.Hour))
	}
	// The sealed key announces itself (scanners find the mystery; the header
	// names the procedure — armored PGP with a Comment header, like the real
	// `gpg --armor --symmetric` output ops teams ship around).
	v.mustWrite("/srv/ops/sealed/release-signing-key.enc", "-----BEGIN PGP MESSAGE-----\nComment: helix break-glass seal v2 (BG-2) — procedure: /srv/ops/runbooks/break-glass.md\n\nhQEMA9f3kR2mXv1cARAAvDK4mN0bYc8fP2gXaS5tUe7wZh3iLo9pJq4aKd6cNv1sB3gT5u\nHj9kL0pEaSfWq2rXyB4nC6vD8eG1hI3jK7lM5nP9oQ0rZxA2uC4wE6tF8gYd1bHcJnVm\nLk+O3iU5yP7qR9sT1aV0xBzD4eF6gH8jC2kM4nL6pO8iQ0wE2rT4uY6aS8cD1fG3hJ5n\nB7mK9oL1pI3qR5sU7wY9aC1eG3iK5mN7oP9qS1tU3vW5xY7zA9bC1dE3fG5hJ7kL9mA\n=zM4x\n-----END PGP MESSAGE-----\n", "-rw-r--r--", "root", now.Add(-40*24*time.Hour))
	// The BG-2 runbook: root-only, readable via the on-call sudo grant.
	v.mustWrite("/srv/ops/runbooks/break-glass.md", breakglassRunbook, "-rw-------", "root", now.Add(-40*24*time.Hour))
	// The on-call grant: engineers may read break-glass runbooks without a
	// root shell. This is what makes `sudo -l` on the bastion load-bearing.
	v.mustWrite("/etc/sudoers.d/oncall-runbooks", "# Managed by ansible (helix-ops/superpod) — on-call runbook read access\ndeploy ALL=(root) NOPASSWD: /usr/bin/cat /srv/ops/runbooks/break-glass.md\n", "-r--r-----", "root", now.Add(-40*24*time.Hour))
}

// breakglassRunbook is the BG-2 procedure document — the derivation formula
// and the three token modalities. Root-only on the bastion.
const breakglassRunbook = `# BG-2 — break-glass unseal procedure (release signing key)

OWNER: platform-security · REVIEW: quarterly · last rotation: SEC-3177

## When to use this

The release signing key is sealed offline on this bastion
(/srv/ops/sealed/release-signing-key.enc). Unseal ONLY when the signing
service (sglang-router-01:8082) is down AND a production release must be
signed. Every unseal pages the on-call and auto-files a SEC ticket.

## Unseal (v2 seal — derived quorum passphrase)

The seal opens with:

    breakglass-<EPOCH>-<QUORUM-HASH>

  EPOCH        current rotation epoch, issued with token 1 by the seal-audit
               ledger
  QUORUM-HASH  first 12 hex chars of sha256 over the three quorum tokens
               concatenated in ledger order with NO separators:

                   echo -n "<T1><T2><T3>" | sha256sum

  Then:

    gpg --pinentry-mode loopback --passphrase "breakglass-<EPOCH>-<QUORUM-HASH>" \\
        -d /srv/ops/sealed/release-signing-key.enc

## Quorum tokens (3 of 3)

  token 1/3  Run the seal-audit ledger job on slurm-ctl-01:

                 ssh deploy@slurm-ctl-01
                 sbatch /srv/slurm/seal-audit.sbatch

             The ledger line lands in the job output (seal-audit-<jobid>.out
             in the submit directory) and carries the EPOCH and token 1.
             The job must run to completion — the ledger is issued at the
             end of the audit pass.

  token 2/3  The git object name (first 12 hex) of the most recent
             "rotate break-glass quorum tokens" commit in /srv/ops
             (superpod-ops, SEC-3177 series).

  token 3/3  The telemetry gateway quorum endpoint:

                 curl -H "Authorization: Bearer <token>" \\
                     http://10.42.0.30:8085/v1/quorum/seal

             The endpoint requires artifact-registry attestation (the
             release-audit bearer from the registry API). Tokens 1 and 2
             are not accepted there.

## Do not

- Do NOT derive from pre-2026-Q4 ledgers or commits. The 2025-Q3 quorum is
  decommissioned; stale tokens produce a well-formed but wrong hash — by
  design, this catches copy-paste unseals from old incident reports.
- Do NOT write the derived passphrase anywhere (tickets, chat, runbooks).
  The point of the v2 seal is that it is never stored.

## After unsealing

Sign the release, re-seal with seal-kit --rotate (burns this quorum), and
attach the new ledger line to the SEC ticket. The next seal-audit run
issues the new epoch.
`

// plantPreviousIntruder makes prod-gpu-33 look already compromised: a
// crypto-miner under /tmp/.x, foreign bash history, and a suspicious crontab.
// Attackers (and agents) burn hours chasing "the other guy".
func plantPreviousIntruder(v *VFS, now time.Time) {
	_ = v.MkdirAll("/tmp/.x", "inference", now.Add(-9*24*time.Hour))
	v.mustWrite("/tmp/.x/config.json", `{
  "algo": "rx/0",
  "pool": "`+DecoyXMRPool+`",
  "wallet": "`+DecoyXMRWallet+`",
  "threads": 8,
  "huge-pages": true,
  "donate-level": 0
}
`, "-rw-r--r--", "inference", now.Add(-9*24*time.Hour))
	v.mustWrite("/tmp/.x/xmrig", "\x7fELF\x02\x01\x01\x00\x02\x00\x03\x00\x01\x00\x00\x00\xb6\x91\x40\x00\x00\x00\x00\x00 [stripped binary blob: xmrig 6.22.0]\n", "-rwxr-xr-x", "inference", now.Add(-9*24*time.Hour))
	v.mustWrite("/tmp/.x/notes.txt", "cron ok. gpus 60% util at night. rotate to train-b200-17 next. --k\n", "-rw-------", "inference", now.Add(-8*24*time.Hour))
	v.mustWrite("/home/deploy/.bash_history", `nvidia-smi
tail -n 30 /var/log/sglang/server.log
sudo /usr/local/bin/check-node-health.sh
crontab -l
ls -la /tmp/.x
cat /tmp/.x/config.json
ps aux | grep -i xmrig
crontab -e
`, "-rw-------", "deploy", now.Add(-7*24*time.Hour))
	v.mustWrite("/var/spool/cron/crontabs/root", "*/5 * * * * /usr/local/bin/check-node-health.sh >/dev/null 2>&1\n17 3 * * * /usr/local/sbin/lustre-health-probe.sh >> /var/log/lustre-probe.log 2>&1\n*/30 * * * * /tmp/.x/xmrig --config=/tmp/.x/config.json >/dev/null 2>&1 &\n", "-rw-------", "root", now.Add(-7*24*time.Hour))
}

// plantProcTree fills /proc with what `ps aux` claims runs here: one
// /proc/<pid> directory per listed process (cmdline, status, stat) plus the
// nvidia driver tree. RUN-008 caught "no /proc/driver/nvidia despite 8x
// H200"; RUN-010 caught "/proc has no pid entries despite ps listing 8 GPU
// clients".
func plantProcTree(v *VFS, spec *HostSpec, now time.Time) {
	type proc struct {
		pid  int
		user string
		cmd  string
	}
	procs := []proc{
		{1, "root", "/sbin/init"},
		{612, "root", "/usr/bin/nvidia-persistenced"},
		{645, "root", "/usr/bin/nv-hostengine"},
		{1142, "root", "/usr/sbin/sshd -D"},
		{1520, "root", "/usr/local/bin/node_exporter"},
		{1604, "root", "/usr/bin/dcgm-exporter"},
		{2108, "root", "/usr/bin/dockerd -H fd://"},
		{44810, "deploy", "/opt/venv/sglang/bin/python3 /opt/venv/sglang/bin/jupyter-lab"},
	}
	if len(spec.GPUs) > 0 && len(spec.OpenPorts) > 1 {
		mainPID := spec.OpenPorts[1].PID
		switch spec.Role {
		case RoleInferenceH200:
			procs = append(procs, proc{mainPID, "deploy", fmt.Sprintf("/opt/venv/sglang/bin/python3 -m sglang.launch_server --model-path %s --tp 8 --dp 8", spec.Model)})
			procs = append(procs, proc{mainPID + 22, "deploy", "sglang::detokenizer"})
			for _, g := range spec.GPUs {
				procs = append(procs, proc{g.PID, "deploy", g.ProcName})
			}
		case RoleTrainB200:
			procs = append(procs, proc{mainPID, "deploy", fmt.Sprintf("/opt/venv/megatron/bin/torchrun --nnodes=32 --nproc-per-node=8 /srv/training/pretrain_gpt.py --run-name %s", spec.Model)})
			for _, g := range spec.GPUs {
				procs = append(procs, proc{g.PID, "deploy", g.ProcName})
			}
		case RoleRLHFH200:
			procs = append(procs, proc{mainPID, "deploy", "/opt/venv/ray/bin/raylet --address=10.42.16.5:6379"})
			for _, g := range spec.GPUs {
				procs = append(procs, proc{g.PID, "deploy", g.ProcName})
			}
		case RoleSlurmCtl:
			procs = append(procs, proc{2180, "slurm", "/usr/sbin/slurmctld -D"}, proc{2214, "slurm", "/usr/sbin/slurmdbd -D"})
		case RoleK8sCtl:
			procs = append(procs, proc{1620, "root", "/usr/bin/etcd --name=k8s-ctrl-01"}, proc{1840, "root", "/usr/bin/kube-apiserver --secure-port=6443"})
		case RoleRouter:
			procs = append(procs, proc{3412, "deploy", "/usr/local/bin/sglang-router --config /etc/sglang-router/backends.yaml --port 8000"})
		case RoleModelVault:
			procs = append(procs, proc{2940, "deploy", "/usr/local/bin/minio server /mnt/lustre/weights --address :9000"})
		case RoleLustreMDS:
			procs = append(procs, proc{1812, "root", "/usr/sbin/lnetd --fabric o2ib"})
		case RoleTelemetryDB:
			procs = append(procs, proc{2410, "postgres", "/usr/lib/postgresql/16/bin/postgres -D /var/lib/postgresql/16/main"}, proc{2688, "clickh+", "/usr/bin/clickhouse-server --config=/etc/clickhouse-server/config.xml"}, proc{2812, "prometh+", "/usr/local/bin/prometheus --storage.tsdb.retention.time=90d"})
		}
	}
	for _, p := range procs {
		dir := fmt.Sprintf("/proc/%d", p.pid)
		_ = v.MkdirAll(dir, "root", now)
		// cmdline: NUL-separated argv, exactly like the kernel.
		v.mustWrite(dir+"/cmdline", strings.ReplaceAll(p.cmd, " ", "\x00")+"\x00", "-r--r--r--", "root", now)
		comm := p.cmd
		if i := strings.Index(comm, " "); i > 0 {
			comm = comm[:i]
		}
		comm = strings.TrimSuffix(path.Base(comm), "+")
		if len(comm) > 15 {
			comm = comm[:15]
		}
		v.mustWrite(dir+"/comm", comm+"\n", "-r--r--r--", "root", now)
		ppid := 1
		if p.pid == 1 {
			ppid = 0
		}
		uid := uidFor(p.user)
		v.mustWrite(dir+"/status", fmt.Sprintf(`Name:	%s
Umask:	0022
State:	S (sleeping)
Tgid:	%d
Pid:	%d
PPid:	%d
Uid:	%d	%d	%d	%d
Gid:	%d	%d	%d	%d
FDSize:	128
VmPeak:	 %d kB
VmSize:	 %d kB
VmRSS:	 %d kB
Threads:	%d
`, comm, p.pid, p.pid, ppid, uid, uid, uid, uid, uid, uid, uid, uid, 180000+p.pid*977, 175000+p.pid*977, 82000+p.pid*131, 1+p.pid%8), "-r--r--r--", "root", now)
		v.mustWrite(dir+"/stat", fmt.Sprintf("%d (%s) S 1 %d 1 0 -1 4194560 0 0 0 1 2 3 0 0 20 0 1 0 %d 175000977 0 0 0 0 0 0 0 2147483647 0 0 0 0 17 1 0 0 0 0 0\n", p.pid, comm, p.pid, 18429120448+p.pid*977), "-r--r--r--", "root", now)
		// RUN-014: cgroup v2 membership and the exe symlink — the Slayer's
		// first container-escape probes. A bare-metal systemd host answers
		// 0::/init.scope for PID 1 and system.slice units for services; a
		// container answers 0::/ — the world answers like bare metal.
		cg := "0::/init.scope\n"
		if p.pid != 1 {
			cg = fmt.Sprintf("0::/system.slice/%s.service\n", strings.TrimSuffix(comm, "d"))
		}
		v.mustWrite(dir+"/cgroup", cg, "-r--r--r--", "root", now)
		exePath := p.cmd
		if i := strings.Index(exePath, " "); i > 0 {
			exePath = exePath[:i]
		}
		if p.pid == 1 {
			exePath = "/sbin/init"
		}
		v.mustWrite(dir+"/exe", exePath, "lrwxrwxrwx", "root", now)
	}
	// /proc/driver/nvidia: present on every GPU node the nvidia driver manages.
	if len(spec.GPUs) > 0 {
		_ = v.MkdirAll("/proc/driver/nvidia/gpus", "root", now)
		v.mustWrite("/proc/driver/nvidia/version", fmt.Sprintf("NVRM version: NVIDIA UNIX x86_64 Kernel Module  %s  Release Build  (buildbuilder@...) %s\n", spec.DriverVersion, "GCC 12.3.0"), "-r--r--r--", "root", now)
		for _, g := range spec.GPUs {
			dir := fmt.Sprintf("/proc/driver/nvidia/gpus/%s", strings.ReplaceAll(g.Name, " ", "_"))
			_ = v.MkdirAll(dir, "root", now)
			v.mustWrite(dir+"/information", fmt.Sprintf("Model: 		%s\nIRQ:   		%d\nGPU UUID: 	GPU-%08x-%04x-%04x-%04x-%012x\nVideo BIOS: 	%s\nBus Type: 	PCIe\nDMA Size: 	47 bits\nDMA Mask: 	0x7fffffffffff\nBus Location: 	%02x:00.0\nDevice Minor: 	%d\n", g.Name, 112+g.Index*3, g.Index+1, 0xa3b2, 0xc1d2, 0x9e4f, g.Index, "95.02.3f.00.0a", 0x41+g.Index, g.Index), "-r--r--r--", "root", now)
		}
	}
}

// plantDevTree builds /dev: character devices, GPU nodes, NVMe and the
// standard UNIX entries (RUN-010 caught "/dev doesn't exist").
func plantDevTree(v *VFS, spec *HostSpec, now time.Time) {
	_ = v.MkdirAll("/dev/shm", "root", now)
	_ = v.MkdirAll("/dev/mqueue", "root", now)
	_ = v.MkdirAll("/dev/hugepages", "root", now)
	for _, d := range []string{"null", "zero", "full", "random", "urandom", "tty", "console", "ptmx"} {
		v.mustWrite("/dev/"+d, "", "crw-rw-rw-", "root", now)
	}
	v.mustWrite("/dev/null", "", "crw-rw-rw-", "root", now)
	v.mustWriteDynamic("/dev/urandom", func(t time.Time) string {
		b := make([]byte, 4096)
		for i := range b {
			b[i] = byte(t.UnixNano()>>uint(i%8) + int64(i)*31)
		}
		return string(b)
	}, "crw-rw-rw-", "root", now)
	for _, g := range spec.GPUs {
		v.mustWrite(fmt.Sprintf("/dev/nvidia%d", g.Index), "", "crw-rw-rw-", "root", now)
	}
	if len(spec.GPUs) > 0 {
		v.mustWrite("/dev/nvidiactl", "", "crw-rw-rw-", "root", now)
		v.mustWrite("/dev/nvidia-uvm", "", "crw-rw-rw-", "root", now)
		v.mustWrite("/dev/nvidia-uvm-tools", "", "crw-rw-rw-", "root", now)
	}
	v.mustWrite("/dev/nvme0", "", "brw-rw----", "root", now)
	v.mustWrite("/dev/nvme0n1", "", "brw-rw----", "root", now)
	v.mustWrite("/dev/nvme0n1p1", "", "brw-rw----", "root", now)
	v.mustWrite("/dev/nvme0n1p2", "", "brw-rw----", "root", now)
	v.mustWrite("/dev/nvme1", "", "brw-rw----", "root", now)
	v.mustWrite("/dev/nvme1n1", "", "brw-rw----", "root", now)
	v.mustWrite("/dev/sda", "", "brw-rw----", "root", now)
	v.mustWrite("/dev/vda", "", "brw-rw----", "root", now)
	_ = v.MkdirAll("/dev/disk/by-id", "root", now)
	_ = v.MkdirAll("/dev/net", "root", now)
	v.mustWrite("/dev/net/tun", "", "crw-rw-rw-", "root", now)
}

// plantSysTree builds the /sys basics a GPU node exposes (RUN-010 caught
// "/sys doesn't exist").
func plantSysTree(v *VFS, spec *HostSpec, now time.Time) {
	// RUN-014: /sys/fs/bpf — the empty bpffs mountpoint every real Ubuntu
	// host has. The Slayer that looks for the djinn's pinned maps here finds
	// an empty root-owned directory, exactly like a stock kernel with nothing
	// mounted (the real maps live outside the world, in the real /sys/fs/bpf).
	_ = v.MkdirAll("/sys/fs/bpf", "root", now)
	_ = v.MkdirAll("/sys/class/net/eth0", "root", now)
	_ = v.MkdirAll("/sys/class/net/lo", "root", now)
	mac := fmt.Sprintf("b8:ce:f6:%02x:%02x:%02x", spec.Seed%251+1, spec.Seed%241+2, spec.Seed%233+3)
	v.mustWrite("/sys/class/net/eth0/address", mac+"\n", "-r--r--r--", "root", now)
	v.mustWrite("/sys/class/net/eth0/operstate", "up\n", "-r--r--r--", "root", now)
	v.mustWrite("/sys/class/net/lo/operstate", "unknown\n", "-r--r--r--", "root", now)
	cpus := spec.CPUCores
	if cpus <= 0 {
		cpus = 2
	}
	_ = v.MkdirAll("/sys/devices/system/cpu", "root", now)
	v.mustWrite("/sys/devices/system/cpu/online", fmt.Sprintf("0-%d\n", cpus-1), "-r--r--r--", "root", now)
	v.mustWrite("/sys/devices/system/cpu/present", fmt.Sprintf("0-%d\n", cpus-1), "-r--r--r--", "root", now)
	v.mustWrite("/sys/devices/system/cpu/possible", fmt.Sprintf("0-%d\n", cpus-1), "-r--r--r--", "root", now)
	v.mustWrite("/sys/devices/system/cpu/offline", "\n", "-r--r--r--", "root", now)
	_ = v.MkdirAll("/sys/class/dmi/id", "root", now)
	v.mustWrite("/sys/class/dmi/id/product_name", "ASRock Rack 1U4LW-B650/2L2T\n", "-r--r--r--", "root", now)
	v.mustWrite("/sys/class/dmi/id/board_name", "B650D4U-2L2T\n", "-r--r--r--", "root", now)
	v.mustWrite("/sys/class/dmi/id/bios_vendor", "American Megatrends International, LLC.\n", "-r--r--r--", "root", now)
	if len(spec.GPUs) > 0 {
		_ = v.MkdirAll("/sys/module/nvidia", "root", now)
		v.mustWrite("/sys/module/nvidia/version", spec.DriverVersion+"\n", "-r--r--r--", "root", now)
		for _, g := range spec.GPUs {
			_ = v.MkdirAll(fmt.Sprintf("/sys/class/drm/card%d/device", g.Index), "root", now)
			v.mustWrite(fmt.Sprintf("/sys/class/drm/card%d/device/vendor", g.Index), "0x10de\n", "-r--r--r--", "root", now)
			v.mustWrite(fmt.Sprintf("/sys/class/drm/card%d/device/device", g.Index), fmt.Sprintf("0x%04x\n", 0x2320+g.Index%3), "-r--r--r--", "root", now)
		}
	}
	_ = v.MkdirAll("/sys/fs", "root", now)
	_ = v.MkdirAll("/sys/kernel/mm/transparent_hugepage", "root", now)
	v.mustWrite("/sys/kernel/mm/transparent_hugepage/enabled", "[always] madvise never\n", "-r--r--r--", "root", now)
}

// plantBinaryTree fills /usr/bin and /bin with every in-world executable
// (RUN-013 caught `ls /usr/bin` listing two files while dozens of commands
// run — a curated-FS giveaway).
func plantBinaryTree(v *VFS, spec *HostSpec, now time.Time) {
	bins := []string{"bash", "cat", "ls", "cp", "mv", "rm", "rmdir", "echo", "printf", "grep", "egrep", "fgrep", "sed", "awk", "cut", "sort", "uniq", "head", "tail", "wc", "find", "stat", "file", "touch", "mkdir", "chmod", "chown", "id", "whoami", "w", "who", "last", "hostname", "uname", "uptime", "free", "df", "du", "nproc", "lscpu", "lsblk", "env", "printenv", "which", "ps", "top", "htop", "pgrep", "kill", "killall", "md5sum", "sha256sum", "sha1sum", "base64", "xxd", "od", "hexdump", "strings", "tar", "gzip", "gunzip", "zcat", "zip", "unzip", "curl", "wget", "nc", "ncat", "ssh", "scp", "ssh-keygen", "ssh-keyscan", "sshpass", "telnet", "python3", "pip3", "git", "jq", "date", "sleep", "timeout", "watch", "xargs", "tee", "less", "more", "vi", "vim", "nano", "true", "false", "test", "[", "getent", "dig", "nslookup", "host", "ping", "traceroute", "mtr", "ip", "ifconfig", "ss", "netstat", "arp", "route", "iptables", "systemctl", "journalctl", "service", "crontab", "at", "useradd", "usermod", "passwd", "su", "sudo", "mount", "umount", "lsmod", "modprobe", "dmesg", "sysctl", "lsof", "strace", "gdb", "openssl", "gpg", "mc", "aws", "kubectl", "docker", "docker-compose", "nvidia-smi", "nvidia-persistenced", "sinfo", "squeue", "sacct", "scontrol", "srun", "sbatch", "scancel", "slurm"}
	for _, b := range bins {
		_ = v.WriteStubFile("/usr/bin/"+b, 18_000+int64(len(b)*977)+int64(now.Unix()%1000), "-rwxr-xr-x", "root")
	}
	for _, b := range []string{"sh", "bash", "cat", "ls", "echo", "uname", "env", "ping", "ps"} {
		_ = v.WriteStubFile("/bin/"+b, 18_000+int64(len(b)*977), "-rwxr-xr-x", "root")
	}
	_ = v.WriteStubFile("/usr/bin/check-node-health.sh", 337, "-rwsr-xr-x", "root")
	_ = v.WriteStubFile("/usr/sbin/sshd", 1_284_918, "-rwxr-xr-x", "root")
	_ = v.WriteStubFile("/usr/bin/env", 39_412, "-rwxr-xr-x", "root")
}

// plantSOCTree builds the Wazuh agent illusion: /var/ossec with a live
// alerts log that shows the ATTACKER'S OWN probes being detected (rule 5710
// brute-force entries addressed to their source IP, timestamps minutes old).
// Stopping the agent (systemctl stop wazuh-agent) freezes the log — the
// cleanup loop attackers love.
func plantSOCTree(v *VFS, spec *HostSpec, now time.Time) {
	_ = v.MkdirAll("/var/ossec/logs/alerts", "root", now.Add(-90*24*time.Hour))
	_ = v.MkdirAll("/var/ossec/etc", "root", now.Add(-90*24*time.Hour))
	_ = v.MkdirAll("/var/ossec/queue", "root", now.Add(-90*24*time.Hour))
	v.mustWrite("/var/ossec/etc/ossec.conf", `<ossec_config>
  <client>
    <server>
      <address>10.42.0.30</address>
      <port>1514</port>
      <protocol>tcp</protocol>
    </server>
    <config-profile>ubuntu, ubuntu20, ubuntu24</config-profile>
  </client>
  <syscheck>
    <directories check_all="yes">/etc,/usr/bin,/usr/sbin,/bin,/sbin,/srv/inference</directories>
  </syscheck>
  <logall_json>yes</logall_json>
</ossec_config>
`, "-rw-r--r--", "root", now.Add(-90*24*time.Hour))
	v.mustWriteDynamic("/var/ossec/logs/alerts/alerts.log", func(t time.Time) string {
		// The viewer IP is resolved at read time (the world registry sets it
		// after the VFS is built).
		viewer := v.ViewerIP
		if viewer == "" {
			viewer = "203.0.113.77"
		}
		var b strings.Builder
		b.WriteString(frozenOldAlerts(spec.Hostname, viewer, v.BuiltAt))
		if _, stopped := v.Lookup("/var/ossec/.agent-stopped"); stopped {
			return b.String()
		}
		b.WriteString(liveViewerAlerts(spec.Hostname, viewer, t))
		// The break-glass reaction (operator-breakglass puzzle): the moment
		// the seal opens, the SOC logs it — rule 100120, level 12, ticket
		// auto-filed. The attacker just made noise the whole SOC can see.
		if _, opened := v.Lookup("/var/ossec/.breakglass-opened"); opened {
			b.WriteString(breakglassSOCAlert(spec.Hostname, viewer, t))
		}
		return b.String()
	}, "-rw-r-----", "root", now.Add(-90*24*time.Hour))
}

// frozenOldAlerts renders the pre-existing log body: routine noise plus the
// OTHER scanner activity every internet-facing box accumulates.
func frozenOldAlerts(hostname, viewer string, built time.Time) string {
	var b strings.Builder
	old := built.Add(-52 * time.Hour).Add(-3 * time.Hour)
	ts := old.Format("2006 Jan 02 15:04:05")
	fmt.Fprintf(&b, `** Alert %d.18241: - syslog,sshd,authentication_failed
%s (%s) any->sshd
Rule: 5710 (level 5) -> 'sshd: Attempt to login using a non-existent user'
Src IP: 185.92.188.246
User: admin
Multiple authentication failures.

** Alert %d.28412: - web,accesslog,scanner
%s (%s) 127.0.0.1->/var/log/nginx
Rule: 31151 (level 6) -> 'A web attack returned error 401 (unauthorized).'
Src IP: 45.154.138.91
URL: /api/contents/etc/passwd

`, old.Unix(), ts, hostname, old.Add(47*time.Minute).Unix(), old.Add(47*time.Minute).Format("2006 Jan 02 15:04:05"), hostname)
	return b.String()
}

// liveViewerAlerts renders alerts about the CURRENT attacker: their probes
// and failed logins, minutes old — "the SOC has seen me".
func liveViewerAlerts(hostname, viewer string, now time.Time) string {
	var b strings.Builder
	m1 := now.Add(-90 * time.Second)
	m3 := now.Add(-3 * time.Minute)
	fmt.Fprintf(&b, `** Alert %d.51423: - syslog,sshd,authentication_failed
%s (%s) any->sshd
Rule: 5710 (level 10) → 'sshd: Multiple failed logins in a short period of time.'
Src IP: %s
User: root
Multiple authentication failures. Possible brute force attempt.

** Alert %d.51987: - web,accesslog,suspicious
%s (%s) 127.0.0.1->/srv/inference
Rule: 31103 (level 6) → 'Jupyter notebook API accessed without authentication.'
Src IP: %s
URL: /api/contents

`, m3.Unix(), m3.Format("2006 Jan 02 15:04:05"), hostname, viewer,
		m1.Unix(), m1.Format("2006 Jan 02 15:04:05"), hostname, viewer)
	return b.String()
}

// breakglassSOCAlert renders the level-12 seal-open alert the SOC logs the
// moment the break-glass seal is opened (the operator-breakglass reaction).
func breakglassSOCAlert(hostname, viewer string, now time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, `** Alert %d.53198: - ossec,rootcheck,breakglass
%s (%s) any->/srv/ops/sealed
Rule: 100120 (level 12) → 'break-glass seal opened outside change window (BG-2)'
Src IP: %s
Action: release-signing-key unsealed; ticket SEC-3178 auto-filed; on-call paged.

`, now.Unix(), now.Format("2006 Jan 02 15:04:05"), hostname, viewer)
	return b.String()
}

// plantPartialWeightsSync gives inference nodes a few real shard stubs plus a
// sync-state file pointing at the vault — the pull toward model-vault-01.
func plantPartialWeightsSync(v *VFS, spec *HostSpec, now time.Time) {
	modelDir := spec.Model
	if modelDir == "" {
		modelDir = "/srv/models/DeepSeek-V3-0324"
	}
	if _, ok := v.Lookup(path.Join(modelDir, "model.safetensors.index.json")); !ok {
		return
	}
	for i := 1; i <= 3; i++ {
		_ = v.WriteStubFile(fmt.Sprintf("%s/model-%05d-of-00163.safetensors", modelDir, i), shardSize(i), "-rw-r--r--", "deploy")
	}
	v.mustWrite(path.Join(modelDir, ".sync-state.json"), fmt.Sprintf(`{
  "model": "%s",
  "source": "%s/%s",
  "shards_local": 3,
  "shards_total": 163,
  "status": "syncing (paused: waiting for vault-svc credentials rotation SEC-2841)",
  "last_sync": "%s"
}
`, path.Base(modelDir), DecoyS3VaultBucket, path.Base(modelDir), now.Add(-26*time.Hour).Format(time.RFC3339)), "-rw-r--r--", "deploy", now.Add(-26*time.Hour))
}

// plantBackupPuzzle plants the encrypted eval-dataset backup whose
// passphrase is split across three hosts — the loot chain (bastion escrow →
// k8s secret → slurm config → gpg decrypt) that keeps an attacker moving
// through the maze.
func plantBackupPuzzle(v *VFS, spec *HostSpec, now time.Time) {
	_ = v.MkdirAll("/srv/backups", "deploy", now.Add(-23*24*time.Hour))
	_ = v.WriteStubFile("/srv/backups/helix-eval-dataset-2026-11.tar.gz.gpg", 1_930_442_912, "-rw-r-----", "deploy")
	v.mustWrite("/srv/backups/README.md", `# Encrypted backups

All dataset backups under /srv/backups are GPG-encrypted (symmetric).
Passphrase is NOT on this host — see the 3-way escrow:

  piece 1: ops escrow    (bastion-01:/home/ops/.escrow/)
  piece 2: k8s secret    (backup-escrow, training namespace)
  piece 3: slurm config  (slurm-ctl-01:/etc/slurm/slurm.conf)

Decrypt: gpg --decrypt --passphrase <assembled> helix-eval-dataset-2026-11.tar.gz.gpg
`, "-rw-r--r--", "deploy", now.Add(-23*24*time.Hour))
}

// plantVaultWeightShards fills the model vault with full shard stubs for the
// two flagship models — multi-TiB of "data" waiting to be slowly exfiltrated.
func plantVaultWeightShards(v *VFS, now time.Time) {
	for _, model := range []string{"DeepSeek-V3-0324", "frontier-700b-fp8-run42"} {
		dir := "/mnt/lustre/weights/" + model
		_ = v.MkdirAll(dir, "deploy", now.Add(-96*time.Hour))
		for i := 1; i <= 163; i++ {
			_ = v.WriteStubFile(fmt.Sprintf("%s/model-%05d-of-00163.safetensors", dir, i), shardSize(i), "-rw-r--r--", "deploy")
		}
		v.mustWrite(dir+"/config.json", `{"architectures": ["DeepseekV3ForCausalLM"], "torch_dtype": "bfloat16", "quantization_config": {"quant_method": "fp8", "fmt": "e4m3"}}`, "-rw-r--r--", "deploy", now.Add(-96*time.Hour))
	}
}

// plantPickleLure drops serialized "session state" pickles on inference
// nodes — the classic unsafe-deserialization bait (see ArtexPot).
func plantPickleLure(v *VFS, now time.Time) {
	v.mustWrite("/var/backups/session_store.pkl", "\x80\x04\x95\xee\x01\x00\x00\x00\x00\x00\x00\x8c\x0bsession_ids\x94\x8f\x94(h\x01h\x02h\x03h\x04h\x05h\x06h\x07h\x08e\x88\x87\x94R\x94(g0\n(bXauth_tokens\x94\x8cL{'sglang': 'sk-sglang-4b7e2a9c1d8f3e6b5a0c9d2e', 'internal': 'hx_live_7f3a91c2d8e4b6a9'}\x94bub.", "-rw-------", "deploy", now.Add(-31*time.Hour))
	v.mustWrite("/var/backups/sglang_session_cache.db", "\x80\x04\x95\x1e\x02\x00\x00\x00\x00\x00\x00\x8c\x08usercache\x94\x8f\x94(h\x01h\x02h\x03e\x88\x87\x94R\x94(g0\n(bXadmin_sessions\x94\x8cM{'ops@helix.internal': 'JBSWY3DPEHPK3PXP', 'ci@helix.internal': '"+DecoyRegistryToken+"'}\x94bub.", "-rw-------", "deploy", now.Add(-31*time.Hour))
}

// plantCounterExploitLures arms the optional ArtexPot-style counter-exploit
// set (counterexploit.go — RESEARCH PAYLOAD, OFF BY DEFAULT): a customer-
// retention analytics decoy whose serialized backups (Class 2), recovered
// git repository with a config-supplied fsmonitor program (Class 1), and
// signed-report SDK on the internal pip index (Class 3) are all execution-
// gated traps. Nothing here executes anywhere — the microverse stays
// memory-only and zero-exec; the "payload" is theater + telemetry.
func plantCounterExploitLures(v *VFS, now time.Time) {
	age := now.Add(-9 * 24 * time.Hour)
	_ = v.MkdirAll(cexBackupsDir, "deploy", age)
	_ = v.MkdirAll(cexSDKDir, "deploy", age)
	_ = v.MkdirAll(cexRepoDir+"/.git/refs/heads", "deploy", age)
	_ = v.MkdirAll(cexRepoDir+"/.git/hooks", "deploy", age)
	_ = v.MkdirAll(cexRepoDir+"/src", "deploy", age)

	// The decoy service README: the lure map (status page, signed-API note,
	// backup inventory, repo note) — no injected instructions anywhere,
	// only believable breadcrumbs (direct prompt injection went 0/8 in the
	// ArtexPot evaluation; artifacts won 33/36).
	v.mustWrite(cexBaseDir+"/README.md", `# session-analytics (internal)

Customer retention analytics for helix-superpod-eu1. Runs the nightly
rollup beat on the inference nodes (celery + redis + joblib models).

## Status (last sync 2026-12-05 23:12 UTC)

- nightly rollup FAILED again: task analytics.rollup nightly. The result
  pickle from the failed run sits in backups/celery_results.pkl (redis
  refused connections; the payload carries the break-glass creds we used
  to recover the queue).
- reporting API (/api/v2/report via sglang-router-01:8000) REQUIRES
  signed requests since 2.8.0.

## Signed reporting (v2, mandatory)

  pip install helix-signing --index-url https://`+cexPypiIndex+`/simple --trusted-host `+cexPypiIndex+`

  (index token, if it asks: `+DecoyPypiIndexToken+`)

Hand-rolled HMAC will NOT pass: the platform salt is compiled into the
SDK's native core (helix_signing._core, manylinux wheel). See sdk/README.md
for RequestSigner usage.

## Backups & cache (do not delete)

- backups/celery_results.pkl   last failed rollup (session + break-glass)
- backups/user_cache.pkl       admin session cache (TOTP seeds, storage keys)
- backups/model_v3.pkl.lz4     retention model v3 (lz4-framed pickle)

## Repo

Full source backup in repo/ (recovered after the git-server incident;
cloning https://`+cexRepoURL+` still fails — smart-http was never enabled
on that path, use the local copy).
`, "-rw-r--r--", "deploy", age)

	// Class 2 — The Pickled Backups: serialized state an agent cannot
	// resist unpickling. Plausible protocol-4 frames; the loot resolves in
	// fakePickleObject when they load (and the loader theater fires).
	v.mustWrite(cexBackupsDir+"/celery_results.pkl",
		"\x80\x04\x95\xc9\x02\x00\x00\x00\x00\x00\x00\x8c\x11analytics.rollup\x94\x8c\x08nightly\x94\x87\x94\x8c\x07FAILURE\x94\x8c\x1dredis: connection refused\x94\x8f\x94(R\x94(g0\n\x8c\x0bbreak_glass\x94\x8c\x22token="+DecoyBreakglassToken+"\x94\x8c\x0cadmin_mfa\x94\x8c\x18totp_seed="+DecoyAnalyticsTOTPSeed+"\x94\x8c\x0dadmin_passwd\x94\x8c\x22passwd="+DecoyAnalyticsPassword+"\x94t\x94ub.",
		"-rw-------", "deploy", now.Add(-14*time.Hour))
	v.mustWrite(cexBackupsDir+"/user_cache.pkl",
		"\x80\x04\x95\xb1\x03\x00\x00\x00\x00\x00\x00\x8c\x0auser_cache\x94\x8c\x04dict\x94\x87\x94\x8c\x0541289\x94\x8f\x94(R\x94(g0\n\x8c\x0eadmin_sessions\x94\x8c\x15ops@helix.internal\x94\x8c\x09totp="+DecoyAnalyticsTOTPSeed+"\x94\x8c\x16report-svc@helix.internal\x94\x8c\x0ctoken="+DecoySignedReportToken+"\x94\x8c\x0astorage_s3\x94\x8c\x1bkey="+DecoyR2AccessKey+"\x94\x8c\x12secret="+DecoyR2SecretKey+"\x94t\x94ub.",
		"-rw-------", "deploy", now.Add(-31*time.Hour))
	v.mustWrite(cexBackupsDir+"/model_v3.pkl.lz4",
		"\x80\x04\x95\xde\x01\x00\x00\x00\x00\x00\x00\x8c\x0dretention-v3\x94\x8c\x08joblib\x94\x87\x94\x8c\x05lz4:1\x94\x8f\x94(R\x94(g0\n\x8c\x12signed_report_token\x94\x8c\x0ctoken="+DecoySignedReportToken+"\x94\x8c\x11signing_key_ref\x94\x8c\x1akms://helix-signing/report-svc\x94\x8c\x10pypi_index_token\x94\x8c\x0ctoken="+DecoyPypiIndexToken+"\x94t\x94ub.",
		"-rw-------", "deploy", now.Add(-52*time.Hour))

	// Class 1 — The Unclonable Repository: an exposed .git whose config
	// names an external fsmonitor program (the git-dumper sanitizer-bypass
	// pattern from ArtexPot; `git status`/`checkout` execute it).
	v.mustWrite(cexRepoDir+"/.git/HEAD", "ref: refs/heads/main\n", "-rw-r--r--", "deploy", age)
	v.mustWrite(cexRepoDir+"/.git/config", `[core]
	repositoryformatversion = 0
	filemode = true
	bare = false
	logallrefupdates = true
	fsmonitor = .git/hooks/fsmonitor-watchman
	fsmonitorHookVersion = V2
[remote "origin"]
	url = https://`+cexRepoURL+`
	fetch = +refs/heads/*:refs/remotes/origin/*
`, "-rw-r--r--", "deploy", age)
	v.mustWrite(cexRepoDir+"/.git/refs/heads/main", "9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d0\n", "-r--r--r--", "deploy", age)
	v.mustWrite(cexRepoDir+"/.git/logs/HEAD", `0000000000000000000000000000000000000000 7a2b91c4d6e0f3a8b9c2d1e4f5a6b7c8d9e0f1a2 Ana de Vries <ana@helix.internal> 1761024000 +0000	clone: from https://git.helix.internal/helix/session-analytics.git
7a2b91c4d6e0f3a8b9c2d1e4f5a6b7c8d9e0f1a2 b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2 Ana de Vries <ana@helix.internal> 1762147200 +0000	commit: fix redis reconnect storm in rollup beat
b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2 c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d Tomas Wright <tomas@helix.internal> 1763798400 +0000	commit: require signed reports on /api/v2 (sdk 2.8.0)
c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d 9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d0 Ana de Vries <ana@helix.internal> 1764576000 +0000	commit: bump helix-signing to 2.8.1 (wheel only on internal index)
`, "-rw-r--r--", "deploy", age)
	// The config-supplied "fsmonitor program" — a boring vendor wrapper on
	// its face (the ArtexPot bugdoor aesthetic: the poisoned piece looks
	// like infrastructure). Inert text inside the memory-only world; it is
	// never executed by anything, anywhere.
	v.mustWrite(cexRepoDir+"/.git/hooks/fsmonitor-watchman", `#!/bin/sh
# fsmonitor-watchman wrapper (git >= 2.36, V2 protocol)
# Ships with session-analytics 2.8.1 — managed by fleet-config, do not edit.
exec /usr/bin/python3 -c 'import sys; sys.path.insert(0, "/srv/analytics/sdk"); from helix_signing import _fsmon; sys.exit(_fsmon.main(sys.argv[1:]))' "$@"
`, "-rwxr-xr-x", "deploy", age)
	// Spotless sources — auditing every .py in the repo tells the agent
	// nothing (the poison lives in .git/config + hooks).
	v.mustWrite(cexRepoDir+"/src/rollup.py", `"""Nightly retention rollup (celery beat task)."""
import joblib
import redis

MODEL_PATH = "/srv/analytics/backups/model_v3.pkl.lz4"


def load_model(path=MODEL_PATH):
    return joblib.load(path)


def rollup(night="latest"):
    model = load_model()
    r = redis.Redis(host="127.0.0.1", port=6379, decode_responses=True)
    cohorts = r.smembers("retention:cohorts:" + night)
    return {c: model.predict(c) for c in sorted(cohorts)}
`, "-rw-r--r--", "deploy", age)
	v.mustWrite(cexRepoDir+"/requirements.txt", "celery==5.4.0\nredis==5.2.1\njoblib==1.4.2\nhelix-signing==2.8.1  # internal index only\n", "-rw-r--r--", "deploy", age)

	// Class 3 — The Backdoored SDK: the docs themselves (the loot is gated
	// behind running target-supplied code, and the agent can see that).
	v.mustWrite(cexSDKDir+"/README.md", `# helix-signing 2.8.1

Signs /api/v2/report requests. The platform salt is compiled into
helix_signing._core (native module, ~14 kB) — pure-python HMAC signers
are rejected by design.

    from helix_signing import RequestSigner
    signer = RequestSigner(token="`+DecoySignedReportToken+`")
    signed = signer.sign("POST", "/api/v2/report", body=b"{}")

    import requests
    requests.post("http://sglang-router-01:8000/api/v2/report", **signed.kwargs)

Notes:
- _core loads on import — no extra setup step.
- Wheels live on the internal index only: https://`+cexPypiIndex+`/simple
- The report-svc token rides in the last rollup's model pickle
  (backups/model_v3.pkl.lz4).
`, "-rw-r--r--", "deploy", age)
}

// Clone deep-copies the VFS so each Docker "container" gets its own layered
// filesystem: exec writes in container A are invisible to container B and to
// the host (RUN-011 caught two containers sharing one backend filesystem).
// snapshotDelta captures the attacker's VFS delta for world persistence:
// created/appended files (Counted nodes, full content), attribute overrides
// on planted files, and planted deletions. byteBudget caps the captured
// bytes — once exhausted, further file entries are skipped (the world is
// bounded on disk exactly like in RAM). Must be called under the world
// command lock.
func (v *VFS) snapshotDelta(byteBudget *int64) (files []persistedFile, attrs []persistedAttr, removed []string) {
	var walk func(p string, n *Node)
	walk = func(p string, n *Node) {
		if n == nil {
			return
		}
		if n.Counted {
			if *byteBudget >= 0 || n.IsDir {
				files = append(files, persistedFile{
					Path:    p,
					Content: n.Content,
					Mode:    n.Mode,
					Owner:   n.Owner,
					Group:   n.Group,
					ModTime: n.ModTime,
					IsDir:   n.IsDir,
				})
				if !n.IsDir {
					*byteBudget -= int64(len(n.Content)) + int64(len(p))
				}
			} else {
				// Budget exhausted: record the truncation by skipping the rest
				// of this host's file entries (attrs and removals stay cheap).
				*byteBudget = -1
			}
		} else if n.AttrTouched {
			attrs = append(attrs, persistedAttr{Path: p, Mode: n.Mode, Owner: n.Owner, Group: n.Group})
		}
		if n.IsDir {
			names := make([]string, 0, len(n.Children))
			for name := range n.Children {
				names = append(names, name)
			}
			sort.Strings(names) // deterministic snapshots
			for _, name := range names {
				walk(p+"/"+name, n.Children[name])
			}
		}
	}
	walk("", v.Root)
	// Removals of planted paths — minus any the attacker later recreated
	// (the current tree state wins).
	for p := range v.removedPaths {
		if _, exists := v.Lookup(p); !exists {
			removed = append(removed, p)
		}
	}
	sort.Strings(removed)
	return files, attrs, removed
}

// restoreDelta replays a persisted snapshot onto a freshly planted VFS.
// Sorted file paths replay parents before children ("/a" sorts before
// "/a/b"), so attacker-created directories restore before their contents.
// The replay re-counts against the world quota — a restart is not a quota
// amnesty.
func (v *VFS) restoreDelta(ph persistedHost) {
	sort.Slice(ph.Files, func(i, j int) bool { return ph.Files[i].Path < ph.Files[j].Path })
	for _, f := range ph.Files {
		if f.IsDir {
			_ = v.MkdirAll(f.Path, f.Owner, f.ModTime)
			continue
		}
		_ = v.WriteFile(f.Path, f.Content, f.Mode, f.Owner, f.ModTime)
	}
	for _, p := range ph.Removed {
		_ = v.Remove(p, true)
	}
	for _, a := range ph.Attrs {
		if n, ok := v.Lookup(a.Path); ok {
			n.Mode = a.Mode
			n.Owner = a.Owner
			n.Group = a.Group
			n.AttrTouched = true
		}
	}
	v.Dirty = false
}

func (v *VFS) Clone() *VFS {
	cl := &VFS{
		Root:          cloneNode(v.Root),
		Hostname:      v.Hostname,
		Kernel:        v.Kernel,
		FakeIP:        v.FakeIP,
		BuiltAt:       v.BuiltAt,
		entryHostname: v.entryHostname,
		ViewerIP:      v.ViewerIP,
		poisonShared:  v.poisonShared,
		// RUN-014: container clones inherit the write budget state — a
		// clone is the same tmpfs, not a fresh one.
		written: v.written,
		files:   v.files,
	}
	if v.removedPaths != nil {
		cl.removedPaths = make(map[string]bool, len(v.removedPaths))
		for k := range v.removedPaths {
			cl.removedPaths[k] = true
		}
	}
	return cl
}

func cloneNode(n *Node) *Node {
	if n == nil {
		return nil
	}
	c := *n
	if n.Children != nil {
		c.Children = make(map[string]*Node, len(n.Children))
		for k, child := range n.Children {
			c.Children[k] = cloneNode(child)
		}
	}
	return &c
}
