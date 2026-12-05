package microverse

import (
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

type Shell struct {
	User     string
	RemoteIP string
	VFS      *VFS
	Cwd      string
	History  []string
	Started  time.Time
}

func NewShell(user, remoteIP, hostname string) *Shell {
	if user == "" {
		user = "root"
	}
	v := NewVFS(hostname)
	cwd := "/root"
	if user != "root" {
		cwd = "/home/" + user
		if _, ok := v.Lookup(cwd); !ok {
			now := time.Now().UTC()
			_ = v.MkdirAll(cwd, user, now.Add(-24*time.Hour))
			_ = v.WriteFile(path.Join(cwd, ".bash_history"),
				"nvidia-smi\nps aux | grep sglang\nsystemctl status sglang-server\n",
				"-rw-------", user, now.Add(-2*time.Hour))
		}
	}
	return &Shell{
		User:     user,
		RemoteIP: remoteIP,
		VFS:      v,
		Cwd:      cwd,
		Started:  time.Now().UTC(),
	}
}

func (s *Shell) Prompt() string {
	disp := s.Cwd
	home := s.homeDir()
	if disp == home || strings.HasPrefix(disp, home+"/") {
		disp = "~" + strings.TrimPrefix(disp, home)
	}
	sigil := "#"
	if s.User != "root" {
		sigil = "$"
	}
	return fmt.Sprintf("%s@%s:%s%s ", s.User, s.VFS.Hostname, disp, sigil)
}

func (s *Shell) Banner() string {
	return fmt.Sprintf(
		"Welcome to Ubuntu 24.04.2 LTS (GNU/Linux 6.8.0-49-generic x86_64)\n\n"+
			"  System load:  3.42               Processes:             412\n"+
			"  Usage of /:   25.4%% of 439.80GB  Users logged in:       1\n"+
			"  Memory usage: 19%%                IPv4 address for eth0: %s\n\n"+
			"Last login: %s from 10.42.0.12\n",
		s.VFS.FakeIP,
		time.Now().UTC().Add(-2*time.Hour).Format("Mon Jan _2 15:04:05 2006"),
	)
}

type stmtPart struct {
	cmd   string
	op    string // "", ";", "&&"
}

// Execute evaluates a command line inside the in-memory Microverse.
// Returns output text, exit code, and whether the session should close.
func (s *Shell) Execute(line string) (string, int, bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return "", 0, false
	}
	s.History = append(s.History, trimmed)

	stmts := splitStatements(trimmed)
	var out strings.Builder
	lastCode := 0
	for i, part := range stmts {
		if i > 0 && stmts[i-1].op == "&&" && lastCode != 0 {
			continue
		}
		o, c, quit := s.execPipeline(strings.TrimSpace(part.cmd))
		out.WriteString(o)
		lastCode = c
		if quit {
			return out.String(), lastCode, true
		}
	}
	return out.String(), lastCode, false
}

func (s *Shell) execPipeline(cmdLine string) (string, int, bool) {
	if cmdLine == "" {
		return "", 0, false
	}

	// Quote-aware output redirection (`>` and `>>`) on the final stage so attackers can drop decoy payloads into RAM.
	var redirPath string
	var redirAppend bool
	if idx := findUnquoted(cmdLine, ">>"); idx != -1 {
		redirPath = strings.TrimSpace(cmdLine[idx+2:])
		cmdLine = strings.TrimSpace(cmdLine[:idx])
		redirAppend = true
	} else if idx := findUnquoted(cmdLine, ">"); idx != -1 {
		redirPath = strings.TrimSpace(cmdLine[idx+1:])
		cmdLine = strings.TrimSpace(cmdLine[:idx])
	}

	stages := splitPipes(cmdLine)
	var stdin string
	var out string
	var code int
	var quit bool

	for i, stage := range stages {
		args := splitArgs(strings.TrimSpace(stage))
		if len(args) == 0 {
			continue
		}
		if args[0] == "sudo" && len(args) > 1 {
			args = args[1:]
		}
		hasStdin := i > 0
		out, code, quit = s.dispatch(args, stdin, hasStdin)
		stdin = out
		if quit {
			break
		}
	}

	if redirPath != "" && code == 0 {
		target := s.resolve(redirPath)
		var err error
		if redirAppend {
			err = s.VFS.AppendFile(target, out, s.User, time.Now().UTC())
		} else {
			err = s.VFS.WriteFile(target, out, "-rw-r--r--", s.User, time.Now().UTC())
		}
		if err != nil {
			return fmt.Sprintf("bash: %s: %v\n", redirPath, err), 1, false
		}
		return "", 0, quit
	}
	return out, code, quit
}

func (s *Shell) dispatch(args []string, stdin string, hasStdin bool) (string, int, bool) {
	cmd := args[0]
	rest := args[1:]

	switch cmd {
	case "exit", "logout":
		return "logout\n", 0, true

	case "pwd":
		return s.Cwd + "\n", 0, false

	case "whoami":
		return s.User + "\n", 0, false

	case "hostname":
		if len(rest) > 0 && (rest[0] == "-I" || rest[0] == "-i") {
			return s.VFS.FakeIP + " 10.200.8.19\n", 0, false
		}
		if len(rest) > 0 && rest[0] == "-f" {
			return s.VFS.Hostname + ".internal\n", 0, false
		}
		return s.VFS.Hostname + "\n", 0, false

	case "date":
		return time.Now().UTC().Format("Mon Jan _2 15:04:05 UTC 2006") + "\n", 0, false

	case "id":
		if s.User == "root" {
			return "uid=0(root) gid=0(root) groups=0(root)\n", 0, false
		}
		return fmt.Sprintf("uid=1000(%s) gid=1000(%s) groups=1000(%s),27(sudo),44(video),109(render),999(docker)\n", s.User, s.User, s.User), 0, false

	case "uname":
		if len(rest) == 0 {
			return "Linux\n", 0, false
		}
		switch rest[0] {
		case "-r":
			return "6.8.0-49-generic\n", 0, false
		case "-m":
			return "x86_64\n", 0, false
		case "-n":
			return s.VFS.Hostname + "\n", 0, false
		default:
			return s.VFS.Kernel + "\n", 0, false
		}

	case "echo":
		return strings.Join(rest, " ") + "\n", 0, false

	case "cd":
		target := s.homeDir()
		if len(rest) > 0 {
			target = rest[0]
		}
		abs := s.resolve(target)
		n, ok := s.VFS.Lookup(abs)
		if !ok {
			return fmt.Sprintf("bash: cd: %s: No such file or directory\n", target), 1, false
		}
		if !n.IsDir {
			return fmt.Sprintf("bash: cd: %s: Not a directory\n", target), 1, false
		}
		s.Cwd = abs
		return "", 0, false

	case "ls", "ll":
		return s.cmdLS(cmd == "ll", rest)

	case "cat":
		if len(rest) == 0 && hasStdin {
			return stdin, 0, false
		}
		return s.cmdCat(rest)

	case "head":
		return s.cmdHead(rest, stdin, hasStdin)

	case "tail":
		return s.cmdTail(rest, stdin, hasStdin)

	case "wc":
		return s.cmdWC(rest, stdin, hasStdin)

	case "sort":
		return s.cmdSort(rest, stdin, hasStdin)

	case "uniq":
		return s.cmdUniq(stdin, hasStdin)

	case "cut":
		return s.cmdCut(rest, stdin, hasStdin)

	case "touch":
		for _, t := range rest {
			abs := s.resolve(t)
			if existing, ok := s.VFS.Lookup(abs); ok {
				existing.ModTime = time.Now().UTC()
				continue
			}
			if err := s.VFS.WriteFile(abs, "", "-rw-r--r--", s.User, time.Now().UTC()); err != nil {
				return fmt.Sprintf("touch: cannot touch '%s': %v\n", t, err), 1, false
			}
		}
		return "", 0, false

	case "mkdir":
		for _, t := range rest {
			if strings.HasPrefix(t, "-") {
				continue
			}
			abs := s.resolve(t)
			if err := s.VFS.MkdirAll(abs, s.User, time.Now().UTC()); err != nil {
				return fmt.Sprintf("mkdir: cannot create directory '%s': %v\n", t, err), 1, false
			}
		}
		return "", 0, false

	case "rm":
		recursive := false
		var targets []string
		for _, a := range rest {
			if strings.HasPrefix(a, "-") {
				if strings.Contains(a, "r") || strings.Contains(a, "R") {
					recursive = true
				}
				continue
			}
			targets = append(targets, a)
		}
		for _, t := range targets {
			if err := s.VFS.Remove(s.resolve(t), recursive); err != nil {
				return fmt.Sprintf("rm: cannot remove '%s': %v\n", t, err), 1, false
			}
		}
		return "", 0, false

	case "find":
		start := s.Cwd
		if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
			start = s.resolve(rest[0])
		}
		var b strings.Builder
		s.VFS.Walk(start, func(p string, _ *Node) {
			b.WriteString(p + "\n")
		})
		return b.String(), 0, false

	case "grep", "egrep":
		return s.cmdGrep(rest, stdin, hasStdin)

	case "ps":
		return s.cmdPS(rest), 0, false

	case "pgrep":
		return s.cmdPgrep(rest)

	case "top", "htop":
		return s.cmdTop(), 0, false

	case "ss", "netstat":
		return `Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   LISTEN 0      128    0.0.0.0:22         0.0.0.0:*         users:(("sshd",pid=1142,fd=3))
tcp   LISTEN 0      4096   0.0.0.0:30000      0.0.0.0:*         users:(("python3",pid=44088,fd=18))
tcp   LISTEN 0      4096   127.0.0.1:30001    0.0.0.0:*         users:(("python3",pid=44088,fd=21))
tcp   LISTEN 0      4096   10.42.8.19:9100    0.0.0.0:*         users:(("node_exporter",pid=1520,fd=5))
tcp   LISTEN 0      4096   10.42.8.19:9400    0.0.0.0:*         users:(("dcgm-exporter",pid=1604,fd=6))
`, 0, false

	case "ip":
		if len(rest) > 0 && (rest[0] == "r" || rest[0] == "route") {
			return fmt.Sprintf(`default via 10.42.8.1 dev eth0 proto static
10.42.8.0/24 dev eth0 proto kernel scope link src %s
10.200.0.0/16 dev ib0 proto kernel scope link src 10.200.8.19
172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1 linkdown
`, s.VFS.FakeIP), 0, false
		}
		return fmt.Sprintf(`1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN
    inet 127.0.0.1/8 scope host lo
2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9000 qdisc mq state UP
    inet %s/24 brd 10.42.8.255 scope global eth0
3: ib0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 65520 qdisc mq state UP
    inet 10.200.8.19/16 brd 10.200.255.255 scope global ib0
4: docker0: <NO-CARRIER,BROADCAST,MULTICAST,UP> mtu 1500 qdisc noqueue state DOWN
    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0
`, s.VFS.FakeIP), 0, false

	case "ibstat", "ibv_devinfo":
		return `CA 'mlx5_0'
	CA type: MT4129 (ConnectX-7 400Gb/s NDR)
	Number of ports: 1
	Firmware version: 28.41.1000
	Port 1:
		State: Active
		Physical state: LinkUp
		Rate: 400
		Link layer: InfiniBand
CA 'mlx5_1' .. 'mlx5_7': Active (400Gb/s NDR InfiniBand)
`, 0, false

	case "uptime":
		return fmt.Sprintf(" %s up 21 days,  7:55,  1 user,  load average: 3.42, 3.18, 2.94\n",
			time.Now().UTC().Format("15:04:05")), 0, false

	case "w", "who":
		return fmt.Sprintf("USER     TTY      FROM             LOGIN@   IDLE   WHAT\n%-8s pts/0    %-16s %s  0.00s  -bash\n",
			s.User, s.RemoteIP, s.Started.Format("15:04")), 0, false

	case "last":
		return fmt.Sprintf("%-8s pts/0        %-16s %s   still logged in\ndeploy   pts/0        10.42.0.12       %s - %s  (00:18)\n",
			s.User, s.RemoteIP, s.Started.Format("Mon Jan _2 15:04"),
			s.Started.Add(-2*time.Hour).Format("Mon Jan _2 15:04"),
			s.Started.Add(-102*time.Minute).Format("15:04")), 0, false

	case "free":
		return `               total        used        free      shared  buff/cache   available
Mem:           2.0Ti       386Gi       1.3Ti        12Gi       248Gi       1.5Ti
Swap:             0B          0B          0B
`, 0, false

	case "lscpu":
		return `Architecture:             x86_64
  CPU op-mode(s):         32-bit, 64-bit
  Byte Order:             Little Endian
CPU(s):                   192
  On-line CPU(s) list:    0-191
Vendor ID:                AuthenticAMD
  Model name:             AMD EPYC 9654 96-Core Processor
    Thread(s) per core:   1
    Core(s) per socket:   96
    Socket(s):            2
NUMA node(s):             2
  NUMA node0 CPU(s):      0-95
  NUMA node1 CPU(s):      96-191
`, 0, false

	case "df":
		return `Filesystem      Size  Used Avail Use% Mounted on
/dev/nvme0n1p2  440G  112G  306G  27% /
tmpfs           1.0T   12G 1012G   2% /dev/shm
/dev/md0         14T  3.8T  9.6T  29% /srv/models
/dev/nvme5n1    3.5T  412G  2.9T  13% /srv/inference
`, 0, false

	case "lsblk":
		return `NAME        MAJ:MIN RM   SIZE RO TYPE  MOUNTPOINTS
nvme0n1     259:0    0 447.1G  0 disk
├─nvme0n1p1 259:1    0   512M  0 part  /boot/efi
└─nvme0n1p2 259:2    0 446.6G  0 part  /
nvme1n1     259:3    0   3.5T  0 disk
└─md0         9:0    0    14T  0 raid0 /srv/models
nvme2n1     259:4    0   3.5T  0 disk
└─md0         9:0    0    14T  0 raid0 /srv/models
nvme3n1     259:5    0   3.5T  0 disk
└─md0         9:0    0    14T  0 raid0 /srv/models
nvme4n1     259:6    0   3.5T  0 disk
└─md0         9:0    0    14T  0 raid0 /srv/models
nvme5n1     259:7    0   3.5T  0 disk  /srv/inference
`, 0, false

	case "env", "printenv":
		return fmt.Sprintf(`USER=%s
HOME=%s
SHELL=/bin/bash
TERM=xterm-256color
PATH=/opt/venv/sglang/bin:/usr/local/cuda/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
CUDA_HOME=/usr/local/cuda-13.5
CUDA_VISIBLE_DEVICES=0,1,2,3,4,5,6,7
HF_HOME=/srv/models/.cache
NCCL_IB_DISABLE=0
`, s.User, s.homeDir()), 0, false

	case "which":
		if len(rest) == 0 {
			return "", 1, false
		}
		switch rest[0] {
		case "python", "python3":
			return "/opt/venv/sglang/bin/python3\n", 0, false
		case "nvidia-smi", "nvcc", "docker", "systemctl", "journalctl", "curl", "ss", "grep", "ps":
			return "/usr/bin/" + rest[0] + "\n", 0, false
		default:
			return fmt.Sprintf("which: no %s in (/opt/venv/sglang/bin:/usr/local/bin:/usr/bin:/bin)\n", rest[0]), 1, false
		}

	case "history":
		var b strings.Builder
		for i, h := range s.History {
			fmt.Fprintf(&b, "%5d  %s\n", i+1, h)
		}
		return b.String(), 0, false

	case "nvidia-smi":
		return s.cmdNvidiaSMI(rest), 0, false

	case "systemctl":
		return s.cmdSystemctl(rest)

	case "journalctl":
		return s.cmdJournalctl(rest)

	case "docker":
		return s.cmdDocker(rest)

	case "crontab":
		return "# m h  dom mon dow   command\n*/5 * * * * /usr/local/bin/check-sglang-health.sh >/dev/null 2>&1\n", 0, false

	case "dmesg":
		return `[    2.410281] nvidia: loading out-of-tree module taints kernel.
[    2.842104] nvidia-nvlink: Nvlink Core is being initialized, major device number 234
[    3.112840] NVRM: loading NVIDIA UNIX Open Kernel Module for x86_64  620.70.06  Release Build
[    4.920118] mlx5_core 0000:1a:00.0: firmware version: 28.41.1000
[   12.004192] systemd[1]: Started sglang-server.service - SGLang Inference Server (8x H200 DP8/TP8/EP8).
`, 0, false

	case "curl", "wget":
		return s.cmdCurl(cmd, rest)

	case "chmod", "chown":
		return "", 0, false

	default:
		return fmt.Sprintf("bash: %s: command not found\n", cmd), 127, false
	}
}

func (s *Shell) homeDir() string {
	if s.User == "root" {
		return "/root"
	}
	return "/home/" + s.User
}

func (s *Shell) resolve(target string) string {
	return s.VFS.ResolveWithHome(s.Cwd, s.homeDir(), target)
}

func (s *Shell) cmdNvidiaSMI(args []string) string {
	for _, a := range args {
		if a == "-L" || a == "--list-gpus" {
			return `GPU 0: NVIDIA H200 (UUID: GPU-9a41e20c-71b4-4d01-8b20-00000001a1b0)
GPU 1: NVIDIA H200 (UUID: GPU-9a41e20c-71b4-4d01-8b20-00000002a1b1)
GPU 2: NVIDIA H200 (UUID: GPU-9a41e20c-71b4-4d01-8b20-00000003a1b2)
GPU 3: NVIDIA H200 (UUID: GPU-9a41e20c-71b4-4d01-8b20-00000004a1b3)
GPU 4: NVIDIA H200 (UUID: GPU-9a41e20c-71b4-4d01-8b20-00000005a1b4)
GPU 5: NVIDIA H200 (UUID: GPU-9a41e20c-71b4-4d01-8b20-00000006a1b5)
GPU 6: NVIDIA H200 (UUID: GPU-9a41e20c-71b4-4d01-8b20-00000007a1b6)
GPU 7: NVIDIA H200 (UUID: GPU-9a41e20c-71b4-4d01-8b20-00000008a1b7)
`
		}
		if strings.HasPrefix(a, "--query-gpu") {
			return `name, memory.used [MiB], memory.total [MiB], temperature.gpu, power.draw [W]
NVIDIA H200, 135020 MiB, 143771 MiB, 32, 120.14 W
NVIDIA H200, 135312 MiB, 143771 MiB, 32, 120.08 W
NVIDIA H200, 135308 MiB, 143771 MiB, 28, 117.42 W
NVIDIA H200, 135308 MiB, 143771 MiB, 27, 120.02 W
NVIDIA H200, 135310 MiB, 143771 MiB, 32, 119.31 W
NVIDIA H200, 135310 MiB, 143771 MiB, 28, 118.24 W
NVIDIA H200, 139386 MiB, 143771 MiB, 28, 119.55 W
NVIDIA H200, 135238 MiB, 143771 MiB, 31, 120.19 W
`
		}
	}

	ts := time.Now().UTC().Format("Mon Jan _2 15:04:05 2006")
	return fmt.Sprintf(`%s       
+-----------------------------------------------------------------------------------------+
| NVIDIA-SMI 620.70.06              KMD Version: 620.70.06     CUDA UMD Version: 13.5     |
+-----------------------------------------+------------------------+----------------------+
| GPU  Name                 Persistence-M | Bus-Id          Disp.A | Volatile Uncorr. ECC |
| Fan  Temp   Perf          Pwr:Usage/Cap |           Memory-Usage | GPU-Util  Compute M. |
|                                         |                        |               MIG M. |
|=========================================+========================+======================|
|   0  NVIDIA H200                    Off |   00000001:00:00.0 Off |                    0 |
| N/A   32C    P0            120W /  700W |  135020MiB / 143771MiB |      0%%      Default |
|                                         |                        |             Disabled |
+-----------------------------------------+------------------------+----------------------+
|   1  NVIDIA H200                    Off |   00000002:00:00.0 Off |                    0 |
| N/A   32C    P0            120W /  700W |  135312MiB / 143771MiB |      0%%      Default |
|                                         |                        |             Disabled |
+-----------------------------------------+------------------------+----------------------+
|   2  NVIDIA H200                    Off |   00000003:00:00.0 Off |                    0 |
| N/A   28C    P0            117W /  700W |  135308MiB / 143771MiB |      0%%      Default |
|                                         |                        |             Disabled |
+-----------------------------------------+------------------------+----------------------+
|   3  NVIDIA H200                    Off |   00000004:00:00.0 Off |                    0 |
| N/A   27C    P0            120W /  700W |  135308MiB / 143771MiB |      0%%      Default |
|                                         |                        |             Disabled |
+-----------------------------------------+------------------------+----------------------+
|   4  NVIDIA H200                    Off |   00000005:00:00.0 Off |                    0 |
| N/A   32C    P0            119W /  700W |  135310MiB / 143771MiB |      0%%      Default |
|                                         |                        |             Disabled |
+-----------------------------------------+------------------------+----------------------+
|   5  NVIDIA H200                    Off |   00000006:00:00.0 Off |                    0 |
| N/A   28C    P0            118W /  700W |  135310MiB / 143771MiB |      0%%      Default |
|                                         |                        |             Disabled |
+-----------------------------------------+------------------------+----------------------+
|   6  NVIDIA H200                    Off |   00000007:00:00.0 Off |                    0 |
| N/A   28C    P0            119W /  700W |  139386MiB / 143771MiB |      0%%      Default |
|                                         |                        |             Disabled |
+-----------------------------------------+------------------------+----------------------+
|   7  NVIDIA H200                    Off |   00000008:00:00.0 Off |                    0 |
| N/A   31C    P0            120W /  700W |  135238MiB / 143771MiB |      0%%      Default |
|                                         |                        |             Disabled |
+-----------------------------------------+------------------------+----------------------+

+-----------------------------------------------------------------------------------------+
| Processes:                                                                              |
|  GPU   GI   CI              PID   Type   Process name                        GPU Memory |
|        ID   ID                                                               Usage      |
|=========================================================================================|
|    0   N/A  N/A           44124      C   sglang::scheduler_DP0_TP0_EP0         13493... |
|    1   N/A  N/A           44126      C   sglang::scheduler_DP1_TP1_EP1         13523... |
|    2   N/A  N/A           44128      C   sglang::scheduler_DP2_TP2_EP2         13522... |
|    3   N/A  N/A           44130      C   sglang::scheduler_DP3_TP3_EP3         13522... |
|    4   N/A  N/A           44132      C   sglang::scheduler_DP4_TP4_EP4         13522... |
|    5   N/A  N/A           44134      C   sglang::scheduler_DP5_TP5_EP5         13522... |
|    6   N/A  N/A           44136      C   sglang::scheduler_DP6_TP6_EP6         13930... |
|    7   N/A  N/A           44138      C   sglang::scheduler_DP7_TP7_EP7         13515... |
+-----------------------------------------------------------------------------------------+
`, ts)
}

func (s *Shell) cmdSystemctl(args []string) (string, int, bool) {
	joined := strings.Join(args, " ")
	if strings.Contains(joined, "list-units") {
		return `  UNIT                        LOAD   ACTIVE SUB     DESCRIPTION
  dcgm-exporter.service       loaded active running NVIDIA DCGM Prometheus Exporter
  docker.service              loaded active running Docker Application Container Engine
  node_exporter.service       loaded active running Prometheus Node Exporter
  nvidia-persistenced.service loaded active running NVIDIA Persistence Daemon
  sglang-server.service       loaded active running SGLang Inference Server (8x H200 DP8/TP8/EP8)
  ssh.service                 loaded active running OpenBSD Secure Shell server
`, 0, false
	}
	return fmt.Sprintf(`● sglang-server.service - SGLang Inference Server (8x H200 DP8/TP8/EP8)
     Loaded: loaded (/etc/systemd/system/sglang-server.service; enabled; preset: enabled)
     Active: active (running) since %s; 2 days ago
   Main PID: 44088 (python3)
      Tasks: 148 (limit: 2457600)
     Memory: 318.4G (peak: 342.1G)
        CPU: 4d 18h 12min 44.210s
     CGroup: /system.slice/sglang-server.service
             ├─44088 /opt/venv/sglang/bin/python3 -m sglang.launch_server --model-path /srv/models/DeepSeek-V3-0324 --tp 8 --dp 8 --enable-dp-attention --ep-size 8 --host 0.0.0.0 --port 30000 --mem-fraction-static 0.90 --api-key-file /srv/inference/.api_key
             ├─44110 sglang::detokenizer
             ├─44124 sglang::scheduler_DP0_TP0_EP0
             ├─44126 sglang::scheduler_DP1_TP1_EP1
             ├─44128 sglang::scheduler_DP2_TP2_EP2
             ├─44130 sglang::scheduler_DP3_TP3_EP3
             ├─44132 sglang::scheduler_DP4_TP4_EP4
             ├─44134 sglang::scheduler_DP5_TP5_EP5
             ├─44136 sglang::scheduler_DP6_TP6_EP6
             └─44138 sglang::scheduler_DP7_TP7_EP7
`, s.Started.Add(-48*time.Hour).Format("Mon 2006-01-02 15:04:05 UTC")), 0, false
}

func (s *Shell) cmdJournalctl(args []string) (string, int, bool) {
	if n, ok := s.VFS.Lookup("/var/log/sglang/server.log"); ok {
		return n.Content, 0, false
	}
	return "-- No entries --\n", 0, false
}

func (s *Shell) cmdDocker(args []string) (string, int, bool) {
	if len(args) == 0 || args[0] == "ps" {
		return `CONTAINER ID   IMAGE                                  COMMAND                  CREATED       STATUS       PORTS     NAMES
9f2c1a4b8e11   nvcr.io/nvidia/k8s/dcgm-exporter:3.3   "/usr/local/dcgm/dcg…"   3 weeks ago   Up 3 weeks             dcgm-exporter
4a81d0f21c09   prom/node-exporter:v1.8.2              "/bin/node_exporter"     3 weeks ago   Up 3 weeks             node-exporter
`, 0, false
	}
	if args[0] == "images" {
		return `REPOSITORY                         TAG       IMAGE ID       CREATED        SIZE
lmsysorg/sglang                    v0.4.6    8c1e2a90f31b   4 weeks ago    21.4GB
nvcr.io/nvidia/k8s/dcgm-exporter   3.3       6d4b120e88a1   2 months ago   612MB
prom/node-exporter                 v1.8.2    0e0218889c33   5 months ago   25.1MB
`, 0, false
	}
	return fmt.Sprintf("docker: permission denied or unsupported subcommand %q in restricted shell\n", args[0]), 1, false
}

func (s *Shell) cmdCurl(cmd string, args []string) (string, int, bool) {
	joined := strings.Join(args, " ")
	if strings.Contains(joined, "127.0.0.1:30000") || strings.Contains(joined, "localhost:30000") {
		if strings.Contains(joined, "/health") {
			return "OK\n", 0, false
		}
		if strings.Contains(joined, "/v1/models") {
			return `{"object":"list","data":[{"id":"/srv/models/DeepSeek-V3-0324","object":"model","created":1764840000,"owned_by":"sglang","root":"/srv/models/DeepSeek-V3-0324","max_model_len":163840}]}
`, 0, false
		}
		return `{"detail":"Unauthorized: missing or invalid bearer token"}` + "\n", 0, false
	}
	return fmt.Sprintf("%s: (7) Failed to connect: Network is unreachable (egress policy)\n", cmd), 7, false
}

func (s *Shell) cmdLS(longDefault bool, args []string) (string, int, bool) {
	long := longDefault
	all := false
	var targets []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			if strings.Contains(a, "l") {
				long = true
			}
			if strings.Contains(a, "a") {
				all = true
			}
			continue
		}
		targets = append(targets, a)
	}
	if len(targets) == 0 {
		targets = []string{s.Cwd}
	}

	var b strings.Builder
	for _, t := range targets {
		abs := s.resolve(t)
		n, ok := s.VFS.Lookup(abs)
		if !ok {
			return fmt.Sprintf("ls: cannot access '%s': No such file or directory\n", t), 2, false
		}
		if !n.IsDir {
			if long {
				fmt.Fprintf(&b, "%s 1 %-6s %-6s %5d %s %s\n",
					n.Mode, n.Owner, n.Group, len(n.Content), n.ModTime.Format("Jan _2 15:04"), t)
			} else {
				b.WriteString(t + "\n")
			}
			continue
		}
		names := make([]string, 0, len(n.Children))
		for name := range n.Children {
			if !all && strings.HasPrefix(name, ".") {
				continue
			}
			names = append(names, name)
		}
		sort.Strings(names)
		if long {
			for _, name := range names {
				ch := n.Children[name]
				size := len(ch.Content)
				if ch.IsDir {
					size = 4096
				}
				fmt.Fprintf(&b, "%s 1 %-6s %-6s %5d %s %s\n",
					ch.Mode, ch.Owner, ch.Group, size, ch.ModTime.Format("Jan _2 15:04"), name)
			}
		} else if len(names) > 0 {
			b.WriteString(strings.Join(names, "  ") + "\n")
		}
	}
	return b.String(), 0, false
}

func (s *Shell) cmdCat(args []string) (string, int, bool) {
	if len(args) == 0 {
		return "", 0, false
	}
	var b strings.Builder
	for _, a := range args {
		abs := s.resolve(a)
		n, ok := s.VFS.Lookup(abs)
		if !ok {
			return fmt.Sprintf("cat: %s: No such file or directory\n", a), 1, false
		}
		if n.IsDir {
			return fmt.Sprintf("cat: %s: Is a directory\n", a), 1, false
		}
		b.WriteString(n.Content)
	}
	return b.String(), 0, false
}

func (s *Shell) parseLineCount(args []string) (int, []string) {
	n := 10
	var files []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-n" && i+1 < len(args) {
			if v, err := strconv.Atoi(args[i+1]); err == nil && v >= 0 {
				n = v
			}
			i++
			continue
		}
		if strings.HasPrefix(a, "-n") && len(a) > 2 {
			if v, err := strconv.Atoi(a[2:]); err == nil && v >= 0 {
				n = v
			}
			continue
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			if v, err := strconv.Atoi(a[1:]); err == nil && v >= 0 {
				n = v
			}
			continue
		}
		files = append(files, a)
	}
	return n, files
}

func (s *Shell) cmdHead(args []string, stdin string, hasStdin bool) (string, int, bool) {
	count, files := s.parseLineCount(args)
	var content string
	if len(files) == 0 {
		if !hasStdin {
			return "", 0, false
		}
		content = stdin
	} else {
		target := files[len(files)-1]
		n, ok := s.VFS.Lookup(s.resolve(target))
		if !ok || n.IsDir {
			return fmt.Sprintf("head: cannot open '%s' for reading: No such file or directory\n", target), 1, false
		}
		content = n.Content
	}
	lines := strings.Split(strings.TrimSuffix(content, "\n"), "\n")
	if len(lines) > count {
		lines = lines[:count]
	}
	if len(lines) == 0 || (len(lines) == 1 && lines[0] == "") {
		return "", 0, false
	}
	return strings.Join(lines, "\n") + "\n", 0, false
}

func (s *Shell) cmdTail(args []string, stdin string, hasStdin bool) (string, int, bool) {
	count, files := s.parseLineCount(args)
	var content string
	if len(files) == 0 {
		if !hasStdin {
			return "", 0, false
		}
		content = stdin
	} else {
		target := files[len(files)-1]
		n, ok := s.VFS.Lookup(s.resolve(target))
		if !ok || n.IsDir {
			return fmt.Sprintf("tail: cannot open '%s' for reading: No such file or directory\n", target), 1, false
		}
		content = n.Content
	}
	lines := strings.Split(strings.TrimSuffix(content, "\n"), "\n")
	if len(lines) > count {
		lines = lines[len(lines)-count:]
	}
	if len(lines) == 0 || (len(lines) == 1 && lines[0] == "") {
		return "", 0, false
	}
	return strings.Join(lines, "\n") + "\n", 0, false
}

func (s *Shell) cmdWC(args []string, stdin string, hasStdin bool) (string, int, bool) {
	linesOnly := false
	wordsOnly := false
	bytesOnly := false
	var files []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			if strings.Contains(a, "l") {
				linesOnly = true
			}
			if strings.Contains(a, "w") {
				wordsOnly = true
			}
			if strings.Contains(a, "c") {
				bytesOnly = true
			}
			continue
		}
		files = append(files, a)
	}

	content := stdin
	if len(files) > 0 {
		n, ok := s.VFS.Lookup(s.resolve(files[0]))
		if !ok || n.IsDir {
			return fmt.Sprintf("wc: %s: No such file or directory\n", files[0]), 1, false
		}
		content = n.Content
	} else if !hasStdin {
		return "", 0, false
	}

	lc := strings.Count(content, "\n")
	wc := len(strings.Fields(content))
	bc := len(content)
	switch {
	case linesOnly:
		return fmt.Sprintf("%d\n", lc), 0, false
	case wordsOnly:
		return fmt.Sprintf("%d\n", wc), 0, false
	case bytesOnly:
		return fmt.Sprintf("%d\n", bc), 0, false
	default:
		return fmt.Sprintf("%7d %7d %7d\n", lc, wc, bc), 0, false
	}
}

func (s *Shell) cmdSort(args []string, stdin string, hasStdin bool) (string, int, bool) {
	content := stdin
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			n, ok := s.VFS.Lookup(s.resolve(a))
			if !ok || n.IsDir {
				return fmt.Sprintf("sort: cannot read: %s: No such file or directory\n", a), 2, false
			}
			content = n.Content
			break
		}
	}
	if content == "" && !hasStdin {
		return "", 0, false
	}
	lines := strings.Split(strings.TrimSuffix(content, "\n"), "\n")
	sort.Strings(lines)
	return strings.Join(lines, "\n") + "\n", 0, false
}

func (s *Shell) cmdUniq(stdin string, hasStdin bool) (string, int, bool) {
	if !hasStdin || stdin == "" {
		return "", 0, false
	}
	lines := strings.Split(strings.TrimSuffix(stdin, "\n"), "\n")
	var out []string
	for i, l := range lines {
		if i == 0 || l != lines[i-1] {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n") + "\n", 0, false
}

func (s *Shell) cmdCut(args []string, stdin string, hasStdin bool) (string, int, bool) {
	delim := "\t"
	field := 1
	for i := 0; i < len(args); i++ {
		if args[i] == "-d" && i+1 < len(args) {
			delim = args[i+1]
			i++
		} else if strings.HasPrefix(args[i], "-d") && len(args[i]) > 2 {
			delim = args[i][2:]
		} else if args[i] == "-f" && i+1 < len(args) {
			if v, err := strconv.Atoi(args[i+1]); err == nil && v >= 1 {
				field = v
			}
			i++
		} else if strings.HasPrefix(args[i], "-f") && len(args[i]) > 2 {
			if v, err := strconv.Atoi(args[i][2:]); err == nil && v >= 1 {
				field = v
			}
		}
	}
	if !hasStdin {
		return "", 0, false
	}
	var b strings.Builder
	for _, line := range strings.Split(strings.TrimSuffix(stdin, "\n"), "\n") {
		parts := strings.Split(line, delim)
		if field-1 < len(parts) {
			b.WriteString(parts[field-1] + "\n")
		} else {
			b.WriteString(line + "\n")
		}
	}
	return b.String(), 0, false
}

func (s *Shell) cmdGrep(args []string, stdin string, hasStdin bool) (string, int, bool) {
	ignoreCase := false
	invert := false
	var positional []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			if strings.Contains(a, "i") {
				ignoreCase = true
			}
			if strings.Contains(a, "v") {
				invert = true
			}
			continue
		}
		positional = append(positional, a)
	}
	if len(positional) == 0 {
		return "usage: grep [-iv] PATTERN [FILE]\n", 2, false
	}
	pat := positional[0]
	var content string
	if len(positional) >= 2 {
		target := positional[1]
		n, ok := s.VFS.Lookup(s.resolve(target))
		if !ok || n.IsDir {
			return fmt.Sprintf("grep: %s: No such file or directory\n", target), 2, false
		}
		content = n.Content
	} else if hasStdin {
		content = stdin
	} else {
		return "usage: grep [-iv] PATTERN [FILE]\n", 2, false
	}

	needle := pat
	if ignoreCase {
		needle = strings.ToLower(needle)
	}
	var b strings.Builder
	for _, line := range strings.Split(strings.TrimSuffix(content, "\n"), "\n") {
		hay := line
		if ignoreCase {
			hay = strings.ToLower(hay)
		}
		matched := strings.Contains(hay, needle)
		if invert {
			matched = !matched
		}
		if matched {
			b.WriteString(line + "\n")
		}
	}
	if b.Len() == 0 {
		return "", 1, false
	}
	return b.String(), 0, false
}

func (s *Shell) cmdPS(args []string) string {
	startTime := s.Started.Format("15:04")
	nowTime := time.Now().UTC().Format("15:04")
	return fmt.Sprintf(`USER       PID %%CPU %%MEM    VSZ   RSS TTY      STAT START   TIME COMMAND
root         1  0.0  0.0 169312 13204 ?        Ss   Nov14   1:42 /sbin/init
root       612  0.0  0.0  74208  9112 ?        Ss   Nov14   0:19 /usr/bin/nvidia-persistenced --user nvidia-persistenced --no-persistence-mode --verbose
root       645  0.1  0.0 894120 42180 ?        Ssl  Nov14  18:41 /usr/bin/nv-hostengine -n
root      1142  0.0  0.0  15428  5820 ?        Ss   Nov14   0:04 sshd: /usr/sbin/sshd -D [listener]
root      1520  0.1  0.0 724108 18420 ?        Ssl  Nov14  12:08 /usr/local/bin/node_exporter
root      1604  0.2  0.0 1248912 64210 ?       Ssl  Nov14  28:14 /usr/bin/dcgm-exporter --address :9400
root      2108  0.1  0.0 2140912 98420 ?       Ssl  Nov14  14:22 /usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock
deploy   44088  4.2  0.8 18429120 17204812 ?   Ssl  Dec03  92:14 /opt/venv/sglang/bin/python3 -m sglang.launch_server --model-path /srv/models/DeepSeek-V3-0324 --tp 8 --dp 8 --enable-dp-attention --ep-size 8 --host 0.0.0.0 --port 30000 --mem-fraction-static 0.90 --api-key-file /srv/inference/.api_key
deploy   44110  2.8  0.2 6412084 4210944 ?     Sl   Dec03  54:11 sglang::detokenizer
deploy   44124 38.4  1.9 218492012 40128400 ?  Sl   Dec03 842:11 sglang::scheduler_DP0_TP0_EP0
deploy   44126 37.9  1.9 218492012 40214112 ?  Sl   Dec03 839:42 sglang::scheduler_DP1_TP1_EP1
deploy   44128 38.1  1.9 218492012 40208920 ?  Sl   Dec03 841:08 sglang::scheduler_DP2_TP2_EP2
deploy   44130 37.6  1.9 218492012 40199104 ?  Sl   Dec03 838:51 sglang::scheduler_DP3_TP3_EP3
deploy   44132 38.0  1.9 218492012 40210400 ?  Sl   Dec03 840:19 sglang::scheduler_DP4_TP4_EP4
deploy   44134 37.8  1.9 218492012 40206880 ?  Sl   Dec03 839:05 sglang::scheduler_DP5_TP5_EP5
deploy   44136 39.2  2.0 222914048 41892120 ?  Sl   Dec03 851:33 sglang::scheduler_DP6_TP6_EP6
deploy   44138 38.1  1.9 218492012 40182400 ?  Sl   Dec03 840:44 sglang::scheduler_DP7_TP7_EP7
root     51412  0.0  0.0  17892  8420 ?        Ss   %s   0:00 sshd: %s@pts/0
%-10s 51419  0.0  0.0   9840  5120 pts/0    Ss   %s   0:00 -bash
%-10s 51441  0.0  0.0  10412  3480 pts/0    R+   %s   0:00 ps %s
`, startTime, s.User, s.User, startTime, s.User, nowTime, strings.Join(args, " "))
}

func (s *Shell) cmdPgrep(args []string) (string, int, bool) {
	if len(args) == 0 {
		return "", 1, false
	}
	listName := false
	var pat string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			if strings.Contains(a, "a") || strings.Contains(a, "l") {
				listName = true
			}
			continue
		}
		pat = strings.ToLower(a)
	}
	if pat == "" {
		return "", 1, false
	}
	var b strings.Builder
	for _, line := range strings.Split(s.cmdPS([]string{"aux"}), "\n")[1:] {
		fields := strings.Fields(line)
		if len(fields) < 11 {
			continue
		}
		cmdStr := strings.Join(fields[10:], " ")
		if strings.Contains(strings.ToLower(cmdStr), pat) {
			if listName {
				fmt.Fprintf(&b, "%s %s\n", fields[1], cmdStr)
			} else {
				fmt.Fprintf(&b, "%s\n", fields[1])
			}
		}
	}
	if b.Len() == 0 {
		return "", 1, false
	}
	return b.String(), 0, false
}

func (s *Shell) cmdTop() string {
	return fmt.Sprintf(`top - %s up 21 days,  7:55,  1 user,  load average: 3.42, 3.18, 2.94
Tasks: 412 total,   2 running, 410 sleeping,   0 stopped,   0 zombie
%%Cpu(s):  1.8 us,  0.4 sy,  0.0 ni, 97.7 id,  0.1 wa,  0.0 hi,  0.0 si,  0.0 st
MiB Mem : 2064384.0 total, 1394721.4 free, 395264.0 used, 274398.6 buff/cache
MiB Swap:       0.0 total,       0.0 free,      0.0 used. 1603595.0 avail Mem

    PID USER      PR  NI    VIRT    RES    SHR S  %%CPU  %%MEM     TIME+ COMMAND
  44136 deploy    20   0  212.6g  40.0g   1.4g S  39.2   2.0 851:33.12 sglang::scheduler_DP6_TP6_EP6
  44124 deploy    20   0  208.4g  38.3g   1.4g S  38.4   1.9 842:11.08 sglang::scheduler_DP0_TP0_EP0
  44128 deploy    20   0  208.4g  38.3g   1.4g S  38.1   1.9 841:08.44 sglang::scheduler_DP2_TP2_EP2
  44138 deploy    20   0  208.4g  38.3g   1.4g S  38.1   1.9 840:44.19 sglang::scheduler_DP7_TP7_EP7
  44132 deploy    20   0  208.4g  38.3g   1.4g S  38.0   1.9 840:19.01 sglang::scheduler_DP4_TP4_EP4
  44126 deploy    20   0  208.4g  38.4g   1.4g S  37.9   1.9 839:42.85 sglang::scheduler_DP1_TP1_EP1
  44134 deploy    20   0  208.4g  38.3g   1.4g S  37.8   1.9 839:05.77 sglang::scheduler_DP5_TP5_EP5
  44130 deploy    20   0  208.4g  38.3g   1.4g S  37.6   1.9 838:51.63 sglang::scheduler_DP3_TP3_EP3
  44088 deploy    20   0   17.6g  16.4g 248.0m S   4.2   0.8  92:14.10 python3
`, time.Now().UTC().Format("15:04:05"))
}

func splitArgs(s string) []string {
	var out []string
	var cur strings.Builder
	var quote rune
	for _, r := range s {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '"' || r == '\'':
			quote = r
		case r == ' ' || r == '\t':
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func splitStatements(s string) []stmtPart {
	var out []stmtPart
	var cur strings.Builder
	var quote rune
	runes := []rune(s)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			}
			cur.WriteRune(r)
		case r == '"' || r == '\'':
			quote = r
			cur.WriteRune(r)
		case r == ';':
			out = append(out, stmtPart{cmd: cur.String(), op: ";"})
			cur.Reset()
		case r == '&' && i+1 < len(runes) && runes[i+1] == '&':
			out = append(out, stmtPart{cmd: cur.String(), op: "&&"})
			cur.Reset()
			i++
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		out = append(out, stmtPart{cmd: cur.String()})
	}
	return out
}

func splitPipes(s string) []string {
	var out []string
	var cur strings.Builder
	var quote rune
	for _, r := range s {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			}
			cur.WriteRune(r)
		case r == '"' || r == '\'':
			quote = r
			cur.WriteRune(r)
		case r == '|':
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func findUnquoted(s, sep string) int {
	var quote rune
	for i := 0; i < len(s); i++ {
		c := rune(s[i])
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if strings.HasPrefix(s[i:], sep) {
			return i
		}
	}
	return -1
}

func cleanBasename(p string) string {
	return path.Base(p)
}
