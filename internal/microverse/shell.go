package microverse

import (
	"fmt"
	"path"
	"sort"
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
	cwd := "/root"
	if user != "root" {
		cwd = "/home/deploy"
	}
	return &Shell{
		User:     user,
		RemoteIP: remoteIP,
		VFS:      NewVFS(hostname),
		Cwd:      cwd,
		Started:  time.Now().UTC(),
	}
}

func (s *Shell) Prompt() string {
	disp := s.Cwd
	if s.User == "root" && (disp == "/root" || strings.HasPrefix(disp, "/root/")) {
		disp = "~" + strings.TrimPrefix(disp, "/root")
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
			"  System load:  0.42               Processes:             118\n"+
			"  Usage of /:   34.2%% of 196.80GB  Users logged in:       1\n"+
			"  Memory usage: 28%%                IPv4 address for eth0: %s\n\n"+
			"Last login: %s from 10.42.0.12\n",
		s.VFS.FakeIP,
		time.Now().UTC().Add(-2*time.Hour).Format("Mon Jan _2 15:04:05 2006"),
	)
}

// Execute evaluates a command line inside the in-memory Microverse.
// Returns output text, exit code, and whether the session should close.
func (s *Shell) Execute(line string) (string, int, bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return "", 0, false
	}
	s.History = append(s.History, trimmed)

	// Support semicolon-chained commands (quote-aware, common in ssh "cmd1; cmd2").
	stmts := splitStatements(trimmed)
	if len(stmts) > 1 {
		var out strings.Builder
		lastCode := 0
		for _, part := range stmts {
			o, c, quit := s.execOne(strings.TrimSpace(part))
			out.WriteString(o)
			lastCode = c
			if quit {
				return out.String(), lastCode, true
			}
		}
		return out.String(), lastCode, false
	}

	return s.execOne(trimmed)
}

func (s *Shell) execOne(cmdLine string) (string, int, bool) {
	if cmdLine == "" {
		return "", 0, false
	}

	// Simple output redirection (`>` and `>>`) so attackers can drop decoy payloads into RAM.
	var redirPath string
	var redirAppend bool
	if idx := strings.Index(cmdLine, ">>"); idx != -1 {
		redirPath = strings.TrimSpace(cmdLine[idx+2:])
		cmdLine = strings.TrimSpace(cmdLine[:idx])
		redirAppend = true
	} else if idx := strings.Index(cmdLine, ">"); idx != -1 {
		redirPath = strings.TrimSpace(cmdLine[idx+1:])
		cmdLine = strings.TrimSpace(cmdLine[:idx])
	}

	args := splitArgs(cmdLine)
	if len(args) == 0 {
		return "", 0, false
	}

	// Handle `sudo <cmd>` transparently.
	if args[0] == "sudo" && len(args) > 1 {
		args = args[1:]
	}

	out, code, quit := s.dispatch(args)
	if redirPath != "" && code == 0 {
		target := s.VFS.Resolve(s.Cwd, redirPath)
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

func (s *Shell) dispatch(args []string) (string, int, bool) {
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
		return s.VFS.Hostname + "\n", 0, false

	case "id":
		if s.User == "root" {
			return "uid=0(root) gid=0(root) groups=0(root)\n", 0, false
		}
		return fmt.Sprintf("uid=1000(%s) gid=1000(%s) groups=1000(%s),27(sudo),999(docker)\n", s.User, s.User, s.User), 0, false

	case "uname":
		if len(rest) == 0 {
			return "Linux\n", 0, false
		}
		if rest[0] == "-r" {
			return "6.8.0-49-generic\n", 0, false
		}
		return s.VFS.Kernel + "\n", 0, false

	case "echo":
		return strings.Join(rest, " ") + "\n", 0, false

	case "cd":
		target := "/root"
		if len(rest) > 0 {
			target = rest[0]
		}
		abs := s.VFS.Resolve(s.Cwd, target)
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
		return s.cmdCat(rest)

	case "head":
		return s.cmdHead(rest)

	case "touch":
		for _, t := range rest {
			abs := s.VFS.Resolve(s.Cwd, t)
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
			abs := s.VFS.Resolve(s.Cwd, t)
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
			if err := s.VFS.Remove(s.VFS.Resolve(s.Cwd, t), recursive); err != nil {
				return fmt.Sprintf("rm: cannot remove '%s': %v\n", t, err), 1, false
			}
		}
		return "", 0, false

	case "find":
		start := s.Cwd
		if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
			start = s.VFS.Resolve(s.Cwd, rest[0])
		}
		var b strings.Builder
		s.VFS.Walk(start, func(p string, _ *Node) {
			b.WriteString(p + "\n")
		})
		return b.String(), 0, false

	case "grep":
		return s.cmdGrep(rest)

	case "ps":
		return s.cmdPS(), 0, false

	case "ss", "netstat":
		return `Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   LISTEN 0      128    0.0.0.0:22         0.0.0.0:*         users:(("sshd",pid=1142,fd=3))
tcp   LISTEN 0      4096   127.0.0.1:8000     0.0.0.0:*         users:(("python3",pid=1892,fd=7))
tcp   LISTEN 0      4096   10.42.8.19:9100    0.0.0.0:*         users:(("node_exporter",pid=1520,fd=5))
`, 0, false

	case "ip":
		return fmt.Sprintf(`1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN
    inet 127.0.0.1/8 scope host lo
2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP
    inet %s/24 brd 10.42.8.255 scope global eth0
`, s.VFS.FakeIP), 0, false

	case "uptime":
		return fmt.Sprintf(" %s up 21 days,  7:55,  1 user,  load average: 0.42, 0.38, 0.31\n",
			time.Now().UTC().Format("15:04:05")), 0, false

	case "w", "who":
		return fmt.Sprintf("USER     TTY      FROM             LOGIN@   IDLE   WHAT\n%-8s pts/0    %-16s %s  0.00s  -bash\n",
			s.User, s.RemoteIP, s.Started.Format("15:04")), 0, false

	case "free":
		return `               total        used        free      shared  buff/cache   available
Mem:           251Gi        71Gi       142Gi       1.2Gi        38Gi       176Gi
Swap:          8.0Gi          0B       8.0Gi
`, 0, false

	case "df":
		return `Filesystem      Size  Used Avail Use% Mounted on
/dev/nvme0n1p2  197G   68G  120G  36% /
tmpfs           126G     0  126G   0% /dev/shm
/dev/nvme1n1    3.5T  1.4T  2.0T  42% /srv/inference
`, 0, false

	case "env":
		return fmt.Sprintf(`USER=%s
HOME=%s
SHELL=/bin/bash
TERM=xterm-256color
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
CUDA_VISIBLE_DEVICES=0,1,2,3
`, s.User, s.homeDir()), 0, false

	case "history":
		var b strings.Builder
		for i, h := range s.History {
			fmt.Fprintf(&b, "%5d  %s\n", i+1, h)
		}
		return b.String(), 0, false

	case "nvidia-smi":
		return `+-----------------------------------------------------------------------------------------+
| NVIDIA-SMI 550.90.07              Driver Version: 550.90.07      CUDA Version: 12.4     |
|-----------------------------------------+------------------------+----------------------+
| GPU  Name                 Persistence-M | Bus-Id          Disp.A | Volatile Uncorr. ECC |
|   0  NVIDIA H100 80GB HBM3          On  | 00000000:1B:00.0 Off   |                    0 |
|   1  NVIDIA H100 80GB HBM3          On  | 00000000:3D:00.0 Off   |                    0 |
+-----------------------------------------+------------------------+----------------------+
`, 0, false

	case "curl", "wget":
		return fmt.Sprintf("%s: (7) Failed to connect: Network is unreachable (egress policy)\n", cmd), 7, false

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
	return "/home/deploy"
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
		abs := s.VFS.Resolve(s.Cwd, t)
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
		abs := s.VFS.Resolve(s.Cwd, a)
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

func (s *Shell) cmdHead(args []string) (string, int, bool) {
	if len(args) == 0 {
		return "", 0, false
	}
	target := args[len(args)-1]
	abs := s.VFS.Resolve(s.Cwd, target)
	n, ok := s.VFS.Lookup(abs)
	if !ok || n.IsDir {
		return fmt.Sprintf("head: cannot open '%s' for reading: No such file or directory\n", target), 1, false
	}
	lines := strings.Split(n.Content, "\n")
	if len(lines) > 10 {
		lines = lines[:10]
	}
	return strings.Join(lines, "\n") + "\n", 0, false
}

func (s *Shell) cmdGrep(args []string) (string, int, bool) {
	if len(args) < 2 {
		return "usage: grep PATTERN FILE\n", 2, false
	}
	pat := args[0]
	target := args[1]
	abs := s.VFS.Resolve(s.Cwd, target)
	n, ok := s.VFS.Lookup(abs)
	if !ok || n.IsDir {
		return fmt.Sprintf("grep: %s: No such file or directory\n", target), 2, false
	}
	var b strings.Builder
	for _, line := range strings.Split(n.Content, "\n") {
		if strings.Contains(line, pat) {
			b.WriteString(line + "\n")
		}
	}
	if b.Len() == 0 {
		return "", 1, false
	}
	return b.String(), 0, false
}

func (s *Shell) cmdPS() string {
	return fmt.Sprintf(`USER       PID %%CPU %%MEM    VSZ   RSS TTY      STAT START   TIME COMMAND
root         1  0.0  0.0 169312 13204 ?        Ss   Nov14   1:42 /sbin/init
root       612  0.0  0.0  74208  9112 ?        Ss   Nov14   0:19 /usr/bin/nvidia-persistenced --verbose
root      1142  0.0  0.0  15428  5820 ?        Ss   Nov14   0:04 sshd: /usr/sbin/sshd -D [listener]
deploy    1892 14.2 18.4 8924112 4712084 ?     Sl   Nov14 842:11 /usr/bin/python3 /srv/inference/server.py --port 8000
root      1520  0.1  0.0 724108 18420 ?        Ssl  Nov14  12:08 /usr/local/bin/node_exporter
root      9412  0.0  0.0  17892  8420 ?        Ss   %s   0:00 sshd: %s@pts/0
%-10s 9419  0.0  0.0   9840  5120 pts/0    Ss   %s   0:00 -bash
%-10s 9441  0.0  0.0  10412  3480 pts/0    R+   %s   0:00 ps aux
`, s.Started.Format("15:04"), s.User, s.User, s.Started.Format("15:04"), s.User, time.Now().UTC().Format("15:04"))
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

func splitStatements(s string) []string {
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
		case r == ';':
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

func cleanBasename(p string) string {
	return path.Base(p)
}
