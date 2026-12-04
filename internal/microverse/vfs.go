package microverse

import (
	"fmt"
	"path"
	"sort"
	"strings"
	"time"
)

type Node struct {
	Name    string
	IsDir   bool
	Mode    string
	Owner   string
	Group   string
	ModTime time.Time
	Content string
	Children map[string]*Node
}

type VFS struct {
	Root     *Node
	Hostname string
	Kernel   string
	FakeIP   string
}

func NewVFS(hostname string) *VFS {
	if hostname == "" {
		hostname = "prod-gpu-01"
	}
	now := time.Now().UTC()
	v := &VFS{
		Hostname: hostname,
		Kernel:   "Linux " + hostname + " 6.8.0-49-generic #49-Ubuntu SMP PREEMPT_DYNAMIC x86_64 GNU/Linux",
		FakeIP:   "10.42.8.19",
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
		"/etc", "/etc/ssh", "/proc", "/root", "/root/.ssh",
		"/home", "/home/deploy", "/srv", "/srv/inference",
		"/var", "/var/log", "/tmp", "/opt", "/usr", "/usr/bin",
	}
	for _, d := range dirs {
		_ = v.MkdirAll(d, "root", now.Add(-48*time.Hour))
	}

	v.mustWrite("/etc/hostname", hostname+"\n", "-rw-r--r--", "root", now.Add(-72*time.Hour))
	v.mustWrite("/etc/os-release", `PRETTY_NAME="Ubuntu 24.04.2 LTS"
NAME="Ubuntu"
VERSION_ID="24.04"
VERSION="24.04.2 LTS (Noble Numbat)"
ID=ubuntu
HOME_URL="https://www.ubuntu.com/"
`, "-rw-r--r--", "root", now.Add(-72*time.Hour))

	v.mustWrite("/etc/hosts", fmt.Sprintf("127.0.0.1 localhost\n127.0.1.1 %s\n10.42.8.19 %s.internal %s\n", hostname, hostname, hostname), "-rw-r--r--", "root", now.Add(-72*time.Hour))

	v.mustWrite("/etc/passwd", `root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
sshd:x:108:65534::/run/sshd:/usr/sbin/nologin
deploy:x:1000:1000:MLOps Deploy,,,:/home/deploy:/bin/bash
inference:x:1001:1001:Inference Worker:/srv/inference:/bin/bash
`, "-rw-r--r--", "root", now.Add(-60*time.Hour))

	v.mustWrite("/etc/shadow", "root:$6$canary$NOTAREALHASH000000000000000000000000000000:19950:0:99999:7:::\ndeploy:*:19950:0:99999:7:::\n", "-rw-r-----", "root", now.Add(-60*time.Hour))

	v.mustWrite("/proc/version", "Linux version 6.8.0-49-generic (buildd@lcy02-amd64-042) (x86_64-linux-gnu-gcc-13) #49-Ubuntu SMP PREEMPT_DYNAMIC\n", "-r--r--r--", "root", now)
	v.mustWrite("/proc/uptime", "1842912.44 14712091.18\n", "-r--r--r--", "root", now)
	v.mustWrite("/proc/cpuinfo", "processor\t: 0\nmodel name\t: AMD EPYC 9654 96-Core Processor\ncpu MHz\t\t: 2400.000\ncache size\t: 1024 KB\n", "-r--r--r--", "root", now)

	v.mustWrite("/srv/inference/.env", `# Internal model serving config (decoy canary)
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7CANARY0
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYCANARYKEY
MODEL_WEIGHTS_URI=s3://internal-model-vault-canary/weights-v4
INTERNAL_API_TOKEN=hx_canary_91f0a8d2c3b4e5f67890
DATABASE_URL=postgres://inference:canary_only_not_real@10.42.8.5:5432/telemetry
`, "-rw-------", "root", now.Add(-6*time.Hour))

	v.mustWrite("/srv/inference/README.md", `# Inference Node (prod-gpu-01)

Runs the internal vLLM / SGLang worker on 127.0.0.1:8000 behind local TLS.
Do not rotate keys in .env without notifying #mlops-oncall.
`, "-rw-r--r--", "deploy", now.Add(-24*time.Hour))

	v.mustWrite("/srv/inference/server.py", `#!/usr/bin/env python3
"""Simulated worker stub inside the eBPF Microverse."""
import os
print("Serving internal weights from", os.getenv("MODEL_WEIGHTS_URI", "local"))
`, "-rwxr-xr-x", "deploy", now.Add(-20*time.Hour))

	v.mustWrite("/root/.bash_history", `systemctl status inference-worker
nvidia-smi
cat /srv/inference/.env | grep MODEL_WEIGHTS
ss -tlnp
journalctl -u inference-worker -n 40
`, "-rw-------", "root", now.Add(-3*time.Hour))

	v.mustWrite("/root/.ssh/authorized_keys", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICanaryKeyNotValidOnRealHost0000000000000 ops@internal\n", "-rw-------", "root", now.Add(-30*time.Hour))

	v.mustWrite("/home/deploy/notes.txt", "TODO: migrate staging secrets off prod-gpu-01 before Friday audit.\n", "-rw-r--r--", "deploy", now.Add(-12*time.Hour))

	v.mustWrite("/var/log/auth.log", fmt.Sprintf("%s %s sshd[1142]: Server listening on 0.0.0.0 port 22.\n%s %s sshd[2410]: Accepted publickey for deploy from 10.42.0.12 port 51924 ssh2\n",
		now.Add(-5*time.Hour).Format("Jan _2 15:04:05"), hostname,
		now.Add(-2*time.Hour).Format("Jan _2 15:04:05"), hostname), "-rw-r-----", "root", now.Add(-2*time.Hour))

	return v
}

func (v *VFS) mustWrite(p, content, mode, owner string, mod time.Time) {
	_ = v.WriteFile(p, content, mode, owner, mod)
}

func (v *VFS) Resolve(cwd, target string) string {
	if target == "" {
		return cwd
	}
	if strings.HasPrefix(target, "~") {
		if target == "~" {
			target = "/root"
		} else if strings.HasPrefix(target, "~/") {
			target = "/root/" + strings.TrimPrefix(target, "~/")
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
	if absPath == "/" {
		return nil
	}
	parts := strings.Split(strings.TrimPrefix(absPath, "/"), "/")
	cur := v.Root
	for _, part := range parts {
		if !cur.IsDir {
			return fmt.Errorf("not a directory: %s", part)
		}
		next, ok := cur.Children[part]
		if !ok {
			next = &Node{
				Name:     part,
				IsDir:    true,
				Mode:     "drwxr-xr-x",
				Owner:    owner,
				Group:    owner,
				ModTime:  mod,
				Children: map[string]*Node{},
			}
			cur.Children[part] = next
		} else if !next.IsDir {
			return fmt.Errorf("file exists: %s", part)
		}
		cur = next
	}
	return nil
}

func (v *VFS) WriteFile(absPath, content, mode, owner string, mod time.Time) error {
	absPath = path.Clean(absPath)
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
	parent.Children[base] = &Node{
		Name:    base,
		IsDir:   false,
		Mode:    mode,
		Owner:   owner,
		Group:   owner,
		ModTime: mod,
		Content: content,
	}
	return nil
}

func (v *VFS) AppendFile(absPath, content, owner string, mod time.Time) error {
	if existing, ok := v.Lookup(absPath); ok {
		if existing.IsDir {
			return fmt.Errorf("is a directory: %s", absPath)
		}
		existing.Content += content
		existing.ModTime = mod
		return nil
	}
	return v.WriteFile(absPath, content, "-rw-r--r--", owner, mod)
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
