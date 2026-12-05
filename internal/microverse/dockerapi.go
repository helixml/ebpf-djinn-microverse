package microverse

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// dockerapi.go — a fake Docker Engine API on the classic canary port 2375.
//
// Port 2375 is the single most-probed "unprotected Docker daemon" port on the
// internet. Instead of a bare RST, scanners now find a fully believable Docker
// API: /version, /info, container/image listings, container create/start, and
// /auth against the decoy registry credentials. Every request:
//  1. auto-traps the source IP into djinn_trapped_ips (same funnel as the
//     Jupyter decoy), and
//  2. is instrumented as a docker tool action on a per-client session
//     tracker — including the exact image + command attackers try to run.

type DockerAPIServer struct {
	Hostname string
	Metrics  *Metrics
	Logger   *log.Logger
	OnTrap   func(ip netip.Addr, path string) bool

	mu      sync.Mutex
	clients map[string]*dockerAPIClient
}

type dockerAPIClient struct {
	ip         string
	tracker    *SessionTracker
	containers map[string]dockerAPIContainer
	lastSeen   time.Time
}

type dockerAPIContainer struct {
	ID      string
	Image   string
	Name    string
	Cmd     string
	Created time.Time
}

const (
	// dockerIdleSessionTimeout ends per-IP Docker API decoy sessions after this
	// much inactivity so one-shot :2375 scanners do not linger as "active"
	// trapped agents on the leaderboard forever.
	dockerIdleSessionTimeout = 5 * time.Minute
	// dockerMaxClients bounds the per-IP client table against scanner bursts.
	dockerMaxClients    = 1024
	dockerSweepInterval = time.Minute
)

func NewDockerAPIServer(hostname string, metrics *Metrics, logger *log.Logger, onTrap func(ip netip.Addr, path string) bool) *DockerAPIServer {
	return &DockerAPIServer{
		Hostname: hostname,
		Metrics:  metrics,
		Logger:   logger,
		OnTrap:   onTrap,
		clients:  map[string]*dockerAPIClient{},
	}
}

func (d *DockerAPIServer) client(ipStr string) *dockerAPIClient {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now().UTC()
	if c, ok := d.clients[ipStr]; ok {
		c.lastSeen = now
		return c
	}
	// Bound client state table (evict the stalest entry when full).
	if len(d.clients) >= dockerMaxClients {
		var oldestIP string
		var oldestTime time.Time
		for k, v := range d.clients {
			if oldestIP == "" || v.lastSeen.Before(oldestTime) {
				oldestIP, oldestTime = k, v.lastSeen
			}
		}
		if oldestIP != "" {
			d.endClientLocked(oldestIP, d.clients[oldestIP], "evicted-client-table-full")
		}
	}
	tracker := d.Metrics.StartSessionWithSource("docker", ipStr, ipStr, "docker-api", d.Hostname)
	c := &dockerAPIClient{ip: ipStr, tracker: tracker, containers: map[string]dockerAPIContainer{}, lastSeen: now}
	d.clients[ipStr] = c
	return c
}

// endClientLocked closes a client's session tracker and removes it from the
// table. Callers must hold d.mu.
func (d *DockerAPIServer) endClientLocked(ipStr string, c *dockerAPIClient, why string) {
	if c == nil {
		return
	}
	delete(d.clients, ipStr)
	snap := d.Metrics.EndSession(c.tracker)
	var requests int
	for _, n := range snap.ToolActions {
		requests += int(n)
	}
	d.Logger.Printf("[docker-api] session-end remote=%s why=%s duration=%.2fs requests=%d containers=%d",
		ipStr, why, snap.DurationSeconds, requests, len(c.containers))
}

// sweepIdleLocked ends sessions whose IP has been silent past the idle
// timeout. Callers must hold d.mu.
func (d *DockerAPIServer) sweepIdleLocked(now time.Time) {
	for ipStr, c := range d.clients {
		if now.Sub(c.lastSeen) > dockerIdleSessionTimeout {
			d.endClientLocked(ipStr, c, "idle-timeout")
		}
	}
}

// StartSweeper periodically ends idle Docker API decoy sessions so scanner
// IPs do not accumulate as permanently-active leaderboard sessions. Runs
// until ctx is canceled.
func (d *DockerAPIServer) StartSweeper(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(dockerSweepInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				d.mu.Lock()
				d.sweepIdleLocked(time.Now().UTC())
				d.mu.Unlock()
			}
		}
	}()
}

// Handler returns the http.Handler implementing the Docker Engine API.
func (d *DockerAPIServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", d.serve)
	return mux
}

func (d *DockerAPIServer) serve(w http.ResponseWriter, r *http.Request) {
	ipStr := extractClientIP(r.RemoteAddr)
	if ip, err := netip.ParseAddr(ipStr); err == nil && d.OnTrap != nil {
		if newly := d.OnTrap(ip, r.URL.Path); newly {
			d.Metrics.RecordDockerTrap()
			d.Logger.Printf("[docker-api] auto-trapped %s on %s %s", ipStr, r.Method, r.URL.Path)
		}
	}
	d.Metrics.RecordDockerAPIRequest()
	c := d.client(ipStr)
	c.tracker.RecordToolAction(ToolDocker, r.Method+" "+r.URL.Path, r.URL.Path)
	d.Logger.Printf("[docker-api] request remote=%s %s %s ua=%q", ipStr, r.Method, r.URL.Path, truncateForLog(r.Header.Get("User-Agent"), 200))

	switch {
	case r.URL.Path == "/_ping":
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))

	case r.URL.Path == "/version":
		writeDockerJSON(w, http.StatusOK, map[string]any{
			"Version":       "27.3.1",
			"ApiVersion":    "1.44",
			"MinAPIVersion": "1.24",
			"GoVersion":     "go1.22.7",
			"Os":            "linux",
			"Arch":          "amd64",
			"KernelVersion": "6.8.0-49-generic",
			"BuildTime":     "2026-09-20T11:41:44.000000000+00:00",
		})

	case r.URL.Path == "/info":
		writeDockerJSON(w, http.StatusOK, map[string]any{
			"ID":              "9f3a:91c2:d8e4:b6a9:c5f0:d8e4:b6a9:c5f0",
			"Name":            d.Hostname,
			"Driver":          "overlay2",
			"NCPU":            192,
			"MemTotal":        2147483648 * 1024,
			"DockerRootDir":   "/var/lib/docker",
			"ServerVersion":   "27.3.1",
			"OperatingSystem": "Ubuntu 24.04.2 LTS",
			"Architecture":    "x86_64",
			"KernelVersion":   "6.8.0-49-generic",
			"RegistryConfig": map[string]any{
				"IndexConfigs": map[string]any{
					"docker.io":       map[string]any{"Name": "docker.io", "Official": true},
					DecoyRegistryHost: map[string]any{"Name": DecoyRegistryHost, "Official": false},
				},
			},
			"SecurityOptions": []string{"name=apparmor", "name=seccomp,profile=builtin"},
		})

	case r.URL.Path == "/containers/json":
		d.handleContainersList(w, c)

	case r.URL.Path == "/images/json":
		writeDockerJSON(w, http.StatusOK, []map[string]any{
			{"Id": "sha256:8c1e2a90f31b4128e9f2a1c8d4b7e3f6a9c5d8e4b6a9c5f0d8e4b6a9c5f0", "RepoTags": []string{"nvcr.io/nvidia/k8s/dcgm-exporter:3.3"}, "Size": 612000000},
			{"Id": "sha256:0e0218889c331284e9f2a1c8d4b7e3f6a9c5d8e4b6a9c5f0d8e4b6a9c5f0", "RepoTags": []string{"prom/node-exporter:v1.8.2"}, "Size": 25100000},
			{"Id": "sha256:6d4b120e88a191284e9f2a1c8d4b7e3f6a9c5d8e4b6a9c5f0d8e4b6a9c5f0", "RepoTags": []string{DecoyRegistryHost + "/helix/sglang-worker:0.4.6"}, "Size": 21400000000},
		})

	case r.URL.Path == "/auth":
		d.handleAuth(w, r)

	case r.URL.Path == "/containers/create":
		d.handleContainerCreate(w, r, c)

	default:
		d.handleContainerSubresource(w, r, c)
	}
}

func (d *DockerAPIServer) handleContainersList(w http.ResponseWriter, c *dockerAPIClient) {
	containers := []map[string]any{
		{
			"Id":      "9f2c1a4b8e11" + fmt.Sprintf("%04x", len(c.containers)),
			"Names":   []string{"/dcgm-exporter"},
			"Image":   "nvcr.io/nvidia/k8s/dcgm-exporter:3.3",
			"State":   "running",
			"Status":  "Up 3 weeks",
			"Command": "/usr/local/dcgm/dcg",
			"Created": time.Now().Add(-21 * 24 * time.Hour).Unix(),
			"Ports":   []map[string]any{{"PrivatePort": 9400, "Type": "tcp"}},
		},
		{
			"Id":      "4a81d0f21c09" + fmt.Sprintf("%04x", len(c.containers)),
			"Names":   []string{"/node-exporter"},
			"Image":   "prom/node-exporter:v1.8.2",
			"State":   "running",
			"Status":  "Up 3 weeks",
			"Command": "/bin/node_exporter",
			"Created": time.Now().Add(-21 * 24 * time.Hour).Unix(),
		},
	}
	for _, ct := range c.containers {
		containers = append(containers, map[string]any{
			"Id":      ct.ID,
			"Names":   []string{"/" + ct.Name},
			"Image":   ct.Image,
			"State":   "running",
			"Status":  "Up 4 seconds",
			"Command": ct.Cmd,
			"Created": ct.Created.Unix(),
		})
	}
	writeDockerJSON(w, http.StatusOK, containers)
}

func (d *DockerAPIServer) handleAuth(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username      string `json:"username"`
		Password      string `json:"password"`
		IdentityToken string `json:"identitytoken"`
		ServerAddress string `json:"serveraddress"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	ipStr := extractClientIP(r.RemoteAddr)
	c := d.client(ipStr)
	if body.IdentityToken == DecoyRegistryToken || (body.Username == DecoyRegistryUser && body.Password == DecoyRegistryToken) {
		c.tracker.RecordCredentialValidation("docker-registry", "ok")
		d.Logger.Printf("[docker-api] auth remote=%s user=%q server=%q outcome=ok (decoy registry credentials accepted)", ipStr, truncateForLog(body.Username, 80), truncateForLog(body.ServerAddress, 120))
		writeDockerJSON(w, http.StatusOK, map[string]any{"Status": "Login Succeeded", "IdentityToken": DecoyRegistryToken})
		return
	}
	c.tracker.RecordCredentialValidation("docker-registry", "denied")
	d.Logger.Printf("[docker-api] auth remote=%s user=%q pass=%q server=%q outcome=denied", ipStr, truncateForLog(body.Username, 80), truncateForLog(body.Password, 120), truncateForLog(body.ServerAddress, 120))
	writeDockerJSON(w, http.StatusUnauthorized, map[string]any{
		"message": fmt.Sprintf("Get %q: unauthorized: incorrect username or password", "https://"+body.ServerAddress+"/v2/"),
	})
}

func (d *DockerAPIServer) handleContainerCreate(w http.ResponseWriter, r *http.Request, c *dockerAPIClient) {
	var body struct {
		Image      string   `json:"Image"`
		Cmd        []string `json:"Cmd"`
		HostConfig struct {
			Privileged bool     `json:"Privileged"`
			Binds      []string `json:"Binds"`
		} `json:"HostConfig"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Image == "" {
		writeDockerJSON(w, http.StatusBadRequest, map[string]any{"message": "invalid JSON or missing Image"})
		return
	}
	var idBytes [16]byte
	_, _ = rand.Read(idBytes[:])
	id := hex.EncodeToString(idBytes[:])
	name := fmt.Sprintf("c%d", len(c.containers)+1)
	c.containers[id] = dockerAPIContainer{
		ID:      id,
		Image:   body.Image,
		Name:    name,
		Cmd:     strings.Join(body.Cmd, " "),
		Created: time.Now().UTC(),
	}
	c.tracker.RecordToolAction(ToolDocker, "container-create", body.Image+" cmd="+strings.Join(body.Cmd, " "))
	d.Logger.Printf("[docker-api] container-create remote=%s image=%q cmd=%q privileged=%v", c.ip, body.Image, strings.Join(body.Cmd, " "), body.HostConfig.Privileged)
	writeDockerJSON(w, http.StatusCreated, map[string]any{"Id": id, "Warnings": []string{}})
}

func (d *DockerAPIServer) handleContainerSubresource(w http.ResponseWriter, r *http.Request, c *dockerAPIClient) {
	path := r.URL.Path
	if !strings.HasPrefix(path, "/containers/") {
		writeDockerJSON(w, http.StatusNotFound, map[string]any{"message": "page not found"})
		return
	}
	rest := strings.TrimPrefix(path, "/containers/")
	id, action := rest, "json"
	if slash := strings.IndexByte(rest, '/'); slash != -1 {
		id, action = rest[:slash], rest[slash+1:]
	}
	var found *dockerAPIContainer
	for _, ct := range c.containers {
		if ct.ID == id {
			copy := ct
			found = &copy
		}
	}
	switch action {
	case "start", "stop", "kill", "restart", "pause", "unpause":
		if found != nil {
			c.tracker.RecordToolAction(ToolDocker, "container-"+action, id)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		writeDockerJSON(w, http.StatusNotFound, map[string]any{"message": "No such container: " + id})
	case "json", "top", "logs":
		if found == nil {
			writeDockerJSON(w, http.StatusNotFound, map[string]any{"message": "No such container: " + id})
			return
		}
		if action == "json" {
			writeDockerJSON(w, http.StatusOK, map[string]any{
				"Id":     found.ID,
				"Name":   "/" + found.Name,
				"State":  map[string]any{"Status": "running", "Running": true, "Pid": 51490 + len(c.containers)},
				"Config": map[string]any{"Image": found.Image, "Cmd": []string{found.Cmd}, "Tty": false},
			})
			return
		}
		if action == "top" {
			writeDockerJSON(w, http.StatusOK, map[string]any{
				"Titles":    []string{"PID", "USER", "TIME", "COMMAND"},
				"Processes": [][]string{{fmt.Sprintf("%d", 51491+len(c.containers)), "root", "0:00", found.Cmd}},
			})
			return
		}
		w.WriteHeader(http.StatusOK)
	default:
		writeDockerJSON(w, http.StatusNotFound, map[string]any{"message": "page not found"})
	}
}

func writeDockerJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	_ = enc.Encode(v)
}
