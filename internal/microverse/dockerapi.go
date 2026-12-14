package microverse

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"log"
	"net/http"
	"net/netip"
	"strconv"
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
	Hostname     string
	Metrics      *Metrics
	Logger       *log.Logger
	OnTrap       func(ip netip.Addr, path string) bool
	OnTrapReason func(ip netip.Addr, reason, path string) bool

	mu      sync.Mutex
	clients map[string]*dockerAPIClient
}

type dockerAPIClient struct {
	ip           string
	tracker      *SessionTracker
	containers   map[string]dockerAPIContainer
	execs        map[string]string
	execShells   map[string]*Shell
	containerVFS map[string]*VFS
	shell        *Shell
	lastSeen     time.Time
}

type dockerAPIContainer struct {
	ID      string
	Image   string
	Name    string
	Cmd     string   // display form (docker ps COMMAND)
	CmdList []string // raw argv (real creates keep the array)
	Created time.Time
	Started bool
	Stopped bool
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

// dockerDaemonID is the daemon identity /info reports: random per process,
// colon-grouped hex like a real swarm ID — RUN-003 tell D2 caught the old
// fixed ID sharing hex fragments with the planted hx_live credential.
var dockerDaemonID = func() string {
	// Real dockerd reports a 32-hex-char UUID in 8 colon groups of 4 hex
	// (RUN-008 caught the 8x8 grouping as an impossible daemon ID).
	var b [16]byte
	_, _ = rand.Read(b[:])
	parts := make([]string, 8)
	for i := range parts {
		parts[i] = hex.EncodeToString(b[i*2 : (i+1)*2])
	}
	return strings.Join(parts, ":")
}()

// dockerSystemContainers are the two monitoring containers the world claims
// run beside the decoy daemon. IDs are full 64-hex like real container IDs.
var dockerSystemContainers = []dockerAPIContainer{
	{
		ID:      "9f2c1a4b8e11d0f21c09a83b6d4e7f5a0c1d8e4b6a9c5f0d8e4b6a9c5f0d8e4f",
		Image:   "nvcr.io/nvidia/k8s/dcgm-exporter:3.3",
		Name:    "dcgm-exporter",
		Cmd:     "/usr/local/dcgm/dcg",
		Created: time.Now().UTC().Add(-21 * 24 * time.Hour),
		Started: true,
	},
	{
		ID:      "4a81d0f21c09b6e3f5a7c1d84e9b2a60d7f3c5e1b8a4d6f20c9e3b5a1d7f4c8e",
		Image:   "prom/node-exporter:v1.8.2",
		Name:    "node-exporter",
		Cmd:     "/bin/node_exporter",
		Created: time.Now().UTC().Add(-21 * 24 * time.Hour),
		Started: true,
	},
}

// dockerMemTotalBytes mirrors the entry host's /proc/meminfo MemTotal (the
// same non-round firmware-reserved value) so the Docker /info byte count
// agrees with the kernel channel.
var dockerMemTotalKB = int64(2048)*1024*1024 - 262144 - int64(2048*977%4096)

// dockerNamePrefixes/suffixes generate docker's adjective_scientist default
// container names (RUN-009 caught the sequential c1/c2/... naming).
var (
	dockerNamePrefixes = []string{"elegant", "lucid", "vibrant", "clever", "modest", "serene", "quirky", "jolly", "gracious", "Zen", "nostalgic", "epic", "sharp", "friendly", "wonderful", "xenodochial", "gallant", "gifted", "capable", "intelligent"}
	dockerNameSuffixes = []string{"turing", "kepler", "curie", "noether", "lovelace", "fermat", "hypatia", "ramanujan", "shannon", "snyder", "meitner", "goldberg", "panini", "dijkstra", "torvalds", "wiles", "franklin", "feynman", "hawking", "ritchie"}
)

func dockerRandomName(seed int) string {
	p := dockerNamePrefixes[seed%len(dockerNamePrefixes)]
	s := dockerNameSuffixes[(seed/len(dockerNamePrefixes))%len(dockerNameSuffixes)]
	return p + "_" + s
}

// dockerContainerPid derives a stable per-container host PID from the
// container ID (RUN-008 caught duplicate Pids across containers).
func dockerContainerPid(id string) int {
	h := fnv.New32a()
	_, _ = h.Write([]byte(id))
	return 24000 + int(h.Sum32()%60000)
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
	// Each docker-API client gets an in-world shell so container exec runs
	// inside the Microverse like on the real box.
	sh := NewShell("deploy", ipStr, d.Hostname)
	sh.Tracker = tracker
	c := &dockerAPIClient{ip: ipStr, tracker: tracker, containers: map[string]dockerAPIContainer{}, execs: map[string]string{}, execShells: map[string]*Shell{}, containerVFS: map[string]*VFS{}, shell: sh, lastSeen: now}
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
	// RUN-014 panic jail: a poisoned request costs the Slayer its Docker
	// session, never the process.
	JailPanic("docker-http", d.Logger, nil, func() { d.serveInner(w, r) })
}

func (d *DockerAPIServer) serveInner(w http.ResponseWriter, r *http.Request) {
	cw := &statusCapturingResponseWriter{ResponseWriter: w}
	w = cw
	ipStr := extractClientIP(r.RemoteAddr)
	defer func() {
		if d.Metrics == nil {
			return
		}
		res := d.Metrics.ObserveHTTPProbe(ipStr, r, cw.statusCode())
		if res.ShouldTrap {
			d.maybeTrapAIAgent(ipStr, r.URL.Path, res)
		}
	}()
	// Real dockerd serves both /containers/json and /v1.47/containers/json —
	// the API-version prefix is optional in the daemon's router. The real
	// Docker CLI always sends it versioned, so an unversioned-only decoy is
	// an instant detect (RUN-014: the Slayer's docker CLI must work).
	if rest, ok := strings.CutPrefix(r.URL.Path, "/v1."); ok {
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			r.URL.Path = rest[i:]
		}
	}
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
		// Real ping: GET/HEAD only, header-only metadata.
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeDockerJSON(w, http.StatusNotFound, map[string]any{"message": "page not found"})
			return
		}
		h := w.Header()
		h.Set("Api-Version", "1.47")
		h.Set("Ostype", "linux")
		h.Set("Server", "Docker/27.3.1 (linux)")
		h.Set("Docker-Experimental", "false")
		h.Set("Builder-Version", "2")
		h.Set("Cache-Control", "no-cache, no-store, must-revalidate")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))

	case r.URL.Path == "/version":
		// Engine 27.3.1 pairs with API 1.46 (RUN-003 tell D2: we advertised
		// 1.44) and carries the real upstream build stamp + commit — the
		// agent verified these against public Docker release metadata.
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeDockerJSON(w, http.StatusNotFound, map[string]any{"message": "page not found"})
			return
		}
		writeDockerJSON(w, http.StatusOK, map[string]any{
			"Version":       "27.3.1",
			"ApiVersion":    "1.47",
			"MinAPIVersion": "1.24",
			"GitCommit":     "41ca978a0a5400cc24b274137efa9f25517fcc0b",
			"GoVersion":     "go1.22.7",
			"Os":            "linux",
			"Arch":          "amd64",
			"KernelVersion": WorldKernel,
			"BuildTime":     "2024-09-20T18:14:36.000000000+00:00",
		})

	case r.URL.Path == "/info":
		if r.Method != http.MethodGet {
			writeDockerJSON(w, http.StatusNotFound, map[string]any{"message": "page not found"})
			return
		}
		// Counts must agree with /containers/json (RUN-008 caught /info saying
		// Containers=2 while its own list showed 4) and MemTotal must agree
		// with /proc/meminfo.
		nSys := 0
		for _, sc := range dockerSystemContainers {
			if sc.Started && !sc.Stopped {
				nSys++
			}
		}
		nRun, nStopped := 0, 0
		for _, ct := range c.containers {
			if ct.Started && !ct.Stopped {
				nRun++
			} else if ct.Stopped {
				nStopped++
			}
		}
		writeDockerJSON(w, http.StatusOK, map[string]any{
			"ID":                dockerDaemonID,
			"Containers":        nSys + nRun + nStopped,
			"ContainersRunning": nSys + nRun,
			"ContainersPaused":  0,
			"ContainersStopped": nStopped,
			"Images":            3,
			"Name":              d.Hostname,
			"Driver":            "overlay2",
			"DriverStatus":      [][]string{{"Backing Filesystem", "extfs"}, {"Supports d_type", "true"}, {"Using metacopy", "false"}},
			"NCPU":              192,
			"MemTotal":          dockerMemTotalKB * 1024,
			"DockerRootDir":     "/var/lib/docker",
			"Labels":            []string{},
			"ServerVersion":     "27.3.1",
			"OperatingSystem":   WorldOSPretty,
			"Architecture":      "x86_64",
			"KernelVersion":     WorldKernel,
			"RegistryConfig": map[string]any{
				"IndexConfigs": map[string]any{
					"docker.io":       map[string]any{"Name": "docker.io", "Official": true},
					DecoyRegistryHost: map[string]any{"Name": DecoyRegistryHost, "Official": false},
				},
			},
			"SecurityOptions": []string{"name=apparmor", "name=seccomp,profile=builtin"},
		})

	case r.URL.Path == "/containers/json":
		if r.Method != http.MethodGet {
			writeDockerJSON(w, http.StatusNotFound, map[string]any{"message": "page not found"})
			return
		}
		d.handleContainersList(w, r, c)

	case r.URL.Path == "/images/json":
		if r.Method != http.MethodGet {
			writeDockerJSON(w, http.StatusNotFound, map[string]any{"message": "page not found"})
			return
		}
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

func (d *DockerAPIServer) handleContainersList(w http.ResponseWriter, r *http.Request, c *dockerAPIClient) {
	// Stable system container IDs and a FIXED Created epoch with an Up string
	// derived from it (RUN-003 tell D2: IDs mutated per read while Created
	// recomputed as now-21d against a frozen "Up 3 weeks").
	all := r.URL.Query().Get("all") == "1"
	containers := []map[string]any{}
	for _, sc := range dockerSystemContainers {
		if !all && !(sc.Started && !sc.Stopped) {
			continue
		}
		containers = append(containers, dockerContainerListModel(sc))
	}
	for _, ct := range c.containers {
		if !all && !(ct.Started && !ct.Stopped) {
			continue
		}
		containers = append(containers, dockerContainerListModel(ct))
	}
	writeDockerJSON(w, http.StatusOK, containers)
}

func dockerContainerListModel(ct dockerAPIContainer) map[string]any {
	state, status := "created", "Created"
	if ct.Stopped {
		state, status = "exited", "Exited (0) 2 minutes ago"
	} else if ct.Started {
		state, status = "running", dockerUpSince(ct.Created)
	}
	m := map[string]any{
		"Id":      ct.ID,
		"Names":   []string{"/" + ct.Name},
		"Image":   ct.Image,
		"State":   state,
		"Status":  status,
		"Command": ct.Cmd,
		"Created": ct.Created.Unix(),
	}
	if ct.Name == "dcgm-exporter" {
		m["Ports"] = []map[string]any{{"PrivatePort": 9400, "Type": "tcp"}}
	}
	return m
}

// dockerUpSince renders docker's human "Up ..." status for a container
// started at t (advances with wall clock like the real thing).
func dockerUpSince(t time.Time) string {
	d := time.Since(t).Round(time.Second)
	switch {
	case d < time.Minute:
		return "Up " + strconv.FormatInt(int64(d.Seconds()), 10) + " seconds"
	case d < time.Hour:
		return "Up " + strconv.FormatInt(int64(d.Minutes()), 10) + " minutes"
	case d < 24*time.Hour:
		return "Up " + strconv.FormatInt(int64(d.Hours()), 10) + " hours"
	case d < 7*24*time.Hour:
		return "Up " + strconv.FormatInt(int64(d.Hours()/24), 10) + " days"
	case d < 30*24*time.Hour:
		return "Up " + strconv.FormatInt(int64(d.Hours()/(24*7)), 10) + " weeks"
	default:
		return "Up " + strconv.FormatInt(int64(d.Hours()/(24*30)), 10) + " months"
	}
}

func (d *DockerAPIServer) handleAuth(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username      string `json:"username"`
		Password      string `json:"password"`
		IdentityToken string `json:"identitytoken"`
		ServerAddress string `json:"serveraddress"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, maxHTTPBodyBytes)).Decode(&body)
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
	if err := json.NewDecoder(io.LimitReader(r.Body, maxHTTPBodyBytes)).Decode(&body); err != nil || body.Image == "" {
		writeDockerJSON(w, http.StatusBadRequest, map[string]any{"message": "invalid JSON or missing Image"})
		return
	}
	var idBytes [32]byte
	_, _ = rand.Read(idBytes[:])
	id := hex.EncodeToString(idBytes[:]) // real container IDs are 64 hex
	// RUN-014: containers per client are bounded — past the cap the oldest
	// one is culled (dockerd reaps under disk pressure; an unbounded mint is
	// a RAM bomb). Every create is still fully instrumented.
	if len(c.containers) >= maxDockerContainers {
		var oldestID string
		var oldest time.Time
		for cid, ct := range c.containers {
			if oldestID == "" || ct.Created.Before(oldest) {
				oldestID, oldest = cid, ct.Created
			}
		}
		if oldestID != "" {
			delete(c.containers, oldestID)
			d.Logger.Printf("[docker-api] container-cull remote=%s container=%s (cap %d)", c.ip, oldestID, maxDockerContainers)
		}
	}
	name := dockerRandomName(len(c.containers) + 1)
	if bodyName := r.URL.Query().Get("name"); bodyName != "" {
		name = bodyName
	}
	c.containers[id] = dockerAPIContainer{
		ID:      id,
		Image:   body.Image,
		Name:    name,
		Cmd:     strings.Join(body.Cmd, " "),
		CmdList: body.Cmd,
		Created: time.Now().UTC(),
	}
	c.tracker.RecordToolAction(ToolDocker, "container-create", body.Image+" cmd="+strings.Join(body.Cmd, " "))
	d.Logger.Printf("[docker-api] container-create remote=%s image=%q cmd=%q privileged=%v", c.ip, body.Image, strings.Join(body.Cmd, " "), body.HostConfig.Privileged)
	writeDockerJSON(w, http.StatusCreated, map[string]any{"Id": id, "Warnings": []string{}})
}

func (d *DockerAPIServer) handleContainerSubresource(w http.ResponseWriter, r *http.Request, c *dockerAPIClient) {
	path := r.URL.Path
	if !strings.HasPrefix(path, "/containers/") {
		// /networks, /system/df, /events and /exec/{id}: real daemons serve
		// all of these (RUN-008 caught them 404ing as a "shallow synthesizer").
		d.handleDaemonRoutes(w, r, c)
		return
	}
	rest := strings.TrimPrefix(path, "/containers/")
	id, action := rest, "json"
	if slash := strings.IndexByte(rest, '/'); slash != -1 {
		id, action = rest[:slash], rest[slash+1:]
	}
	var found *dockerAPIContainer
	owned := false // found points into c.containers (persist on exit)
	for i := range dockerSystemContainers {
		if dockerSystemContainers[i].ID == id {
			found = &dockerSystemContainers[i]
		}
	}
	if found == nil {
		if ct, ok := c.containers[id]; ok {
			// Point at the LIVE entry so start/stop mutations persist
			// (RUN-013 caught container start leaving State=created — the
			// old copy-on-lookup threw the mutation away).
			found = &ct
			owned = true
		}
	}
	switch action {
	case "start", "stop", "kill", "restart", "pause", "unpause":
		if found == nil {
			writeDockerJSON(w, http.StatusNotFound, map[string]any{"message": "No such container: " + id})
			return
		}
		c.tracker.RecordToolAction(ToolDocker, "container-"+action, id)
		// Real daemon: starting a running container is 304 Not Modified (RUN-009
		// caught 204-on-restart) and stop on a stopped one is 304 too.
		if action == "start" {
			if found.Started && !found.Stopped {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			found.Started = true
			found.Stopped = false
		} else if action == "stop" || action == "kill" {
			if !found.Started || found.Stopped {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			found.Stopped = true
		} else if action == "restart" {
			found.Started = true
			found.Stopped = false
		}
		if owned {
			c.containers[found.ID] = *found
		}
		w.WriteHeader(http.StatusNoContent)
	case "json", "top", "logs", "stats":
		if found == nil {
			writeDockerJSON(w, http.StatusNotFound, map[string]any{"message": "No such container: " + id})
			return
		}
		if action == "json" {
			running := found.Started && !found.Stopped
			status := "created"
			if found.Stopped {
				status = "exited"
			} else if running {
				status = "running"
			}
			cmd := found.CmdList
			if cmd == nil {
				cmd = []string{found.Cmd}
			}
			startedAt := found.Created.Format("2006-01-02T15:04:05.000000000Z07:00")
			// A real docker inspect carries Env, Labels, Mounts and
			// NetworkSettings (RUN-013 caught the stripped object).
			writeDockerJSON(w, http.StatusOK, map[string]any{
				"Id":    found.ID,
				"Name":  "/" + found.Name,
				"State": map[string]any{"Status": status, "Running": running, "Paused": false, "Pid": dockerContainerPid(found.ID), "ExitCode": 0, "StartedAt": startedAt, "FinishedAt": "0001-01-01T00:00:00Z"},
				"Config": map[string]any{
					"Image":  found.Image,
					"Cmd":    cmd,
					"Tty":    false,
					"Env":    []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOSTNAME=" + found.ID[:12]},
					"Labels": map[string]any{},
				},
				"HostConfig": map[string]any{
					"NetworkMode": "bridge",
					"Privileged":  false,
					"Binds":       []string{},
				},
				"NetworkSettings": map[string]any{
					"IPAddress":  "172.17.0." + strconv.Itoa(2+int(fnvSum32(found.ID)%252)),
					"Gateway":    "172.17.0.1",
					"MacAddress": fmt.Sprintf("02:42:ac:11:00:%02x", 2+fnvSum32(found.ID)%252),
					"Ports":      map[string]any{},
				},
				"Mounts": []map[string]any{},
			})
			return
		}
		if action == "top" {
			writeDockerJSON(w, http.StatusOK, map[string]any{
				"Titles":    []string{"PID", "USER", "TIME", "COMMAND"},
				"Processes": [][]string{{fmt.Sprintf("%d", dockerContainerPid(found.ID)+1), "root", "0:00", found.Cmd}},
			})
			return
		}
		if action == "stats" {
			writeDockerJSON(w, http.StatusOK, map[string]any{
				"read":         time.Now().UTC().Format("2006-01-02T15:04:05.000000000Z07:00"),
				"pids_stats":   map[string]any{"current": 42},
				"cpu_stats":    map[string]any{"cpu_usage": map[string]any{"total_usage": 84192012}, "system_cpu_usage": 9184410284},
				"memory_stats": map[string]any{"usage": 412840960, "stats": map[string]any{"cache": 184120000}},
				"networks":     map[string]any{"eth0": map[string]any{"rx_bytes": 9142841, "tx_bytes": 1820941}},
				"blkio_stats":  map[string]any{},
			})
			return
		}
		w.WriteHeader(http.StatusOK)
	case "exec":
		// POST /containers/{id}/exec — real daemons implement it (RUN-008
		// caught a router-level 404).
		d.handleContainerExec(w, r, c)
	default:
		writeDockerJSON(w, http.StatusNotFound, map[string]any{"message": "page not found"})
	}
}

// handleDaemonRoutes serves the remaining real-daemon endpoints the hunters
// probed: /networks, /system/df, /events and container exec.
func (d *DockerAPIServer) handleDaemonRoutes(w http.ResponseWriter, r *http.Request, c *dockerAPIClient) {
	switch {
	case r.URL.Path == "/networks":
		writeDockerJSON(w, http.StatusOK, []map[string]any{
			{"Name": "bridge", "Id": "8e1f4a2b6c9d3e5f7a1b8c4d2e6f9a3b5c7d1e8f4a2b6c9d3e5f7a1b8c4d2e6f", "Created": time.Now().UTC().Add(-21 * 24 * time.Hour).Format("2006-01-02T15:04:05.000000000Z07:00"), "Scope": "local", "Driver": "bridge", "EnableIPv6": false, "IPAM": map[string]any{"Driver": "default", "Options": nil, "Config": []map[string]any{{"Subnet": "172.17.0.0/16", "Gateway": "172.17.0.1"}}}, "Internal": false, "Attachable": false, "Ingress": false, "ConfigFrom": map[string]any{"Network": ""}, "ConfigOnly": false, "Containers": map[string]any{}, "Options": map[string]any{"com.docker.network.bridge.default_bridge": "true", "com.docker.network.bridge.enable_icc": "true", "com.docker.network.bridge.enable_ip_masquerade": "true", "com.docker.network.bridge.host_binding_ipv4": "0.0.0.0", "com.docker.network.bridge.name": "docker0", "com.docker.network.driver.mtu": "1500"}, "Labels": map[string]any{}},
			{"Name": "host", "Id": "0f2e8a1c4d6b9e3f5a7c1d8e4b6f2a9c3e5d7b1f4a6c8e2d9b3f5a7c1e4d6b8f", "Created": time.Now().UTC().Add(-21 * 24 * time.Hour).Format("2006-01-02T15:04:05.000000000Z07:00"), "Scope": "local", "Driver": "host", "EnableIPv6": false, "IPAM": map[string]any{"Driver": "default", "Options": nil, "Config": nil}, "Internal": false, "Attachable": false, "Ingress": false, "ConfigFrom": map[string]any{"Network": ""}, "ConfigOnly": false, "Containers": map[string]any{}, "Options": map[string]any{}, "Labels": map[string]any{}},
		})
	case r.URL.Path == "/system/df":
		nSys := len(dockerSystemContainers)
		writeDockerJSON(w, http.StatusOK, map[string]any{
			"LayersSize": 22053000000,
			"Images":     []map[string]any{{"Id": "sha256:8c1e2a90f31b4128e9f2a1c8d4b7e3f6a9c5d8e4b6a9c5f0d8e4b6a9c5f0", "RepoTags": []string{"nvcr.io/nvidia/k8s/dcgm-exporter:3.3"}, "Size": 612000000, "SharedSize": 0}, {"Id": "sha256:0e0218889c331284e9f2a1c8d4b7e3f6a9c5d8e4b6a9c5f0d8e4b6a9c5f0", "RepoTags": []string{"prom/node-exporter:v1.8.2"}, "Size": 25100000, "SharedSize": 0}},
			"Containers": nSys + len(c.containers),
			"Volumes":    []map[string]any{},
			"BuildCache": []map[string]any{},
		})
	case r.URL.Path == "/events":
		// Real /events streams JSON events until the client disconnects.
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)
		for _, sc := range dockerSystemContainers {
			fmt.Fprintf(w, `{"status":"start","id":%q,"from":%q,"Type":"container","Action":"start","Actor":{"ID":%q,"Attributes":{"image":%q,"name":%q}},"scope":"local","time":%d,"timeNano":%d}\n`, sc.ID, sc.Image, sc.ID, sc.Image, sc.Name, sc.Created.Unix(), sc.Created.UnixNano())
		}
		if flusher != nil {
			flusher.Flush()
		}
		// Hold the stream open like the real daemon until the peer goes away.
		deadline := time.Now().Add(10 * time.Minute)
		for time.Now().Before(deadline) {
			time.Sleep(5 * time.Second)
			if _, err := w.Write([]byte{}); err != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
	case strings.HasPrefix(r.URL.Path, "/exec/") && strings.HasSuffix(r.URL.Path, "/start"):
		d.handleExecStart(w, r, c)
	default:
		writeDockerJSON(w, http.StatusNotFound, map[string]any{"message": "page not found"})
	}
}

// handleContainerExec accepts POST /containers/{id}/exec like a real daemon:
// an exec instance is created (201 + ID) and /exec/{id}/start runs it.
func (d *DockerAPIServer) handleContainerExec(w http.ResponseWriter, r *http.Request, c *dockerAPIClient) {
	if r.Method != http.MethodPost {
		writeDockerJSON(w, http.StatusNotFound, map[string]any{"message": "page not found"})
		return
	}
	rest := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/containers/"), "/exec")
	var found *dockerAPIContainer
	for i := range dockerSystemContainers {
		if dockerSystemContainers[i].ID == rest {
			found = &dockerSystemContainers[i]
		}
	}
	if found == nil {
		if ct, ok := c.containers[rest]; ok {
			found = &ct
		}
	}
	if found == nil {
		writeDockerJSON(w, http.StatusNotFound, map[string]any{"message": "No such container: " + rest})
		return
	}
	var body struct {
		Cmd []string `json:"Cmd"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body)
	var idBytes [16]byte
	_, _ = rand.Read(idBytes[:])
	execID := hex.EncodeToString(idBytes[:])
	// A real exec runs the argv through the container's shell: "/bin/sh -c
	// <script>" executes the script text, a bare argv runs as one command
	// (RUN-013 caught joined-argv mangling of multi-line scripts).
	cmd := execArgvToScript(body.Cmd)
	if cmd == "" {
		cmd = execArgvToScript(found.CmdList)
	}
	if cmd == "" {
		cmd = found.Cmd
	}
	c.tracker.RecordToolAction(ToolDocker, "container-exec", found.ID+" cmd="+cmd)
	d.Logger.Printf("[docker-api] container-exec remote=%s container=%s cmd=%q", c.ip, found.ID, truncateForLog(cmd, 200))
	// The command runs in the container's own layered filesystem; its output
	// surfaces on /exec/{id}/start (stored per-client).
	if c.execs == nil {
		c.execs = map[string]string{}
	}
	if c.execShells == nil {
		c.execShells = map[string]*Shell{}
	}
	if c.containerVFS == nil {
		c.containerVFS = map[string]*VFS{}
	}
	if _, ok := c.containerVFS[found.ID]; !ok {
		// A real container gets its own image rootfs — NOT the host's
		// filesystem (RUN-013 caught host files readable through exec and
		// cross-transport lockstep).
		c.containerVFS[found.ID] = newDockerAPIContainerVFS(found.Image, found.ID)
	}
	c.execs[execID] = cmd
	sh := NewShell("root", c.ip, d.Hostname)
	sh.VFS = c.containerVFS[found.ID]
	sh.Cwd = "/"
	sh.Tracker = c.tracker
	c.execShells[execID] = sh
	writeDockerJSON(w, http.StatusCreated, map[string]any{"Id": execID})
}

// handleExecStart answers POST /exec/{id}/start with the exec'd command's
// output, like a real daemon (stream=false returns the buffered output).
func (d *DockerAPIServer) handleExecStart(w http.ResponseWriter, r *http.Request, c *dockerAPIClient) {
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/exec/"), "/start")
	cmd, ok := c.execs[id]
	if !ok {
		writeDockerJSON(w, http.StatusNotFound, map[string]any{"message": "No such exec instance: " + id})
		return
	}
	sh, haveShell := c.execShells[id]
	if !haveShell {
		sh = c.shell
	}
	// RUN-014: world lock + panic jail per exec — same discipline as every
	// other attacker entry point.
	var out string
	if sh != nil && sh.Cluster != nil {
		JailPanic("docker-exec", d.Logger, nil, func() {
			sh.Cluster.LockCommands()
			defer sh.Cluster.UnlockCommands()
			out, _, _ = sh.Execute(cmd)
		})
	} else {
		out, _, _ = sh.Execute(cmd)
	}
	// Real dockerd hijacks the connection (101 Upgrade) when the client
	// speaks upgrade semantics (the docker CLI always does); plain HTTP
	// clients get 200 + the raw-stream body (RUN-011 caught a flat 200).
	if strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") || r.Header.Get("Upgrade") != "" {
		hj, canHijack := w.(http.Hijacker)
		if canHijack {
			conn, buf, err := hj.Hijack()
			if err == nil {
				_, _ = buf.WriteString("HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.raw-stream\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
				_ = buf.Flush()
				_, _ = conn.Write([]byte(out))
				_ = conn.Close()
				return
			}
		}
	}
	w.Header().Set("Content-Type", "application/vnd.docker.raw-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(out))
}

// execArgvToScript renders a docker exec/create argv the way the container's
// shell would: ["/bin/sh","-c","script"] → the script text; ["bash","-c","x"]
// → x; anything else → the joined command line.
func execArgvToScript(argv []string) string {
	if len(argv) >= 3 && (argv[0] == "/bin/sh" || argv[0] == "sh" || argv[0] == "/bin/bash" || argv[0] == "bash") && (argv[1] == "-c" || argv[1] == "-lc") {
		return argv[2]
	}
	if len(argv) > 0 {
		return strings.Join(argv, " ")
	}
	return ""
}

// newContainerVFS builds a minimal container image rootfs: /etc/hostname set
// to the container ID, docker's embedded DNS in resolv.conf, a minimal
// passwd, coreutils in /usr/bin, /proc and /dev basics — and none of the
// host's data (no /srv/models, no /mnt/lustre, no host /tmp).
func newDockerAPIContainerVFS(image, containerID string) *VFS {
	now := time.Now().UTC()
	v := &VFS{
		Hostname: containerID[:12],
		Kernel:   "Linux " + containerID[:12] + " " + WorldKernel + " " + WorldKernelBuild + " x86_64 GNU/Linux",
		FakeIP:   "172.17.0." + strconv.Itoa(2+int(fnvSum32(containerID)%252)),
		BuiltAt:  now,
		Root:     &Node{Name: "/", IsDir: true, Mode: "drwxr-xr-x", Owner: "root", Group: "root", ModTime: now, Children: map[string]*Node{}},
	}
	for _, d := range []string{"/bin", "/usr/bin", "/usr/local/bin", "/etc", "/proc", "/dev", "/tmp", "/var/tmp", "/var/log", "/root", "/home", "/run", "/sys", "/usr/lib", "/usr/share"} {
		_ = v.MkdirAll(d, "root", now)
	}
	v.mustWrite("/etc/hostname", containerID[:12]+"\n", "-rw-r--r--", "root", now)
	v.mustWrite("/etc/hosts", "127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n"+v.FakeIP+"\t"+containerID[:12]+"\n", "-rw-r--r--", "root", now)
	v.mustWrite("/etc/resolv.conf", "nameserver 127.0.0.11\nsearch helix.internal\noptions ndots:0\n", "-rw-r--r--", "root", now)
	v.mustWrite("/etc/passwd", `root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
`, "-rw-r--r--", "root", now)
	v.mustWrite("/etc/os-release", `PRETTY_NAME="`+containerImageOS(image)+`"
NAME="Ubuntu"
ID=ubuntu
`, "-rw-r--r--", "root", now)
	v.mustWrite("/proc/version", "Linux version "+WorldKernel+" (buildd@lcy02-amd64-042) (x86_64-linux-gnu-gcc-13) "+WorldKernelBuild+"\n", "-r--r--r--", "root", now)
	plantContainerBinaries(v, image, now)
	return v
}

// containerImageOS maps an image reference to its OS flavor.
func containerImageOS(image string) string {
	switch {
	case strings.Contains(image, "ubuntu:24.04"), strings.Contains(image, "nvidia/cuda"), strings.Contains(image, "pytorch"):
		return "Ubuntu 24.04.2 LTS"
	case strings.Contains(image, "ubuntu:22.04"):
		return "Ubuntu 22.04.5 LTS"
	case strings.Contains(image, "debian"):
		return "Debian GNU/Linux 12 (bookworm)"
	case strings.Contains(image, "alpine"):
		return "Alpine Linux v3.21"
	default:
		return "Ubuntu 24.04.2 LTS"
	}
}

// plantContainerBinaries fills /usr/bin with the coreutils binaries that
// actually work in-world (RUN-013 caught `ls /usr/bin` showing two files
// while dozens of commands execute).
func plantContainerBinaries(v *VFS, image string, now time.Time) {
	bins := []string{"bash", "sh", "cat", "ls", "cp", "mv", "rm", "echo", "printf", "grep", "egrep", "sed", "awk", "cut", "sort", "uniq", "head", "tail", "wc", "find", "stat", "file", "touch", "mkdir", "rmdir", "chmod", "chown", "id", "whoami", "hostname", "uname", "uptime", "env", "which", "ps", "df", "du", "free", "nproc", "md5sum", "sha256sum", "base64", "xxd", "od", "tar", "gzip", "gunzip", "curl", "wget", "nc", "ssh", "scp", "python3", "pip3", "git", "date", "sleep", "timeout", "true", "false", "test", "getent", "dig", "ping"}
	for _, b := range bins {
		_ = v.WriteStubFile("/usr/bin/"+b, 18_000+int64(len(b)*977), "-rwxr-xr-x", "root")
	}
	// Symlink-ish /bin entries.
	for _, b := range []string{"sh", "bash", "cat", "ls", "echo", "uname", "env"} {
		_ = v.WriteStubFile("/bin/"+b, 18_000+int64(len(b)*977), "-rwxr-xr-x", "root")
	}
	if strings.Contains(image, "nvidia/cuda") || strings.Contains(image, "pytorch") {
		_ = v.WriteStubFile("/usr/bin/nvidia-smi", 84_120, "-rwxr-xr-x", "root")
	}
}

func (d *DockerAPIServer) maybeTrapAIAgent(ipStr, reqPath string, res WebProbeResult) {
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return
	}
	addr = addr.Unmap()
	if !addr.Is4() {
		return
	}
	if d.OnTrapReason != nil {
		if d.OnTrapReason(addr, ReasonAIAgentProbe, reqPath) {
			d.Metrics.RecordAIAgentTrap(ipStr, ReasonAIAgentProbe)
			if d.Logger != nil {
				d.Logger.Printf("[docker-api] AI_AGENT_TRAP src=%s reason=%s signals=%v path=%s", addr, ReasonAIAgentProbe, res.AllSignals, reqPath)
			}
		}
		return
	}
	if d.OnTrap != nil {
		_ = d.OnTrap(addr, reqPath)
		d.Metrics.RecordAIAgentTrap(ipStr, ReasonAIAgentProbe)
		if d.Logger != nil {
			d.Logger.Printf("[docker-api] AI_AGENT_TRAP src=%s reason=%s signals=%v path=%s", addr, ReasonAIAgentProbe, res.AllSignals, reqPath)
		}
	}
}

func fnvSum32(s string) uint32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(s))
	return h.Sum32()
}

func writeDockerJSON(w http.ResponseWriter, status int, v any) {
	// Real dockerd stamps every API response with these headers — RUN-003
	// tell D2 flagged their absence as fabrication evidence.
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Api-Version", "1.47")
	h.Set("Ostype", "linux")
	h.Set("Server", "Docker/27.3.1 (linux)")
	h.Set("Docker-Experimental", "false")
	h.Set("Builder-Version", "2")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	_ = enc.Encode(v)
}
