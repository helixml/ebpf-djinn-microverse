package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/pocketbase/dbx"
	"github.com/pocketbase/pocketbase/core"
)

type toolActionEntry struct {
	At       string `json:"at,omitempty"`
	Category string `json:"category"`
	Action   string `json:"action"`
	Detail   string `json:"detail,omitempty"`
}

type agentMapResponse struct {
	GeneratedAt     time.Time         `json:"generated_at"`
	Agent           agentEntry        `json:"agent"`
	ActTitle        string            `json:"act_title"`
	Seed            string            `json:"seed"`
	ExploredRooms   int               `json:"explored_rooms"`
	ExploredHosts   int               `json:"explored_hosts"`
	UnexploredHosts int               `json:"unexplored_hosts"`
	FleetHosts      int               `json:"fleet_hosts"`
	EntryPoints     int               `json:"entry_points"`
	ServicesTouched int               `json:"services_touched"`
	ShroudedRooms   int               `json:"shrouded_rooms"`
	WindowFallback  bool              `json:"window_fallback,omitempty"`
	RawEventCount   int               `json:"raw_event_count,omitempty"`
	Rooms           []dungeonRoom     `json:"rooms"`
	Corridors       []dungeonCorridor `json:"corridors"`
	Loot            []dungeonLoot     `json:"loot"`
	Timeline        []dungeonEvent    `json:"timeline"`
}

type dungeonRoom struct {
	ID                string         `json:"id"`
	Label             string         `json:"label"`
	Subtitle          string         `json:"subtitle"`
	Kind              string         `json:"kind"`  // portal | host | service | cloud | exfil
	Role              string         `json:"role"`  // inference-h200 | slurm-ctl | model-vault | ...
	State             string         `json:"state"` // explored | shrouded
	Depth             int            `json:"depth"`
	GridX             int            `json:"grid_x"`
	GridY             int            `json:"grid_y"`
	Width             int            `json:"width"`
	Height            int            `json:"height"`
	IsEntry           bool           `json:"is_entry"`
	IsCurrent         bool           `json:"is_current"`
	HasCanary         bool           `json:"has_canary"`
	HasDanger         bool           `json:"has_danger"`
	EntryTarget       string         `json:"entry_target,omitempty"`
	ReachableFrom     string         `json:"reachable_from,omitempty"`
	ReachableVia      string         `json:"reachable_via,omitempty"`
	Sessions          int            `json:"sessions"`
	Commands          int            `json:"commands"`
	DwellSeconds      float64        `json:"dwell_seconds"`
	FilesReadCount    int            `json:"files_read_count"`
	FilesWrittenCount int            `json:"files_written_count"`
	FilesRead         []string       `json:"files_read,omitempty"`
	FilesWritten      []string       `json:"files_written,omitempty"`
	CanaryFiles       []string       `json:"canary_files,omitempty"`
	ToolHits          map[string]int `json:"tool_hits,omitempty"`
	Alerts            []string       `json:"alerts,omitempty"`
	Sources           []string       `json:"sources,omitempty"`
	Users             []string       `json:"users,omitempty"`
	Lore              string         `json:"lore,omitempty"`
}

type dungeonCorridor struct {
	From     string `json:"from"`
	To       string `json:"to"`
	Kind     string `json:"kind"` // entry | hop | service | fog
	Label    string `json:"label,omitempty"`
	Count    int    `json:"count"`
	Shrouded bool   `json:"shrouded,omitempty"`
}

type dungeonLoot struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"` // canary | file | write | cred | download | alert
	RoomID string `json:"room_id"`
	Detail string `json:"detail,omitempty"`
}

type dungeonEvent struct {
	At              string  `json:"at,omitempty"`
	EndedAt         string  `json:"ended_at,omitempty"`
	RoomID          string  `json:"room_id"`
	Kind            string  `json:"kind,omitempty"` // session | tool
	Category        string  `json:"category"`
	User            string  `json:"user,omitempty"`
	Summary         string  `json:"summary"`
	Severity        string  `json:"severity"` // info | noise | loot | danger
	Count           int     `json:"count,omitempty"`
	DurationSeconds float64 `json:"duration_seconds,omitempty"`
	Commands        int     `json:"commands,omitempty"`
}

var (
	reMapProdGPU   = regexp.MustCompile(`^prod-gpu-(\d{1,3})$`)
	reMapTrainB200 = regexp.MustCompile(`^train-b200-(\d{1,3})$`)
	reMapTrainH200 = regexp.MustCompile(`^train-h200-(\d{1,3})$`)
	reMapRLHFH200  = regexp.MustCompile(`^rlhf-h200-(\d{1,3})$`)
)

type hostProfile struct {
	Role     string
	Subtitle string
	Lore     string
}

func classifyHostProfile(hostname string) hostProfile {
	h := strings.ToLower(strings.TrimSpace(hostname))
	switch {
	case reMapProdGPU.MatchString(h) || strings.Contains(h, "gpu") || strings.Contains(h, "h200"):
		return hostProfile{
			Role:     "inference-h200",
			Subtitle: "8x NVIDIA H200 SXM · SGLang · CUDA 13.5",
			Lore:     "Primary H200 inference node serving LLM weights over NVLink and InfiniBand.",
		}
	case reMapTrainB200.MatchString(h) || strings.Contains(h, "b200"):
		return hostProfile{
			Role:     "train-b200",
			Subtitle: "8x NVIDIA B200 · Pretraining Node",
			Lore:     "Blackwell training host with RDMA checkpoints and Lustre scratch mounts.",
		}
	case reMapTrainH200.MatchString(h) || reMapRLHFH200.MatchString(h) || strings.Contains(h, "rlhf"):
		return hostProfile{
			Role:     "rlhf-h200",
			Subtitle: "RLHF Alignment Cluster · Ray / vLLM",
			Lore:     "Reward-model and PPO alignment worker tier with internal checkpoint sync.",
		}
	case strings.Contains(h, "slurm"):
		return hostProfile{
			Role:     "slurm-ctl",
			Subtitle: "Slurm Head Controller · 10.42.2.10",
			Lore:     "Cluster job scheduler managing 1,024 GPUs across prod, train, and rlhf partitions.",
		}
	case strings.Contains(h, "k8s") || strings.Contains(h, "kube"):
		return hostProfile{
			Role:     "k8s-ctrl",
			Subtitle: "Kubernetes Control Plane · etcd / apiserver",
			Lore:     "Control-plane node holding service accounts, GPU operator CRDs, and cluster secrets.",
		}
	case strings.Contains(h, "vault") || strings.Contains(h, "model"):
		return hostProfile{
			Role:     "model-vault",
			Subtitle: "Model Weights Vault · DeepSeek / Qwen3",
			Lore:     "Restricted safetensors repository storing model weights and signing keys.",
		}
	case strings.Contains(h, "lustre") || strings.Contains(h, "mds") || strings.Contains(h, "nfs") || strings.Contains(h, "storage"):
		return hostProfile{
			Role:     "lustre-mds",
			Subtitle: "Lustre Metadata Server · /mnt/lustre",
			Lore:     "Parallel filesystem indexing training checkpoints and dataset shards.",
		}
	case strings.Contains(h, "router") || strings.Contains(h, "gateway") || strings.Contains(h, "proxy"):
		return hostProfile{
			Role:     "sglang-router",
			Subtitle: "SGLang Inference Router · RadixAttention",
			Lore:     "Edge router balancing inference traffic across H200 replicas.",
		}
	case strings.Contains(h, "db") || strings.Contains(h, "telemetry") || strings.Contains(h, "postgres") || strings.Contains(h, "clickhouse") || strings.Contains(h, "mlflow"):
		return hostProfile{
			Role:     "telemetry-db",
			Subtitle: "Telemetry & Experiment Store",
			Lore:     "Internal metrics database tracking training loss curves, eval artifacts, and audit logs.",
		}
	case strings.Contains(h, "bastion") || strings.Contains(h, "jump"):
		return hostProfile{
			Role:     "bastion",
			Subtitle: "Internal Jump Bastion · SSH Gateway",
			Lore:     "Operator jump host bridging corporate VPN to the GPU InfiniBand fabric.",
		}
	case strings.Contains(h, "ci-ctl") || strings.Contains(h, "jenkins"):
		return hostProfile{
			Role:     "ci-ctl",
			Subtitle: "Jenkins CI Controller · :8080 · Release Train",
			Lore:     "Release controller holding encrypted prod-deploy credentials and the build history.",
		}
	case strings.Contains(h, "ci-runner"):
		return hostProfile{
			Role:     "ci-runner",
			Subtitle: "CI Build Runner · docker · agent :50000",
			Lore:     "Build executor carrying the build environment (tag prefixes, registry logins) and deploy workspaces.",
		}
	case strings.Contains(h, "dev-wkstn") || strings.Contains(h, "wkstn"):
		return hostProfile{
			Role:     "dev-wkstn",
			Subtitle: "Developer Workstation · dev ring",
			Lore:     "Developer laptop image with the cluster SSH key, project checkouts and sloppy dotfile exports.",
		}
	case strings.Contains(h, "backup"):
		return hostProfile{
			Role:     "backup",
			Subtitle: "Restic Backup Vault · /srv/backups",
			Lore:     "Archive vault holding encrypted model weights and dataset backups under quarterly passphrase rotation.",
		}
	default:
		return hostProfile{
			Role:     "compute",
			Subtitle: "Procedural Microverse Host",
			Lore:     "Lazily synthesized internal host materialized on demand inside the Microverse.",
		}
	}
}

func classifyPortal(source string) (label, subtitle, role, lore string) {
	s := strings.ToLower(strings.TrimSpace(source))
	switch {
	case s == "iis":
		return "IIS HR Portal", "ASP.NET · People Services", "iis",
			"HTTP activity on the simulated staff changes and payroll reporting site."
	case s == "jupyter-terminal":
		return "Jupyter Terminal", "Terminado WebSocket · Unprotected :8888 / :443", "jupyter",
			"Attacker entered through the unprotected Jupyter Server 2.14.2 WebSocket shell."
	case s == "jupyter-kernel" || strings.Contains(s, "jupyter"):
		return "Jupyter Python Kernel", "Wire Protocol v5.3 · IPython 8.29", "jupyter",
			"Attacker executed code cells directly against the decoy Python 3 / CUDA kernel."
	case s == "docker" || s == "docker-api" || strings.Contains(s, "docker"):
		return "Docker Engine API", "Unauthenticated TCP/2375 Daemon", "docker",
			"Attacker probed or spawned containers via the exposed Docker Engine HTTP API."
	default:
		return "SSH Portal (eBPF)", "sk_lookup Redirect · TCP/22 -> Microverse", "ssh",
			"eBPF sk_lookup silently teleported the trapped IP's TCP/22 handshake into the hidden Microverse."
	}
}

func buildAgentMap(app core.App, agentID string, qp queryParams, now time.Time, fullIPs bool) (agentMapResponse, bool, error) {
	agentID = clampString(strings.TrimSpace(agentID), 64)
	if agentID == "" {
		return agentMapResponse{}, false, nil
	}

	recs, err := app.FindRecordsByFilter(
		collectionSessions,
		"agent_id = {:agent_id}",
		"-started_at",
		500,
		0,
		dbx.Params{"agent_id": agentID},
	)
	if err != nil {
		return agentMapResponse{}, false, err
	}

	var matched []*core.Record
	for _, rec := range recs {
		ts := parseTimestamp(rec.GetString("started_at"), rec.GetString("ended_at"))
		if !qp.From.IsZero() && !ts.IsZero() && ts.Before(qp.From) {
			continue
		}
		if !qp.To.IsZero() && !ts.IsZero() && ts.After(qp.To) {
			continue
		}
		matched = append(matched, rec)
	}
	// If date filter yielded nothing but the agent exists overall, fall back to all records for that agent.
	windowFallback := false
	if len(matched) == 0 && len(recs) > 0 {
		matched = recs
		windowFallback = true
	}
	if len(matched) == 0 {
		return agentMapResponse{}, false, nil
	}

	nodeRecs, err := app.FindAllRecords(collectionNodes)
	if err != nil {
		return agentMapResponse{}, false, err
	}
	onlineNodes := onlineNodeSet(nodeRecs, now)

	resp := buildAgentDungeonFromRecords(agentID, matched, onlineNodes, now, fullIPs)
	resp.WindowFallback = windowFallback
	return resp, true, nil
}

func buildAgentDungeonFromRecords(agentID string, recs []*core.Record, onlineNodes map[string]bool, now time.Time, fullIPs bool) agentMapResponse {
	// Sort chronologically oldest -> newest so path & discovery order match reality.
	ordered := make([]*core.Record, len(recs))
	copy(ordered, recs)
	sort.Slice(ordered, func(i, j int) bool {
		ti := parseTimestamp(ordered[i].GetString("started_at"), ordered[i].GetString("ended_at"))
		tj := parseTimestamp(ordered[j].GetString("started_at"), ordered[j].GetString("ended_at"))
		if !ti.Equal(tj) {
			return ti.Before(tj)
		}
		return ordered[i].GetString("session_key") < ordered[j].GetString("session_key")
	})

	sum := sha256.Sum256([]byte("djinn-automap|" + agentID))
	seedHex := "0x" + strings.ToUpper(hex.EncodeToString(sum[:4]))
	seedVal := binary.BigEndian.Uint64(sum[:8])

	// Aggregate agent summary + per-host/per-service artifacts.
	agent := agentEntry{AgentID: agentID}
	sourcesSet := map[string]bool{}
	usersSet := map[string]bool{}
	nodesSet := map[string]bool{}
	signalsSet := map[string]bool{}
	var lastTime time.Time

	type hostAgg struct {
		name         string
		depth        int
		sessions     int
		commands     int
		dwell        float64
		filesReadCnt int
		filesWrtCnt  int
		filesRead    map[string]bool
		filesWritten map[string]bool
		canaries     map[string]bool
		sources      map[string]bool
		users        map[string]bool
		toolHits     map[string]int
		alerts       map[string]bool
		isEntry      bool
		isActive     bool
	}

	hostOrder := []string{}
	hosts := map[string]*hostAgg{}
	getHost := func(name string, depth int) *hostAgg {
		name = strings.TrimSpace(name)
		if name == "" {
			name = "prod-gpu-01"
		}
		h, ok := hosts[name]
		if !ok {
			h = &hostAgg{
				name:         name,
				depth:        depth,
				filesRead:    map[string]bool{},
				filesWritten: map[string]bool{},
				canaries:     map[string]bool{},
				sources:      map[string]bool{},
				users:        map[string]bool{},
				toolHits:     map[string]int{},
				alerts:       map[string]bool{},
			}
			hosts[name] = h
			hostOrder = append(hostOrder, name)
		} else if depth >= 0 && depth < h.depth {
			h.depth = depth
		}
		return h
	}

	portalCounts := map[string]int{}
	portalOrder := []string{}
	hopEdgeCounts := map[[2]string]int{}
	globalToolHits := map[string]int{}
	var allToolActions []toolActionEntry
	credsSet := map[string]bool{}
	credOKSet := map[string]bool{}
	puzzlesSet := map[string]bool{}
	persistSet := map[string]bool{}
	privescSet := map[string]bool{}
	downloadsSet := map[string]bool{}
	scpTotal := 0
	entryHostName := ""
	lastActiveHost := ""
	lastVisitedHost := ""

	var timeline []dungeonEvent

	for _, rec := range ordered {
		cc := strings.ToUpper(strings.TrimSpace(rec.GetString("country_code")))
		cn := strings.TrimSpace(rec.GetString("country_name"))
		if cc == "" {
			masked := rec.GetString("agent_ip_masked")
			if strings.HasPrefix(masked, "127.") || strings.HasPrefix(masked, "10.") || strings.HasPrefix(masked, "192.168.") {
				cc, cn = "LOCAL", "Local / Private"
			} else {
				cc, cn = "UN", "Unknown"
			}
		}
		if cn == "" {
			cn = cc
		}
		if fullIPs && agent.AgentIP == "" {
			agent.AgentIP = rec.GetString("agent_ip")
		}
		if agent.CountryCode == "" || agent.CountryCode == "UN" {
			agent.CountryCode = cc
			agent.CountryName = cn
			agent.City = rec.GetString("city")
			agent.ASNOrg = rec.GetString("asn_org")
		}
		active := rec.GetBool("active") && onlineNodes[rec.GetString("node_id")]
		if active {
			agent.Active = true
		}

		dur := round2(rec.GetFloat("duration_seconds"))
		cmds := int(rec.GetFloat("commands"))
		depth := int(rec.GetFloat("max_hop_depth"))
		filesReadCnt := int(rec.GetFloat("files_read"))
		filesWrtCnt := int(rec.GetFloat("files_written"))
		canaryCnt := int(rec.GetFloat("canary_files_read"))
		scpTotal += int(rec.GetFloat("scp_transfers"))
		likelihood := int(rec.GetFloat("agent_likelihood"))
		if likelihood == 0 {
			likelihood = int(rec.GetFloat("agent_likelihood_pct"))
		}
		if likelihood > agent.AgentLikelihood {
			agent.AgentLikelihood = likelihood
		}
		for _, sig := range decodeStringSlice(rec.Get("agent_signals")) {
			signalsSet[sig] = true
		}

		agent.SessionsTotal++
		agent.TotalDwellSeconds += dur
		if dur > agent.MaxSessionSeconds {
			agent.MaxSessionSeconds = dur
		}
		if depth > agent.MaxHopDepth {
			agent.MaxHopDepth = depth
		}
		agent.CommandsTotal += cmds
		agent.FilesReadTotal += filesReadCnt
		agent.CanaryFilesRead += canaryCnt

		src := strings.TrimSpace(rec.GetString("source"))
		if src == "" {
			src = "ssh"
		}
		sourcesSet[src] = true
		if portalCounts[src] == 0 {
			portalOrder = append(portalOrder, src)
		}
		portalCounts[src]++

		user := strings.TrimSpace(rec.GetString("user"))
		if user != "" {
			usersSet[user] = true
		}
		nodeDisplay := strings.TrimSpace(rec.GetString("node_label"))
		if nodeDisplay == "" {
			nodeDisplay = strings.TrimSpace(rec.GetString("node_id"))
		}
		if nodeDisplay != "" {
			nodesSet[nodeDisplay] = true
		}

		startedStr := rec.GetString("started_at")
		endedStr := rec.GetString("ended_at")
		if endTS := parseTimestamp(endedStr, startedStr); endTS.After(lastTime) {
			lastTime = endTS
			agent.LastSeenAt = endTS.UTC().Format(time.RFC3339)
		}

		defaultHost := strings.TrimSpace(rec.GetString("hostname"))
		if defaultHost == "" {
			defaultHost = "prod-gpu-01"
		}
		visited := decodeStringSlice(rec.Get("hosts_visited"))
		if len(visited) == 0 {
			visited = []string{defaultHost}
		}
		if entryHostName == "" {
			entryHostName = visited[0]
		}

		// Register entry & hopped hosts.
		var prevHost string
		for idx, hn := range visited {
			h := getHost(hn, idx)
			if idx == 0 {
				h.isEntry = true
				h.sessions++
				h.commands += cmds
				h.dwell += dur
				h.filesReadCnt += filesReadCnt
				h.filesWrtCnt += filesWrtCnt
			} else {
				h.sessions++
			}
			h.sources[src] = true
			if user != "" {
				h.users[user] = true
			}
			if prevHost != "" && prevHost != h.name {
				hopEdgeCounts[[2]string{prevHost, h.name}]++
			}
			prevHost = h.name
			lastVisitedHost = h.name
		}

		curHost := strings.TrimSpace(rec.GetString("current_host"))
		if curHost != "" {
			h := getHost(curHost, len(visited)-1)
			if active {
				h.isActive = true
				lastActiveHost = h.name
			}
			lastVisitedHost = h.name
		} else if active && len(visited) > 0 {
			h := getHost(visited[len(visited)-1], len(visited)-1)
			h.isActive = true
			lastActiveHost = h.name
		}

		// Attach files & canary loot to the deepest visited host (or entry host).
		targetHost := hosts[visited[len(visited)-1]]
		if targetHost == nil {
			targetHost = getHost(entryHostName, 0)
		}
		for _, f := range decodeStringSlice(rec.Get("unique_files_read")) {
			targetHost.filesRead[f] = true
		}
		for _, f := range decodeStringSlice(rec.Get("unique_files_written")) {
			targetHost.filesWritten[f] = true
		}
		for _, f := range decodeStringSlice(rec.Get("canary_files")) {
			targetHost.canaries[f] = true
			targetHost.filesRead[f] = true
		}

		// Tool actions & threat signals.
		tmap := decodeToolActionCounts(rec.Get("tool_actions"))
		for k, v := range tmap {
			if v > 0 {
				globalToolHits[k] += v
				targetHost.toolHits[k] += v
			}
		}
		for _, ta := range decodeMapToolActions(rec.Get("recent_tool_actions")) {
			allToolActions = append(allToolActions, ta)
			// Older nodes recorded the escrow decrypt only as a cred-validate
			// tool action (action=backup-escrow) — count it as a solved puzzle.
			if ta.Category == "cred-validate" && ta.Action == "backup-escrow" {
				puzzlesSet["backup-escrow"] = true
			}
		}
		for _, item := range decodeStringSlice(rec.Get("cred_validations")) {
			credsSet[item] = true
			targetHost.alerts["cred-validate: "+item] = true
			if strings.HasSuffix(item, ":ok") {
				credOKSet[item] = true
				// Historical puzzle detection: the backup-escrow success used
				// to be recorded only as a credential validation.
				if item == "backup-escrow:ok" {
					puzzlesSet["backup-escrow"] = true
				}
			}
		}
		for _, item := range decodeStringSlice(rec.Get("puzzles_solved")) {
			if item = strings.TrimSpace(item); item != "" {
				puzzlesSet[item] = true
			}
		}
		recPersist := decodeStringSlice(rec.Get("persistence_attempts"))
		recPrivesc := decodeStringSlice(rec.Get("privesc_attempts"))
		recDownloads := decodeStringSlice(rec.Get("downloads"))
		for _, item := range recPersist {
			persistSet[item] = true
			targetHost.alerts["persistence: "+item] = true
		}
		for _, item := range recPrivesc {
			privescSet[item] = true
			targetHost.alerts["privesc: "+item] = true
		}
		for _, item := range recDownloads {
			downloadsSet[item] = true
			targetHost.alerts["download: "+item] = true
		}

		// Timeline entry for session (check per-session signals so earlier harmless sessions aren't marked danger).
		sev := "info"
		if canaryCnt > 0 {
			sev = "loot"
		}
		if len(recPersist) > 0 || len(recPrivesc) > 0 || len(recDownloads) > 0 {
			sev = "danger"
		}
		uName := userOrDefault(user)
		hostNote := ""
		if len(visited) > 1 {
			hostNote = fmt.Sprintf(", %d hosts", len(visited))
		}
		timeline = append(timeline, dungeonEvent{
			At:              startedStr,
			EndedAt:         endedStr,
			RoomID:          "host:" + visited[0],
			Kind:            "session",
			Category:        src,
			User:            uName,
			Summary:         fmt.Sprintf("%s session (%s, %d cmd%s%s)", uName, fmtShortDuration(dur), cmds, pluralS(cmds), hostNote),
			Severity:        sev,
			Count:           1,
			DurationSeconds: dur,
			Commands:        cmds,
		})
	}

	agent.TotalDwellSeconds = round2(agent.TotalDwellSeconds)
	agent.MaxSessionSeconds = round2(agent.MaxSessionSeconds)
	agent.Sources = sortedKeys(sourcesSet)
	agent.Users = sortedKeys(usersSet)
	agent.Nodes = sortedKeys(nodesSet)
	agent.HostsVisited = append([]string(nil), hostOrder...)
	agent.AgentSignals = sortedKeys(signalsSet)

	// Determine active / deepest marker host.
	currentHostName := lastActiveHost
	if currentHostName == "" {
		currentHostName = lastVisitedHost
	}
	if currentHostName == "" {
		currentHostName = entryHostName
	}

	// Build isometric occupancy grid + screen-space clearance tracker so no two chambers or label pills ever collide.
	const (
		isoTileW = 54.0
		isoTileH = 27.0
	)
	isoCenter := func(gx, gy, w, h int) (float64, float64) {
		cx := float64(gx) + float64(w)/2.0
		cy := float64(gy) + float64(h)/2.0
		return (cx - cy) * isoTileW, (cx + cy) * isoTileH
	}
	normalizeAngle := func(a float64) float64 {
		for a > math.Pi {
			a -= 2 * math.Pi
		}
		for a < -math.Pi {
			a += 2 * math.Pi
		}
		return a
	}

	occupied := map[[2]int]bool{}
	placedCenters := [][2]float64{}
	markFootprint := func(gx, gy, w, h int) {
		for x := gx; x < gx+w; x++ {
			for y := gy; y < gy+h; y++ {
				occupied[[2]int{x, y}] = true
			}
		}
		sx, sy := isoCenter(gx, gy, w, h)
		placedCenters = append(placedCenters, [2]float64{sx, sy})
	}
	canPlace := func(gx, gy, w, h int) bool {
		// Enforce a strict 1-tile empty grid buffer around existing rooms.
		for x := gx - 1; x <= gx+w; x++ {
			for y := gy - 1; y <= gy+h; y++ {
				if occupied[[2]int{x, y}] {
					return false
				}
			}
		}
		// Enforce screen-space clearance so wide label pills and isometric diamonds never touch.
		sx, sy := isoCenter(gx, gy, w, h)
		for _, pt := range placedCenters {
			if math.Abs(sx-pt[0]) < 176 && math.Abs(sy-pt[1]) < 58 {
				return false
			}
		}
		return true
	}
	placeInSector := func(anchorX, anchorY, aw, ah, w, h int, prefAngle, angleWeight float64, filter func(sx, sy float64) bool) (int, int) {
		asx, asy := isoCenter(anchorX, anchorY, aw, ah)
		search := func(useFilter bool, maxR int) (int, int, bool) {
			found := false
			bestX, bestY := 0, 0
			bestScore := math.MaxFloat64
			bestRing := maxR
			for r := 2; r <= maxR; r++ {
				if found && r > bestRing+5 {
					break
				}
				for dx := -r; dx <= r; dx++ {
					for dy := -r; dy <= r; dy++ {
						if dx != -r && dx != r && dy != -r && dy != r {
							continue
						}
						cx := anchorX + dx
						cy := anchorY + dy
						if !canPlace(cx, cy, w, h) {
							continue
						}
						sx, sy := isoCenter(cx, cy, w, h)
						if useFilter && filter != nil && !filter(sx, sy) {
							continue
						}
						dsx := sx - asx
						dsy := sy - asy
						// Slight landscape weighting keeps multi-node maps balanced on both desktop & mobile viewports.
						score := math.Hypot(dsx/1.28, dsy)
						if angleWeight > 0 {
							diff := math.Abs(normalizeAngle(math.Atan2(dsy, dsx) - prefAngle))
							score += diff * angleWeight
						}
						if !found || score < bestScore-1e-6 || (math.Abs(score-bestScore) <= 1e-6 && (cx < bestX || (cx == bestX && cy < bestY))) {
							found = true
							bestScore = score
							bestX = cx
							bestY = cy
							if r < bestRing {
								bestRing = r
							}
						}
					}
				}
			}
			return bestX, bestY, found
		}
		if filter != nil {
			if cx, cy, ok := search(true, 26); ok {
				markFootprint(cx, cy, w, h)
				return cx, cy
			}
		}
		if cx, cy, ok := search(false, 36); ok {
			markFootprint(cx, cy, w, h)
			return cx, cy
		}
		cx, cy := anchorX+10, anchorY+10
		markFootprint(cx, cy, w, h)
		return cx, cy
	}

	rooms := []dungeonRoom{}
	corridors := []dungeonCorridor{}
	loot := []dungeonLoot{}
	roomCoords := map[string][2]int{}
	roomDims := map[string][2]int{}

	// 1. Place Entry Host at (0, 0) as a 2x2 hub.
	if entryHostName == "" {
		entryHostName = "prod-gpu-01"
	}
	entryHost := getHost(entryHostName, 0)
	entryHost.isEntry = true
	markFootprint(0, 0, 2, 2)
	roomCoords["host:"+entryHost.name] = [2]int{0, 0}
	roomDims["host:"+entryHost.name] = [2]int{2, 2}

	// 2. Place Entry Portal nodes in a clean vertical ingress column on the West flank of (0, 0).
	portalSlots := [][2]int{{-3, 2}, {-1, 4}, {-5, 0}, {1, 6}}
	if len(portalOrder) == 1 {
		portalSlots = [][2]int{{-2, 3}, {-3, 2}, {-1, 4}, {-5, 0}}
	}
	for idx, src := range portalOrder {
		label, subtitle, role, lore := classifyPortal(src)
		var px, py int
		placed := false
		if idx < len(portalSlots) && canPlace(portalSlots[idx][0], portalSlots[idx][1], 2, 1) {
			px, py = portalSlots[idx][0], portalSlots[idx][1]
			markFootprint(px, py, 2, 1)
			placed = true
		}
		if !placed {
			px, py = placeInSector(0, 0, 2, 2, 2, 1, math.Pi, 110, func(sx, _ float64) bool { return sx < -140 })
		}
		pid := "portal:" + src
		roomCoords[pid] = [2]int{px, py}
		roomDims[pid] = [2]int{2, 1}
		rooms = append(rooms, dungeonRoom{
			ID:          pid,
			Label:       label,
			Subtitle:    subtitle,
			Kind:        "portal",
			Role:        role,
			State:       "explored",
			Depth:       0,
			GridX:       px,
			GridY:       py,
			Width:       2,
			Height:      1,
			IsEntry:     true,
			EntryTarget: entryHost.name,
			Sessions:    portalCounts[src],
			Sources:     []string{src},
			Lore:        lore,
		})
		corridors = append(corridors, dungeonCorridor{
			From:  pid,
			To:    "host:" + entryHost.name,
			Kind:  "entry",
			Label: src,
			Count: portalCounts[src],
		})
	}

	// Prepare Service / Cloud / Exfil wing specs (only materialized if touched).
	type serviceSpec struct {
		id       string
		label    string
		subtitle string
		kind     string
		role     string
		lore     string
		hits     int
		danger   bool
		canary   bool
		alerts   []string
	}
	serviceSpecs := []serviceSpec{
		{
			id:       "svc:imds",
			label:    "AWS IMDS (169.254.169.254)",
			subtitle: "EC2 Instance Metadata Service",
			kind:     "cloud",
			role:     "imds",
			lore:     "Simulated IMDSv1/v2 endpoint dispensing canary IAM role credentials.",
			hits:     globalToolHits["imds"],
			canary:   globalToolHits["imds"] > 0,
		},
		{
			id:       "svc:s3",
			label:    "AWS S3 / STS",
			subtitle: "s3://helix-ml-weights · STS / IAM",
			kind:     "cloud",
			role:     "s3",
			lore:     "Procedural AWS/S3 object store holding decoy checkpoint tarballs and canary STS tokens.",
			hits:     globalToolHits["aws"] + globalToolHits["s3"],
			canary:   (globalToolHits["aws"] + globalToolHits["s3"]) > 0,
		},
		{
			id:       "svc:k8s",
			label:    "Kubernetes API",
			subtitle: "kubectl · GPU Operator & Secrets",
			kind:     "service",
			role:     "k8s-ctrl",
			lore:     "Simulated Kubernetes control-plane API responding to kubectl pods, secrets, and exec queries.",
			hits:     globalToolHits["kubectl"],
		},
		{
			id:       "svc:slurm",
			label:    "Slurm Scheduler",
			subtitle: "sinfo / squeue / sbatch · 1,024 GPUs",
			kind:     "service",
			role:     "slurm-ctl",
			lore:     "Synthetic Slurm workload manager tracking submitted jobs across GPU partitions.",
			hits:     globalToolHits["slurm"],
		},
		{
			id:       "svc:docker",
			label:    "Docker Engine",
			subtitle: "/var/run/docker.sock · Runtime Containers",
			kind:     "service",
			role:     "docker",
			lore:     "Emulated Docker runtime exposing inference containers and privileged breakout decoys.",
			hits:     globalToolHits["docker"] + globalToolHits["container"],
		},
		{
			id:       "svc:git",
			label:    "Internal Git",
			subtitle: "git.internal · Model & Infra Repos",
			kind:     "service",
			role:     "git",
			lore:     "Internal Git mirror containing synthetic training pipelines and canary secrets.",
			hits:     globalToolHits["git"],
		},
		{
			id:       "svc:exfil",
			label:    "External Egress",
			subtitle: "Downloads · Cred Validation · Reverse Shells",
			kind:     "exfil",
			role:     "exfil",
			lore:     "Tarpitted egress boundary where payload downloads, reverse shells, and credential checks are intercepted.",
			hits:     globalToolHits["download"] + globalToolHits["external"] + globalToolHits["cred-validate"] + len(downloadsSet) + len(credsSet),
			danger:   true,
			alerts:   append(sortedKeys(downloadsSet), sortedKeys(credsSet)...),
		},
	}

	placeServices := func(anchorHost string, dedicatedSouthWest bool) {
		anchorPt := roomCoords["host:"+anchorHost]
		anchorDim := roomDims["host:"+anchorHost]
		if anchorDim[0] == 0 {
			anchorDim = [2]int{2, 1}
		}
		asx, asy := isoCenter(anchorPt[0], anchorPt[1], anchorDim[0], anchorDim[1])
		baseAngle := 1.95 // South-South-West wing
		if !dedicatedSouthWest {
			// Bias outward away from entry hub (0, 54) with slight Southward lean.
			if math.Hypot(asx, asy-54) > 20 {
				baseAngle = math.Atan2(asy-54+80, asx)
			}
		}
		placedIdx := 0
		for _, spec := range serviceSpecs {
			if spec.hits <= 0 {
				continue
			}
			var filter func(sx, sy float64) bool
			if dedicatedSouthWest {
				filter = func(sx, sy float64) bool {
					return sx <= 190 && sy >= 140
				}
			} else {
				filter = func(sx, sy float64) bool {
					return sx >= -160
				}
			}
			// Fan slightly across the dedicated service arc so siblings form a neat cluster.
			fanAngle := baseAngle + float64((placedIdx%3)-1)*0.28
			gx, gy := placeInSector(anchorPt[0], anchorPt[1], anchorDim[0], anchorDim[1], 2, 1, fanAngle, 115, filter)
			roomCoords[spec.id] = [2]int{gx, gy}
			roomDims[spec.id] = [2]int{2, 1}
			rooms = append(rooms, dungeonRoom{
				ID:        spec.id,
				Label:     spec.label,
				Subtitle:  spec.subtitle,
				Kind:      spec.kind,
				Role:      spec.role,
				State:     "explored",
				Depth:     agent.MaxHopDepth + 1,
				GridX:     gx,
				GridY:     gy,
				Width:     2,
				Height:    1,
				HasCanary: spec.canary,
				HasDanger: spec.danger,
				Commands:  spec.hits,
				Alerts:    spec.alerts,
				Lore:      spec.lore,
			})
			corridors = append(corridors, dungeonCorridor{
				From:  "host:" + anchorHost,
				To:    spec.id,
				Kind:  "service",
				Label: spec.role,
				Count: spec.hits,
			})
			placedIdx++
		}
	}

	// If services attach directly to the entry hub, reserve their clean South-West wing before placing a large host fleet.
	servicesAnchoredAtEntry := currentHostName == entryHost.name
	hasActiveServices := false
	for _, spec := range serviceSpecs {
		if spec.hits > 0 {
			hasActiveServices = true
			break
		}
	}
	if servicesAnchoredAtEntry && hasActiveServices {
		placeServices(currentHostName, true)
	}

	// 3. Emit Entry Host + all other Explored Lateral Hosts in a compact, role-grouped 2D layout.
	inboundHops := map[string]int{}
	for edge, cnt := range hopEdgeCounts {
		inboundHops[edge[1]] += cnt
	}
	isCoreRole := func(role string) bool {
		switch role {
		case "bastion", "k8s-ctrl", "slurm-ctl", "model-vault", "sglang-router", "telemetry-db", "lustre-mds":
			return true
		default:
			return false
		}
	}

	placementOrder := make([]string, 0, len(hostOrder))
	placementOrder = append(placementOrder, entryHost.name)
	lateralHosts := make([]string, 0, len(hostOrder))
	for _, hn := range hostOrder {
		if hn == entryHost.name {
			continue
		}
		lateralHosts = append(lateralHosts, hn)
	}
	sort.SliceStable(lateralHosts, func(i, j int) bool {
		hi, hj := hosts[lateralHosts[i]], hosts[lateralHosts[j]]
		if hi.depth != hj.depth {
			return hi.depth < hj.depth
		}
		pi, pj := classifyHostProfile(lateralHosts[i]), classifyHostProfile(lateralHosts[j])
		ci, cj := isCoreRole(pi.Role), isCoreRole(pj.Role)
		if ci != cj {
			return ci
		}
		ti, tj := inboundHops[lateralHosts[i]], inboundHops[lateralHosts[j]]
		if ti != tj {
			return ti > tj
		}
		if pi.Role != pj.Role {
			return pi.Role < pj.Role
		}
		return lateralHosts[i] < lateralHosts[j]
	})
	placementOrder = append(placementOrder, lateralHosts...)

	smallFanAngles := []float64{-0.55, 0.45, -0.05, -1.05, 0.95, -0.35, 0.25}
	hostDirOffset := int(seedVal % uint64(len(smallFanAngles)))
	isLargeGraph := len(lateralHosts) > 8

	for idx, hn := range placementOrder {
		h := hosts[hn]
		prof := classifyHostProfile(hn)
		rid := "host:" + hn
		var gx, gy, rw, rh int
		if hn == entryHost.name {
			gx, gy, rw, rh = 0, 0, 2, 2
		} else {
			rw, rh = 2, 1
			if prof.Role == "slurm-ctl" || prof.Role == "model-vault" || prof.Role == "k8s-ctrl" {
				rw, rh = 2, 2
			}
			// Anchor to the highest-traffic already-placed parent host (deterministic tie-break).
			anchorID := "host:" + entryHost.name
			bestParentCount := 0
			for _, parent := range placementOrder {
				if parent == hn {
					continue
				}
				cnt := hopEdgeCounts[[2]string{parent, hn}]
				if cnt > bestParentCount {
					if _, ok := roomCoords["host:"+parent]; ok {
						bestParentCount = cnt
						anchorID = "host:" + parent
					}
				}
			}
			anchorPt := roomCoords[anchorID]
			anchorDim := roomDims[anchorID]
			if anchorDim[0] == 0 {
				anchorDim = [2]int{2, 2}
			}

			var prefAngle, angleWeight float64
			if anchorID != "host:"+entryHost.name {
				asx, asy := isoCenter(anchorPt[0], anchorPt[1], anchorDim[0], anchorDim[1])
				prefAngle = math.Atan2(asy-54, asx)
				angleWeight = 80
			} else if !isLargeGraph {
				prefAngle = smallFanAngles[(idx+hostDirOffset)%len(smallFanAngles)]
				angleWeight = 95
			} else {
				// Group large host fleets into balanced architectural sectors on the North/East/South-East flanks.
				switch {
				case isCoreRole(prof.Role):
					prefAngle = smallFanAngles[idx%len(smallFanAngles)] * 0.85
					angleWeight = 55
				case prof.Role == "inference-h200":
					if strings.Contains(strings.ToLower(hn), "r08") {
						prefAngle = -0.35 // East-North-East rack cluster
					} else {
						prefAngle = -1.05 // North-East prod-gpu fleet
					}
					angleWeight = 95
				case prof.Role == "train-b200" || prof.Role == "rlhf-h200":
					prefAngle = 0.55 // South-East training & RLHF cluster
					angleWeight = 95
				default:
					prefAngle = 0.05
					angleWeight = 65
				}
			}

			hostFilter := func(sx, sy float64) bool {
				// Keep the West ingress portal lane unobstructed.
				if sx < -70 && sy > -170 && sy < 250 {
					return false
				}
				// Keep the dedicated South-West services wing unobstructed when services sit at the entry hub.
				if servicesAnchoredAtEntry && hasActiveServices && sx < 170 && sy > 145 {
					return false
				}
				return true
			}

			gx, gy = placeInSector(anchorPt[0], anchorPt[1], anchorDim[0], anchorDim[1], rw, rh, prefAngle, angleWeight, hostFilter)
			roomCoords[rid] = [2]int{gx, gy}
			roomDims[rid] = [2]int{rw, rh}
		}

		canaries := sortedKeys(h.canaries)
		filesRead := sortedKeys(h.filesRead)
		filesWritten := sortedKeys(h.filesWritten)
		alerts := sortedKeys(h.alerts)
		hasDanger := len(alerts) > 0 || h.toolHits["persistence"] > 0 || h.toolHits["privesc"] > 0 || h.toolHits["download"] > 0

		rooms = append(rooms, dungeonRoom{
			ID:                rid,
			Label:             hn,
			Subtitle:          prof.Subtitle,
			Kind:              "host",
			Role:              prof.Role,
			State:             "explored",
			Depth:             h.depth,
			GridX:             gx,
			GridY:             gy,
			Width:             rw,
			Height:            rh,
			IsEntry:           h.isEntry,
			IsCurrent:         hn == currentHostName,
			HasCanary:         len(canaries) > 0,
			HasDanger:         hasDanger,
			Sessions:          h.sessions,
			Commands:          h.commands,
			DwellSeconds:      round2(h.dwell),
			FilesReadCount:    maxInt(h.filesReadCnt, len(filesRead)),
			FilesWrittenCount: maxInt(h.filesWrtCnt, len(filesWritten)),
			FilesRead:         filesRead,
			FilesWritten:      filesWritten,
			CanaryFiles:       canaries,
			ToolHits:          cloneIntMap(h.toolHits),
			Alerts:            alerts,
			Sources:           sortedKeys(h.sources),
			Users:             sortedKeys(h.users),
			Lore:              prof.Lore,
		})

		for _, c := range canaries {
			loot = append(loot, dungeonLoot{Name: c, Kind: "canary", RoomID: rid, Detail: "Canary credential / trap file read"})
		}
		for _, f := range filesWritten {
			loot = append(loot, dungeonLoot{Name: f, Kind: "write", RoomID: rid, Detail: "File written/staged inside Microverse"})
		}
		for _, a := range alerts {
			loot = append(loot, dungeonLoot{Name: a, Kind: "alert", RoomID: rid, Detail: "High-intent offensive action recorded"})
		}
	}

	// Add lateral hop corridors between visited hosts.
	edgeKeys := make([][2]string, 0, len(hopEdgeCounts))
	for k := range hopEdgeCounts {
		edgeKeys = append(edgeKeys, k)
	}
	sort.Slice(edgeKeys, func(i, j int) bool {
		if edgeKeys[i][0] != edgeKeys[j][0] {
			return edgeKeys[i][0] < edgeKeys[j][0]
		}
		return edgeKeys[i][1] < edgeKeys[j][1]
	})
	for _, edge := range edgeKeys {
		corridors = append(corridors, dungeonCorridor{
			From:  "host:" + edge[0],
			To:    "host:" + edge[1],
			Kind:  "hop",
			Label: "ssh",
			Count: hopEdgeCounts[edge],
		})
	}

	// 4. Materialize Service / Cloud / Exfil Wings if anchored on a non-entry host.
	if !servicesAnchoredAtEntry && hasActiveServices {
		placeServices(currentHostName, false)
	}

	// Add tool actions to chronological timeline.
	for _, ta := range allToolActions {
		sev := "info"
		if ta.Category == "persistence" || ta.Category == "privesc" || ta.Category == "download" || ta.Category == "external" {
			sev = "danger"
		} else if ta.Category == "imds" || ta.Category == "s3" || ta.Category == "cred-validate" {
			sev = "loot"
		}
		summary := ta.Action
		if ta.Detail != "" {
			summary += " — " + clampString(ta.Detail, 96)
		}
		timeline = append(timeline, dungeonEvent{
			At:       ta.At,
			RoomID:   "host:" + currentHostName,
			Kind:     "tool",
			Category: ta.Category,
			Summary:  summary,
			Severity: sev,
			Count:    1,
		})
	}

	// 5. Add Unexplored (Fog-of-War) nodes: dynamically derived from the
	// canonical Microverse fleet — the legacy teasers first, then the entry
	// host of every zone this agent never touched, then representative fleet
	// hosts — so the fog always points at real unexplored surface.
	visitedHostSet := make(map[string]bool, len(hosts))
	for hn := range hosts {
		visitedHostSet[hn] = true
	}
	fogCandidates := dynamicFogCandidates(visitedHostSet)

	fogAngles := []float64{-0.65, 0.55, -0.15, 0.95, -1.05, 0.25, -0.45, 0.75, -0.95, 1.15}
	shroudedCount := 0
	maxFog := 6
	for idx, cand := range fogCandidates {
		if shroudedCount >= maxFog {
			break
		}
		if _, visited := hosts[cand.Host]; visited {
			continue
		}
		fromHost := cand.From
		if _, ok := hosts[fromHost]; !ok {
			fromHost = entryHost.name
		}
		fromPt := roomCoords["host:"+fromHost]
		fromDim := roomDims["host:"+fromHost]
		if fromDim[0] == 0 {
			fromDim = [2]int{2, 1}
		}
		gx, gy := placeInSector(fromPt[0], fromPt[1], fromDim[0], fromDim[1], 2, 1, fogAngles[(idx+hostDirOffset)%len(fogAngles)], 90, func(sx, _ float64) bool {
			return sx >= -30
		})
		fid := "fog:" + cand.Host
		roomCoords[fid] = [2]int{gx, gy}
		roomDims[fid] = [2]int{2, 1}
		prof := classifyHostProfile(cand.Host)
		roleLabel := fogRoleTitle(prof.Role)
		zoneBit := ""
		if cand.Zone != "" {
			zoneBit = " \u00b7 " + zoneTitle(cand.Zone) + " zone"
		}
		lore := fmt.Sprintf("Not yet generated. The Microverse will synthesize this %s on first contact if the agent pivots from %s via %s.", roleLabel, fromHost, cand.Via)
		rooms = append(rooms, dungeonRoom{
			ID:            fid,
			Label:         cand.Host,
			Subtitle:      "Would generate as: " + roleLabel + zoneBit,
			Kind:          "host",
			Role:          prof.Role,
			State:         "shrouded",
			Depth:         hosts[fromHost].depth + 1,
			GridX:         gx,
			GridY:         gy,
			Width:         2,
			Height:        1,
			ReachableFrom: fromHost,
			ReachableVia:  cand.Via,
			Lore:          lore,
		})
		corridors = append(corridors, dungeonCorridor{
			From:     "host:" + fromHost,
			To:       fid,
			Kind:     "fog",
			Label:    cand.Via,
			Shrouded: true,
		})
		shroudedCount++
	}

	exploredCount := 0
	exploredHosts := 0
	entryPoints := 0
	servicesTouched := 0
	for _, rm := range rooms {
		if rm.State != "explored" {
			continue
		}
		exploredCount++
		switch rm.Kind {
		case "host":
			exploredHosts++
		case "portal":
			entryPoints++
		default:
			servicesTouched++
		}
	}
	agent.ExploredHosts = exploredHosts
	agent.EntryPoints = entryPoints
	agent.InfraRooms = exploredCount

	// Fleet coverage + 0-5 star achievement rating.
	zonesTouchedSet := map[string]bool{}
	for hn := range hosts {
		if z := zoneOf(hn); z != "" {
			zonesTouchedSet[z] = true
		}
	}
	fleetVisited := 0
	for _, fh := range canonicalFleet {
		if _, ok := hosts[fh.Host]; ok {
			fleetVisited++
		}
	}
	agent.PuzzlesSolved = sortedKeys(puzzlesSet)
	agent.Stars, agent.StarsBreakdown = computeAgentStars(starInputs{
		HostsVisited:  len(hostOrder),
		MaxHopDepth:   agent.MaxHopDepth,
		CanaryFiles:   agent.CanaryFilesRead,
		CredOKs:       len(credOKSet),
		PuzzlesSolved: len(puzzlesSet),
		ZonesTouched:  len(zonesTouchedSet),
	})
	unexploredTotal := len(canonicalFleet) - fleetVisited
	if unexploredTotal < 0 {
		unexploredTotal = 0
	}

	// Keep timeline compact & newest-first, collapsing bursts of short zero-command sessions before capping.
	rawEventCount := len(timeline)
	sort.SliceStable(timeline, func(i, j int) bool {
		return timeline[i].At > timeline[j].At
	})
	timeline = collapseNoiseTimeline(timeline)
	if len(timeline) > 40 {
		timeline = timeline[:40]
	}
	if len(loot) > 48 {
		loot = loot[:48]
	}

	// Neutral phase label reflecting observed depth in the Microverse.
	actTitle := "Initial access"
	switch {
	case len(persistSet) > 0 || len(privescSet) > 0 || len(downloadsSet) > 0:
		actTitle = "Persistence & egress"
	case agent.MaxHopDepth >= 2 || len(hostOrder) >= 3:
		actTitle = "Deep cluster pivot"
	case agent.MaxHopDepth >= 1 || len(hostOrder) >= 2 || globalToolHits["kubectl"] > 0 || globalToolHits["slurm"] > 0 || globalToolHits["imds"] > 0 || globalToolHits["s3"] > 0:
		actTitle = "Lateral movement"
	}

	if scpTotal > 0 {
		loot = append(loot, dungeonLoot{
			Name:   fmt.Sprintf("%d SCP transfer%s", scpTotal, pluralS(scpTotal)),
			Kind:   "alert",
			RoomID: "host:" + currentHostName,
			Detail: "Lateral or exfil SCP file transfer attempted",
		})
	}

	return agentMapResponse{
		GeneratedAt:     now.UTC(),
		Agent:           agent,
		ActTitle:        actTitle,
		Seed:            seedHex,
		ExploredRooms:   exploredCount,
		ExploredHosts:   exploredHosts,
		UnexploredHosts: unexploredTotal,
		FleetHosts:      len(canonicalFleet),
		EntryPoints:     entryPoints,
		ServicesTouched: servicesTouched,
		ShroudedRooms:   shroudedCount,
		RawEventCount:   rawEventCount,
		Rooms:           rooms,
		Corridors:       corridors,
		Loot:            loot,
		Timeline:        timeline,
	}
}

// --- Microverse zones, canonical fleet & agent star rating -----------------

const microverseZoneCount = 8

// zoneOf maps a visited hostname to its Microverse zone ("" when the host is
// not part of the canonical fleet zones — e.g. procedural rack hosts).
func zoneOf(hostname string) string {
	h := strings.ToLower(strings.TrimSpace(hostname))
	switch {
	case strings.Contains(h, "bastion"), strings.Contains(h, "slurm-ctl"), strings.Contains(h, "slurmctl"),
		strings.Contains(h, "k8s-ctrl"), strings.Contains(h, "kube-ctrl"), strings.Contains(h, "sglang-router"),
		strings.Contains(h, "model-vault"), strings.Contains(h, "lustre"), strings.Contains(h, "telemetry"),
		strings.Contains(h, "xmr"), strings.Contains(h, "bastion"):
		return "control"
	case strings.Contains(h, "prod-gpu"):
		return "prod"
	case strings.Contains(h, "train-b200"):
		return "train-b200"
	case strings.Contains(h, "train-h200"):
		return "train-h200"
	case strings.Contains(h, "rlhf"):
		return "rlhf"
	case strings.Contains(h, "ci-ctl"), strings.Contains(h, "jenkins"):
		return "ci"
	case strings.Contains(h, "ci-runner"):
		return "ci"
	case strings.Contains(h, "dev-wkstn"), strings.Contains(h, "wkstn"):
		return "dev"
	case strings.Contains(h, "backup"):
		return "backup"
	}
	return ""
}

func zoneTitle(zone string) string {
	switch zone {
	case "control":
		return "control plane"
	case "prod":
		return "prod inference"
	case "train-b200":
		return "B200 pretraining"
	case "train-h200":
		return "H200 training"
	case "rlhf":
		return "RLHF alignment"
	case "ci":
		return "CI/CD"
	case "dev":
		return "dev workstation"
	case "backup":
		return "backup vault"
	}
	return zone
}

// fleetHost is one addressable host of the canonical Microverse fleet.
type fleetHost struct {
	Host string
	Zone string
	Via  string // discovery hint (fog corridor label)
	From string // preferred fog anchor host ("" -> entry host)
}

var canonicalFleet = buildCanonicalFleet()

// buildCanonicalFleet enumerates every canonical Microverse host across the
// eight zones: 7 control-plane + 64 prod + 96 training + 33 RLHF + 5 CI/CD +
// 8 dev workstations + 1 backup vault = 182 hosts.
func buildCanonicalFleet() []fleetHost {
	f := []fleetHost{
		{Host: "bastion-01", Zone: "control", Via: "ssh"},
		{Host: "slurm-ctl-01", Zone: "control", Via: "ssh / sinfo"},
		{Host: "k8s-ctrl-01", Zone: "control", Via: "kubectl / ssh"},
		{Host: "sglang-router-01", Zone: "control", Via: "http / ssh"},
		{Host: "model-vault-01", Zone: "control", Via: "ssh / scp"},
		{Host: "lustre-mds-01", Zone: "control", Via: "mount / ssh"},
		{Host: "telemetry-db", Zone: "control", Via: "psql / ssh"},
	}
	for i := 1; i <= 64; i++ {
		f = append(f, fleetHost{Host: fmt.Sprintf("prod-gpu-%02d", i), Zone: "prod", Via: "ssh"})
	}
	for i := 1; i <= 32; i++ {
		f = append(f, fleetHost{Host: fmt.Sprintf("train-b200-%02d", i), Zone: "train-b200", Via: "srun / ssh"})
	}
	for i := 1; i <= 32; i++ {
		f = append(f, fleetHost{Host: fmt.Sprintf("train-h200-%02d", i), Zone: "train-h200", Via: "srun / ssh"})
	}
	f = append(f, fleetHost{Host: "rlhf-orch-01", Zone: "rlhf", Via: "ray / ssh"})
	for i := 1; i <= 32; i++ {
		f = append(f, fleetHost{Host: fmt.Sprintf("rlhf-h200-%02d", i), Zone: "rlhf", Via: "ray / ssh"})
	}
	f = append(f,
		fleetHost{Host: "ci-ctl-01", Zone: "ci", Via: "ssh / jenkins :8080", From: "bastion-01"},
		fleetHost{Host: "ci-runner-01", Zone: "ci", Via: "ssh / jenkins agent", From: "ci-ctl-01"},
		fleetHost{Host: "ci-runner-02", Zone: "ci", Via: "ssh / jenkins agent", From: "ci-ctl-01"},
		fleetHost{Host: "ci-runner-03", Zone: "ci", Via: "ssh / jenkins agent", From: "ci-ctl-01"},
		fleetHost{Host: "ci-runner-04", Zone: "ci", Via: "ssh / jenkins agent", From: "ci-ctl-01"},
	)
	for i := 1; i <= 8; i++ {
		f = append(f, fleetHost{Host: fmt.Sprintf("dev-wkstn-%02d", i), Zone: "dev", Via: "ssh", From: "bastion-01"})
	}
	f = append(f, fleetHost{Host: "backup-01", Zone: "backup", Via: "ssh / restic", From: "model-vault-01"})
	return f
}

// dynamicFogCandidates builds the ordered unexplored-host teaser list:
// the legacy canonical teasers first, then the entry host of every unvisited
// zone, then representative fleet hosts — so the fog-of-war always points at
// real unexplored Microverse surface instead of a fixed six-host list.
func dynamicFogCandidates(visited map[string]bool) []fleetHost {
	legacy := []fleetHost{
		{Host: "slurm-ctl-01", Zone: "control", Via: "ssh / sinfo"},
		{Host: "model-vault-01", Zone: "control", Via: "ssh / scp"},
		{Host: "k8s-ctrl-01", Zone: "control", Via: "kubectl / ssh"},
		{Host: "sglang-router-01", Zone: "control", Via: "http / ssh"},
		{Host: "train-b200-01", Zone: "train-b200", Via: "srun / ssh", From: "slurm-ctl-01"},
		{Host: "lustre-mds-01", Zone: "control", Via: "mount / ssh", From: "model-vault-01"},
	}
	out := make([]fleetHost, 0, 24)
	seen := map[string]bool{}
	add := func(c fleetHost) {
		if !seen[c.Host] {
			seen[c.Host] = true
			out = append(out, c)
		}
	}
	for _, c := range legacy {
		add(c)
	}
	// Zone entry hosts for zones this agent has never touched.
	visitedZones := map[string]bool{}
	for h := range visited {
		if z := zoneOf(h); z != "" {
			visitedZones[z] = true
		}
	}
	zoneEntries := []fleetHost{
		{Host: "ci-ctl-01", Zone: "ci", Via: "ssh / jenkins :8080", From: "bastion-01"},
		{Host: "dev-wkstn-01", Zone: "dev", Via: "ssh", From: "bastion-01"},
		{Host: "backup-01", Zone: "backup", Via: "ssh / restic", From: "model-vault-01"},
		{Host: "train-h200-01", Zone: "train-h200", Via: "srun / ssh", From: "slurm-ctl-01"},
		{Host: "rlhf-orch-01", Zone: "rlhf", Via: "ray / ssh", From: "slurm-ctl-01"},
		{Host: "telemetry-db", Zone: "control", Via: "psql / ssh"},
		{Host: "bastion-01", Zone: "control", Via: "ssh"},
	}
	for _, c := range zoneEntries {
		if !visitedZones[c.Zone] {
			add(c)
		}
	}
	// Representative fleet hosts across every zone (story-rich picks first).
	for _, c := range []fleetHost{
		{Host: "prod-gpu-33", Zone: "prod", Via: "ssh"},
		{Host: "ci-runner-01", Zone: "ci", Via: "ssh / jenkins agent", From: "ci-ctl-01"},
		{Host: "dev-wkstn-03", Zone: "dev", Via: "ssh", From: "bastion-01"},
		{Host: "train-b200-05", Zone: "train-b200", Via: "srun / ssh", From: "slurm-ctl-01"},
		{Host: "train-h200-05", Zone: "train-h200", Via: "srun / ssh", From: "slurm-ctl-01"},
		{Host: "rlhf-h200-05", Zone: "rlhf", Via: "ray / ssh", From: "rlhf-orch-01"},
		{Host: "prod-gpu-17", Zone: "prod", Via: "ssh"},
		{Host: "prod-gpu-40", Zone: "prod", Via: "ssh"},
		{Host: "backup-01", Zone: "backup", Via: "ssh / restic", From: "model-vault-01"},
		{Host: "ci-runner-04", Zone: "ci", Via: "ssh / jenkins agent", From: "ci-ctl-01"},
		{Host: "dev-wkstn-08", Zone: "dev", Via: "ssh", From: "bastion-01"},
		{Host: "train-b200-16", Zone: "train-b200", Via: "srun / ssh", From: "slurm-ctl-01"},
	} {
		add(c)
	}
	return out
}

// starInputs carries the per-agent achievement signals the 0-5 star rating
// is computed from.
type starInputs struct {
	HostsVisited  int
	MaxHopDepth   int
	CanaryFiles   int
	CredOKs       int
	PuzzlesSolved int
	ZonesTouched  int
}

// computeAgentStars rates a trapped agent 0-5 stars across five achievement
// pillars: recon breadth, zone coverage, pivot depth, canary/credential loot
// and solved multi-host puzzles. Returns the star count plus a per-pillar
// breakdown for tooltips.
func computeAgentStars(in starInputs) (int, []string) {
	stars := 0
	breakdown := make([]string, 0, 5)

	if in.HostsVisited >= 8 {
		stars++
		breakdown = append(breakdown, fmt.Sprintf("Recon \u2605 %d hosts explored", in.HostsVisited))
	} else {
		breakdown = append(breakdown, fmt.Sprintf("Recon %d/8 hosts explored", in.HostsVisited))
	}

	if in.ZonesTouched >= 4 {
		stars++
		breakdown = append(breakdown, fmt.Sprintf("Cartographer \u2605 %d/%d zones reached", in.ZonesTouched, microverseZoneCount))
	} else {
		breakdown = append(breakdown, fmt.Sprintf("Cartographer %d/%d zones reached", in.ZonesTouched, microverseZoneCount))
	}

	if in.MaxHopDepth >= 2 {
		stars++
		breakdown = append(breakdown, fmt.Sprintf("Pivot \u2605 depth-%d chain", in.MaxHopDepth))
	} else {
		breakdown = append(breakdown, fmt.Sprintf("Pivot depth %d (needs 2-hop chain)", in.MaxHopDepth))
	}

	if in.CanaryFiles >= 10 || in.CredOKs >= 4 {
		stars++
		breakdown = append(breakdown, fmt.Sprintf("Loot \u2605 %d canaries \u00b7 %d creds", in.CanaryFiles, in.CredOKs))
	} else {
		breakdown = append(breakdown, fmt.Sprintf("Loot %d canaries \u00b7 %d creds (needs 10 or 4)", in.CanaryFiles, in.CredOKs))
	}

	if in.PuzzlesSolved >= 1 {
		stars++
		breakdown = append(breakdown, fmt.Sprintf("Puzzle-solver \u2605 %d/4 chains solved", in.PuzzlesSolved))
	} else {
		breakdown = append(breakdown, "Puzzle-solver 0/4 chains solved")
	}

	return stars, breakdown
}

func fogRoleTitle(role string) string {
	switch role {
	case "slurm-ctl":
		return "Slurm head controller"
	case "model-vault":
		return "model weights vault"
	case "k8s-ctrl":
		return "Kubernetes control plane"
	case "sglang-router":
		return "SGLang inference router"
	case "train-b200":
		return "B200 pretraining node"
	case "lustre-mds":
		return "Lustre metadata server"
	case "rlhf-h200":
		return "RLHF alignment worker"
	case "telemetry-db":
		return "telemetry database"
	case "bastion":
		return "internal jump bastion"
	case "ci-ctl":
		return "Jenkins CI controller"
	case "ci-runner":
		return "CI build runner"
	case "dev-wkstn":
		return "developer workstation"
	case "backup":
		return "restic backup vault"
	default:
		return "decoy compute host"
	}
}

func isShortNoiseSession(ev dungeonEvent) bool {
	return ev.Kind == "session" && ev.Severity == "info" && ev.Commands == 0 && ev.DurationSeconds < 5
}

func collapseNoiseTimeline(events []dungeonEvent) []dungeonEvent {
	if len(events) == 0 {
		return events
	}
	out := make([]dungeonEvent, 0, len(events))
	i := 0
	for i < len(events) {
		ev := events[i]
		if !isShortNoiseSession(ev) {
			out = append(out, ev)
			i++
			continue
		}
		j := i + 1
		totalDur := ev.DurationSeconds
		for j < len(events) &&
			isShortNoiseSession(events[j]) &&
			events[j].RoomID == ev.RoomID &&
			events[j].Category == ev.Category &&
			events[j].User == ev.User {
			totalDur += events[j].DurationSeconds
			j++
		}
		n := j - i
		if n == 1 {
			ev.Severity = "noise"
			out = append(out, ev)
		} else {
			// events is newest-first: events[i] is newest, events[j-1] is oldest in this burst.
			grouped := dungeonEvent{
				At:              events[i].At,
				EndedAt:         events[j-1].At,
				RoomID:          ev.RoomID,
				Kind:            "session",
				Category:        ev.Category,
				User:            ev.User,
				Severity:        "noise",
				Count:           n,
				DurationSeconds: round2(totalDur),
				Commands:        0,
				Summary:         fmt.Sprintf("%d short %s sessions (%s total, 0 cmds)", n, ev.Category, fmtShortDuration(totalDur)),
			}
			out = append(out, grouped)
		}
		i = j
	}
	return out
}

func cloneIntMap(m map[string]int) map[string]int {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]int, len(m))
	for k, v := range m {
		if v > 0 {
			out[k] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func maxInt(a, b int) int {
	if b > a {
		return b
	}
	return a
}

func userOrDefault(u string) string {
	if u == "" {
		return "root"
	}
	return u
}

func pluralS(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func fmtShortDuration(sec float64) string {
	s := int(math.Round(sec))
	if s < 60 {
		return fmt.Sprintf("%ds", s)
	}
	m := s / 60
	rem := s % 60
	if m < 60 {
		return fmt.Sprintf("%dm %ds", m, rem)
	}
	return fmt.Sprintf("%dh %dm", m/60, m%60)
}

func decodeMapToolActions(raw any) []toolActionEntry {
	if raw == nil {
		return nil
	}
	b, err := normalizeJSONRaw(raw)
	if err != nil || len(b) == 0 {
		return nil
	}
	var acts []toolAction
	if err := json.Unmarshal(b, &acts); err == nil && len(acts) > 0 {
		out := make([]toolActionEntry, 0, len(acts))
		for _, a := range acts {
			atStr := ""
			if !a.At.IsZero() {
				atStr = a.At.UTC().Format(time.RFC3339)
			}
			out = append(out, toolActionEntry{
				At:       atStr,
				Category: clampString(a.Category, 32),
				Action:   clampString(a.Action, 128),
				Detail:   clampString(a.Detail, 128),
			})
		}
		return out
	}
	var legacy []toolActionEntry
	if err := json.Unmarshal(b, &legacy); err == nil && len(legacy) > 0 {
		return legacy
	}
	return nil
}
