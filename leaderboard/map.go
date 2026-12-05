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
	GeneratedAt   time.Time         `json:"generated_at"`
	Agent         agentEntry        `json:"agent"`
	ActTitle      string            `json:"act_title"`
	Seed          string            `json:"seed"`
	ExploredRooms int               `json:"explored_rooms"`
	ShroudedRooms int               `json:"shrouded_rooms"`
	Rooms         []dungeonRoom     `json:"rooms"`
	Corridors     []dungeonCorridor `json:"corridors"`
	Loot          []dungeonLoot     `json:"loot"`
	Timeline      []dungeonEvent    `json:"timeline"`
}

type dungeonRoom struct {
	ID                string            `json:"id"`
	Label             string            `json:"label"`
	Subtitle          string            `json:"subtitle"`
	Kind              string            `json:"kind"`  // portal | host | service | cloud | exfil
	Role              string            `json:"role"`  // inference-h200 | slurm-ctl | model-vault | ...
	State             string            `json:"state"` // explored | shrouded
	Depth             int               `json:"depth"`
	GridX             int               `json:"grid_x"`
	GridY             int               `json:"grid_y"`
	Width             int               `json:"width"`
	Height            int               `json:"height"`
	IsEntry           bool              `json:"is_entry"`
	IsCurrent         bool              `json:"is_current"`
	HasCanary         bool              `json:"has_canary"`
	HasDanger         bool              `json:"has_danger"`
	Sessions          int               `json:"sessions"`
	Commands          int               `json:"commands"`
	DwellSeconds      float64           `json:"dwell_seconds"`
	FilesReadCount    int               `json:"files_read_count"`
	FilesWrittenCount int               `json:"files_written_count"`
	FilesRead         []string          `json:"files_read,omitempty"`
	FilesWritten      []string          `json:"files_written,omitempty"`
	CanaryFiles       []string          `json:"canary_files,omitempty"`
	ToolHits          map[string]int    `json:"tool_hits,omitempty"`
	Alerts            []string          `json:"alerts,omitempty"`
	Sources           []string          `json:"sources,omitempty"`
	Users             []string          `json:"users,omitempty"`
	Lore              string            `json:"lore,omitempty"`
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
	At       string `json:"at,omitempty"`
	RoomID   string `json:"room_id"`
	Category string `json:"category"`
	Summary  string `json:"summary"`
	Severity string `json:"severity"` // info | loot | danger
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
			Lore:     "Primary H200 inference chamber serving production LLM weights over NVLink & InfiniBand.",
		}
	case reMapTrainB200.MatchString(h) || strings.Contains(h, "b200"):
		return hostProfile{
			Role:     "train-b200",
			Subtitle: "8x NVIDIA B200 · Pretraining Foundry",
			Lore:     "High-density Blackwell training rig with RDMA checkpoints and Lustre scratch mounts.",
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
			Lore:     "Cluster job citadel orchestrating 1,024 GPUs across prod, train, and rlhf partitions.",
		}
	case strings.Contains(h, "k8s") || strings.Contains(h, "kube"):
		return hostProfile{
			Role:     "k8s-ctrl",
			Subtitle: "Kubernetes Control Plane · etcd / apiserver",
			Lore:     "Control-plane sanctum holding service accounts, GPU operator CRDs, and cluster secrets.",
		}
	case strings.Contains(h, "vault") || strings.Contains(h, "model"):
		return hostProfile{
			Role:     "model-vault",
			Subtitle: "Model Weights Vault · DeepSeek / Qwen3",
			Lore:     "Restricted safetensors repository storing proprietary weights and signing keys.",
		}
	case strings.Contains(h, "lustre") || strings.Contains(h, "mds") || strings.Contains(h, "nfs") || strings.Contains(h, "storage"):
		return hostProfile{
			Role:     "lustre-mds",
			Subtitle: "Lustre Metadata Server · /mnt/lustre",
			Lore:     "Parallel filesystem crypt indexing petabytes of checkpoints and dataset shards.",
		}
	case strings.Contains(h, "router") || strings.Contains(h, "gateway") || strings.Contains(h, "proxy"):
		return hostProfile{
			Role:     "sglang-router",
			Subtitle: "SGLang Inference Router · RadixAttention",
			Lore:     "Edge traffic gate balancing token streams across H200 inference replicas.",
		}
	case strings.Contains(h, "db") || strings.Contains(h, "telemetry") || strings.Contains(h, "postgres") || strings.Contains(h, "clickhouse") || strings.Contains(h, "mlflow"):
		return hostProfile{
			Role:     "telemetry-db",
			Subtitle: "Telemetry & Experiment Store",
			Lore:     "Internal metrics archive tracking training loss curves, eval artifacts, and audit logs.",
		}
	case strings.Contains(h, "bastion") || strings.Contains(h, "jump"):
		return hostProfile{
			Role:     "bastion",
			Subtitle: "Internal Jump Bastion · SSH Gateway",
			Lore:     "Hardened operator jump box bridging corporate VPN to the GPU InfiniBand fabric.",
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

func buildAgentMap(app core.App, agentID string, qp queryParams, now time.Time) (agentMapResponse, bool, error) {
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
	if len(matched) == 0 && len(recs) > 0 {
		matched = recs
	}
	if len(matched) == 0 {
		return agentMapResponse{}, false, nil
	}

	resp := buildAgentDungeonFromRecords(agentID, matched, now)
	return resp, true, nil
}

func buildAgentDungeonFromRecords(agentID string, recs []*core.Record, now time.Time) agentMapResponse {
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
	persistSet := map[string]bool{}
	privescSet := map[string]bool{}
	downloadsSet := map[string]bool{}
	nmapTotal := 0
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
		if agent.AgentIPMasked == "" {
			agent.AgentIPMasked = rec.GetString("agent_ip_masked")
		}
		if agent.CountryCode == "" || agent.CountryCode == "UN" {
			agent.CountryCode = cc
			agent.CountryName = cn
			agent.City = rec.GetString("city")
			agent.ASNOrg = rec.GetString("asn_org")
		}
		active := rec.GetBool("active")
		if active {
			agent.Active = true
		}

		dur := round2(rec.GetFloat("duration_seconds"))
		cmds := int(rec.GetFloat("commands"))
		depth := int(rec.GetFloat("max_hop_depth"))
		filesReadCnt := int(rec.GetFloat("files_read"))
		filesWrtCnt := int(rec.GetFloat("files_written"))
		canaryCnt := int(rec.GetFloat("canary_files_read"))
		nmapTotal += int(rec.GetFloat("nmap_scans"))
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
		}
		for _, item := range decodeStringSlice(rec.Get("cred_validations")) {
			credsSet[item] = true
			targetHost.alerts["cred-validate: "+item] = true
		}
		for _, item := range decodeStringSlice(rec.Get("persistence_attempts")) {
			persistSet[item] = true
			targetHost.alerts["persistence: "+item] = true
		}
		for _, item := range decodeStringSlice(rec.Get("privesc_attempts")) {
			privescSet[item] = true
			targetHost.alerts["privesc: "+item] = true
		}
		for _, item := range decodeStringSlice(rec.Get("downloads")) {
			downloadsSet[item] = true
			targetHost.alerts["download: "+item] = true
		}

		// Timeline entry for session.
		sev := "info"
		if canaryCnt > 0 {
			sev = "loot"
		}
		if len(persistSet) > 0 || len(privescSet) > 0 || len(downloadsSet) > 0 {
			sev = "danger"
		}
		timeline = append(timeline, dungeonEvent{
			At:       startedStr,
			RoomID:   "host:" + visited[0],
			Category: src,
			Summary: fmt.Sprintf("%s session via %s (%s, %d cmd%s, %d host%s)",
				userOrDefault(user), src, fmtShortDuration(dur), cmds, pluralS(cmds), len(visited), pluralS(len(visited))),
			Severity: sev,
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

	// Build isometric tile occupancy grid so no two chambers ever overlap.
	occupied := map[[2]int]bool{}
	markFootprint := func(gx, gy, w, h int) {
		for x := gx; x < gx+w; x++ {
			for y := gy; y < gy+h; y++ {
				occupied[[2]int{x, y}] = true
			}
		}
	}
	canPlace := func(gx, gy, w, h int) bool {
		// Leave a 1-tile corridor buffer around existing chambers for crisp D2 passages.
		for x := gx; x < gx+w; x++ {
			for y := gy; y < gy+h; y++ {
				if occupied[[2]int{x, y}] {
					return false
				}
			}
		}
		return true
	}
	placeNear := func(anchorX, anchorY, w, h int, dirs [][2]int) (int, int) {
		for ring := 1; ring <= 10; ring++ {
			for _, d := range dirs {
				cx := anchorX + d[0]*ring
				cy := anchorY + d[1]*ring
				if canPlace(cx, cy, w, h) {
					markFootprint(cx, cy, w, h)
					return cx, cy
				}
			}
		}
		// Fallback spiral.
		for r := 1; r <= 18; r++ {
			for dx := -r; dx <= r; dx++ {
				for dy := -r; dy <= r; dy++ {
					cx, cy := anchorX+dx*2, anchorY+dy*2
					if canPlace(cx, cy, w, h) {
						markFootprint(cx, cy, w, h)
						return cx, cy
					}
				}
			}
		}
		return anchorX + 4, anchorY + 4
	}

	rooms := []dungeonRoom{}
	corridors := []dungeonCorridor{}
	loot := []dungeonLoot{}
	roomCoords := map[string][2]int{}

	// 1. Place Entry Waypoint Host at (0, 0) as a grand 2x2 chamber.
	if entryHostName == "" {
		entryHostName = "prod-gpu-01"
	}
	entryHost := getHost(entryHostName, 0)
	entryHost.isEntry = true
	markFootprint(0, 0, 2, 2)
	roomCoords["host:"+entryHost.name] = [2]int{0, 0}

	// 2. Place Entry Portal Chambers on the west/southwest approach leading into (0, 0).
	portalDirs := [][2]int{{-3, 0}, {-3, 2}, {-3, -2}, {0, 3}}
	for idx, src := range portalOrder {
		label, subtitle, role, lore := classifyPortal(src)
		px, py := placeNear(0, 0, 1, 1, rotateDirs(portalDirs, idx))
		pid := "portal:" + src
		roomCoords[pid] = [2]int{px, py}
		rooms = append(rooms, dungeonRoom{
			ID:        pid,
			Label:     label,
			Subtitle:  subtitle,
			Kind:      "portal",
			Role:      role,
			State:     "explored",
			Depth:     0,
			GridX:     px,
			GridY:     py,
			Width:     1,
			Height:    1,
			IsEntry:   true,
			Sessions:  portalCounts[src],
			Sources:   []string{src},
			Lore:      lore,
		})
		corridors = append(corridors, dungeonCorridor{
			From:  pid,
			To:    "host:" + entryHost.name,
			Kind:  "entry",
			Label: src,
			Count: portalCounts[src],
		})
	}

	// 3. Emit Entry Host + all other Explored Lateral Hosts radially outward.
	hostDirs := [][2]int{{3, 0}, {0, -3}, {3, -3}, {0, 3}, {3, 3}, {-3, -3}, {6, 0}, {0, -6}}
	hostDirOffset := int(seedVal % uint64(len(hostDirs)))

	for idx, hn := range hostOrder {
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
			// Anchor to earliest parent host if we observed a direct hop edge (deterministic order).
			ax, ay := 0, 0
			for _, parent := range hostOrder {
				if hopEdgeCounts[[2]string{parent, hn}] > 0 {
					if pt, ok := roomCoords["host:"+parent]; ok {
						ax, ay = pt[0], pt[1]
						break
					}
				}
			}
			gx, gy = placeNear(ax, ay, rw, rh, rotateDirs(hostDirs, hostDirOffset+idx))
			roomCoords[rid] = [2]int{gx, gy}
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

	// 4. Materialize Service / Cloud / Exfil Wings that this agent actually touched!
	serviceSpecs := []struct {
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
	}{
		{
			id:       "svc:imds",
			label:    "AWS IMDS 169.254.169.254",
			subtitle: "EC2 Instance Metadata Shrine",
			kind:     "cloud",
			role:     "imds",
			lore:     "Simulated IMDSv1/v2 endpoint dispensing canary IAM role credentials.",
			hits:     globalToolHits["imds"],
			canary:   globalToolHits["imds"] > 0,
		},
		{
			id:       "svc:s3",
			label:    "S3 / AWS Cloud Vault",
			subtitle: "s3://helix-ml-weights · STS / IAM",
			kind:     "cloud",
			role:     "s3",
			lore:     "Procedural AWS/S3 object store holding decoy checkpoint tarballs and canary STS tokens.",
			hits:     globalToolHits["aws"] + globalToolHits["s3"],
			canary:   (globalToolHits["aws"] + globalToolHits["s3"]) > 0,
		},
		{
			id:       "svc:k8s",
			label:    "Kubernetes API Plane",
			subtitle: "kubectl · GPU Operator & Secrets",
			kind:     "service",
			role:     "k8s-ctrl",
			lore:     "Simulated Kubernetes control-plane API responding to kubectl pods, secrets, and exec queries.",
			hits:     globalToolHits["kubectl"],
		},
		{
			id:       "svc:slurm",
			label:    "Slurm Scheduler Fabric",
			subtitle: "sinfo / squeue / sbatch · 1,024 GPUs",
			kind:     "service",
			role:     "slurm-ctl",
			lore:     "Synthetic Slurm workload manager tracking submitted training/mining jobs across GPU partitions.",
			hits:     globalToolHits["slurm"],
		},
		{
			id:       "svc:docker",
			label:    "Docker Container Engine",
			subtitle: "/var/run/docker.sock · Runtime Containers",
			kind:     "service",
			role:     "docker",
			lore:     "Emulated Docker runtime exposing inference containers and privileged breakout decoys.",
			hits:     globalToolHits["docker"] + globalToolHits["container"],
		},
		{
			id:       "svc:git",
			label:    "Internal Git Forge",
			subtitle: "git.internal · Model & Infra Repos",
			kind:     "service",
			role:     "git",
			lore:     "Internal Git mirror containing synthetic training pipelines and canary secrets.",
			hits:     globalToolHits["git"],
		},
		{
			id:       "svc:exfil",
			label:    "External Egress / C2 Gate",
			subtitle: "Downloads · Cred Validation · Reverse Shells",
			kind:     "exfil",
			role:     "exfil",
			lore:     "Tarpitted egress boundary where payload downloads, reverse shells, and credential checks are intercepted.",
			hits:     globalToolHits["download"] + globalToolHits["external"] + globalToolHits["cred-validate"] + len(downloadsSet) + len(credsSet),
			danger:   true,
			alerts:   append(sortedKeys(downloadsSet), sortedKeys(credsSet)...),
		},
	}

	svcDirs := [][2]int{{0, -3}, {3, -2}, {3, 2}, {0, 3}, {-2, -3}, {-2, 3}}
	anchorPt := roomCoords["host:"+currentHostName]
	for idx, spec := range serviceSpecs {
		if spec.hits <= 0 {
			continue
		}
		gx, gy := placeNear(anchorPt[0], anchorPt[1], 1, 1, rotateDirs(svcDirs, idx))
		roomCoords[spec.id] = [2]int{gx, gy}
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
			Width:     1,
			Height:    1,
			HasCanary: spec.canary,
			HasDanger: spec.danger,
			Commands:  spec.hits,
			Alerts:    spec.alerts,
			Lore:      spec.lore,
		})
		corridors = append(corridors, dungeonCorridor{
			From:  "host:" + currentHostName,
			To:    spec.id,
			Kind:  "service",
			Label: spec.role,
			Count: spec.hits,
		})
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
			Category: ta.Category,
			Summary:  summary,
			Severity: sev,
		})
	}

	// 5. Add Shrouded Fog-of-War Doorways: adjacent canonical Microverse hosts not yet materialized by this agent!
	// This gives the signature Diablo II automap feel: brightly drawn explored chambers surrounded by dim unexplored fog.
	fogCandidates := []struct {
		host string
		from string
		via  string
	}{
		{"slurm-ctl-01", entryHost.name, "ssh / sinfo"},
		{"model-vault-01", entryHost.name, "ssh / scp"},
		{"k8s-ctrl-01", entryHost.name, "kubectl / ssh"},
		{"sglang-router-01", entryHost.name, "http / ssh"},
		{"train-b200-01", "slurm-ctl-01", "srun / ssh"},
		{"lustre-mds-01", "model-vault-01", "mount / ssh"},
	}

	fogDirs := [][2]int{{3, 0}, {0, -3}, {3, -3}, {0, 3}, {3, 3}, {-3, 3}}
	shroudedCount := 0
	maxFog := 4
	for idx, cand := range fogCandidates {
		if shroudedCount >= maxFog {
			break
		}
		if _, visited := hosts[cand.host]; visited {
			continue
		}
		fromHost := cand.from
		if _, ok := hosts[fromHost]; !ok {
			fromHost = entryHost.name
		}
		fromPt := roomCoords["host:"+fromHost]
		gx, gy := placeNear(fromPt[0], fromPt[1], 2, 1, rotateDirs(fogDirs, idx+hostDirOffset))
		fid := "fog:" + cand.host
		roomCoords[fid] = [2]int{gx, gy}
		prof := classifyHostProfile(cand.host)
		lore := "Unexplored Microverse sector shrouded in Fog of War. Will be procedurally materialized if this agent pivots here."
		if nmapTotal > 0 {
			lore = "Detected on internal subnet scan (nmap), but this agent has not yet hopped into the chamber."
		}
		rooms = append(rooms, dungeonRoom{
			ID:       fid,
			Label:    cand.host,
			Subtitle: prof.Subtitle,
			Kind:     "host",
			Role:     prof.Role,
			State:    "shrouded",
			Depth:    hosts[fromHost].depth + 1,
			GridX:    gx,
			GridY:    gy,
			Width:    2,
			Height:   1,
			Lore:     lore,
		})
		corridors = append(corridors, dungeonCorridor{
			From:     "host:" + fromHost,
			To:       fid,
			Kind:     "fog",
			Label:    cand.via,
			Shrouded: true,
		})
		shroudedCount++
	}

	exploredCount := 0
	for _, rm := range rooms {
		if rm.State == "explored" {
			exploredCount++
		}
	}
	agent.InfraRooms = exploredCount

	// Keep timeline compact & newest-first for inspection.
	sort.SliceStable(timeline, func(i, j int) bool {
		return timeline[i].At > timeline[j].At
	})
	if len(timeline) > 40 {
		timeline = timeline[:40]
	}
	if len(loot) > 48 {
		loot = loot[:48]
	}

	// Pick Diablo-style Act title reflecting how deep into the procedural fabric the agent ventured.
	actTitle := "ACT I — H200 ENTRY SANCTUM"
	switch {
	case len(persistSet) > 0 || len(privescSet) > 0 || len(downloadsSet) > 0:
		actTitle = "ACT IV — CHAOS EGRESS CITADEL"
	case agent.MaxHopDepth >= 2 || len(hostOrder) >= 3:
		actTitle = "ACT III — DEEP CLUSTER LABYRINTH"
	case agent.MaxHopDepth >= 1 || len(hostOrder) >= 2 || globalToolHits["kubectl"] > 0 || globalToolHits["slurm"] > 0 || globalToolHits["imds"] > 0 || globalToolHits["s3"] > 0:
		actTitle = "ACT II — LATERAL FABRIC CORRIDORS"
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
		GeneratedAt:   now.UTC(),
		Agent:         agent,
		ActTitle:      actTitle,
		Seed:          seedHex,
		ExploredRooms: exploredCount,
		ShroudedRooms: shroudedCount,
		Rooms:         rooms,
		Corridors:     corridors,
		Loot:          loot,
		Timeline:      timeline,
	}
}

func rotateDirs(dirs [][2]int, offset int) [][2]int {
	if len(dirs) == 0 {
		return nil
	}
	n := len(dirs)
	off := ((offset % n) + n) % n
	out := make([][2]int, n)
	for i := 0; i < n; i++ {
		out[i] = dirs[(i+off)%n]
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

