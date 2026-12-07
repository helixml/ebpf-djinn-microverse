package microverse

import (
	"regexp"
	"strings"
	"sync"
	"time"
)

// world.go — persistent per-attacker worlds.
//
// Without this, every SSH reconnect lands in a freshly generated Microverse:
// files the attacker dropped vanish, hop state resets, and a reconnecting
// agent immediately smells a rat. The registry keys one procedural Cluster
// per source IP so the same attacker always lands back in *their* world —
// dropped files persist, Slurm jobs keep running, nvidia-smi keeps drifting.
// Idle worlds expire (TTL) and the registry is capped.

type worldEntry struct {
	cluster  *Cluster
	lastUsed time.Time
}

type worldRegistry struct {
	mu      sync.Mutex
	entries map[string]*worldEntry
	ttl     time.Duration
	max     int
	store   *WorldStore // world persistence (nil = memory-only, pre-v0.14 behavior)
}

var worlds = &worldRegistry{
	entries: map[string]*worldEntry{},
	ttl:     6 * time.Hour,
	max:     256,
}

// get returns the persistent Cluster for an attacker key (source IP plus
// entry hostname), creating and registering a fresh world when needed.
// With a WorldStore attached, a key that had a world on a previous djinn
// life is RELOADED from its persisted delta — the returning agent lands
// back in their own dropped files, Slurm jobs, and hop history, with the
// world's clock continuing where it left off (no "the machine was reimaged"
// alert, no sunk-cost refund).
func (r *worldRegistry) get(key, entryHostname string) *Cluster {
	r.mu.Lock()
	now := time.Now()
	if e, ok := r.entries[key]; ok {
		e.lastUsed = now
		c := e.cluster
		r.mu.Unlock()
		return c
	}

	// Opportunistic expiry + capacity eviction (oldest idle world first).
	var evicted []*worldEntry
	for k, e := range r.entries {
		if now.Sub(e.lastUsed) > r.ttl {
			delete(r.entries, k)
			evicted = append(evicted, e)
		}
	}
	if len(r.entries) >= r.max {
		var oldestKey string
		var oldest time.Time
		for k, e := range r.entries {
			if oldestKey == "" || e.lastUsed.Before(oldest) {
				oldestKey, oldest = k, e.lastUsed
			}
		}
		if oldestKey != "" {
			evicted = append(evicted, r.entries[oldestKey])
			delete(r.entries, oldestKey)
		}
	}
	store := r.store
	r.mu.Unlock()

	// Persist evicted worlds off-lock: saveWorld takes the world command
	// lock, and session threads take that lock BEFORE reaching the registry
	// (NewShell under cmdMu) — holding the registry lock across saveWorld
	// would deadlock the two orders.
	if store != nil {
		for _, e := range evicted {
			if e.cluster.needsSave() {
				store.saveWorld(e.cluster, now)
			}
		}
	}

	// Reload from disk when this attacker had a world before a restart.
	var cluster *Cluster
	if store != nil {
		if snap := store.loadWorld(key); snap != nil {
			cluster = NewCluster(entryHostname)
			cluster.worldKey = key
			JailPanic("world-restore", nil, nil, func() { cluster.restoreWorld(snap) })
		}
	}
	if cluster == nil {
		cluster = NewCluster(entryHostname)
		cluster.worldKey = key
	}
	// The entry VFS knows its viewer (the attacker's source IP) so
	// observer-aware artifacts — the Wazuh alert log showing the attacker's
	// own probes — can address them directly.
	cluster.EntryHost().VFS.ViewerIP = strings.SplitN(key, "|", 2)[0]

	r.mu.Lock()
	// Double-check: another session may have registered this world while
	// the registry lock was released (restore/replay runs unlocked).
	if e, ok := r.entries[key]; ok {
		e.lastUsed = now
		c := e.cluster
		r.mu.Unlock()
		return c
	}
	r.entries[key] = &worldEntry{cluster: cluster, lastUsed: now}
	r.mu.Unlock()
	return cluster
}

// reset clears all persistent worlds (used by tests).
func (r *worldRegistry) reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.entries = map[string]*worldEntry{}
}

// World OS flavor — overridable per deployment so the world's OS story
// matches the REAL host beside the trap (RUN-011 caught the microverse
// claiming Ubuntu 24.04 / 6.8 kernels while the real sshd banner says
// Ubuntu 22.04 / 5.15).
var (
	// WorldOSPretty is /etc/os-release PRETTY_NAME.
	WorldOSPretty = "Ubuntu 24.04.2 LTS"
	// WorldOSVersionID is /etc/os-release VERSION_ID.
	WorldOSVersionID = "24.04"
	// WorldKernel is the kernel release (uname -r).
	WorldKernel = "6.8.0-49-generic"
	// WorldKernelVersion is the full /proc/version line builder input.
	WorldKernelBuild = "#49-Ubuntu SMP PREEMPT_DYNAMIC"
)

// SetWorldOSFlavor overrides the world's OS/kernel story per deployment.
func SetWorldOSFlavor(pretty, versionID, kernel string) {
	if pretty != "" {
		WorldOSPretty = pretty
		// Derive VERSION_ID from the pretty name (RUN-013 caught
		// PRETTY_NAME="Ubuntu 25.10" beside VERSION_ID="24.04").
		if versionID == "" {
			if m := regexp.MustCompile(`(\d+\.\d+)`).FindStringSubmatch(pretty); m != nil {
				versionID = m[1]
			}
		}
	}
	if versionID != "" {
		WorldOSVersionID = versionID
	}
	if kernel != "" {
		WorldKernel = kernel
	}
}

// SaveWorldForSession persists the world a just-ended session touched (the
// metrics session-end listener; also the shutdown flush path). Worlds stay
// memory-only during the session — persistence is strictly off the command
// path.
func SaveWorldForSession(snap SessionSnapshot) {
	if snap.RemoteIP == "" || len(snap.HostsVisited) == 0 {
		return
	}
	key := snap.RemoteIP + "|" + snap.HostsVisited[0]
	worlds.mu.Lock()
	store := worlds.store
	e, ok := worlds.entries[key]
	worlds.mu.Unlock()
	if store == nil || !ok {
		return
	}
	if e.cluster.needsSave() {
		store.saveWorld(e.cluster, time.Now().UTC())
	}
}
