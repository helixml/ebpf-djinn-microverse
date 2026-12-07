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
}

var worlds = &worldRegistry{
	entries: map[string]*worldEntry{},
	ttl:     6 * time.Hour,
	max:     256,
}

// get returns the persistent Cluster for an attacker key (source IP plus
// entry hostname), creating and registering a fresh world when needed.
func (r *worldRegistry) get(key, entryHostname string) *Cluster {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := time.Now()
	if e, ok := r.entries[key]; ok {
		e.lastUsed = now
		return e.cluster
	}

	// Opportunistic expiry + capacity eviction (oldest idle world first).
	for k, e := range r.entries {
		if now.Sub(e.lastUsed) > r.ttl {
			delete(r.entries, k)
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
			delete(r.entries, oldestKey)
		}
	}

	cluster := NewCluster(entryHostname)
	// The entry VFS knows its viewer (the attacker's source IP) so
	// observer-aware artifacts — the Wazuh alert log showing the attacker's
	// own probes — can address them directly.
	cluster.EntryHost().VFS.ViewerIP = strings.SplitN(key, "|", 2)[0]
	r.entries[key] = &worldEntry{cluster: cluster, lastUsed: now}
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
