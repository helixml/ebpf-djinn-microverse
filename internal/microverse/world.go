package microverse

import (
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
	r.entries[key] = &worldEntry{cluster: cluster, lastUsed: now}
	return cluster
}

// reset clears all persistent worlds (used by tests).
func (r *worldRegistry) reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.entries = map[string]*worldEntry{}
}
