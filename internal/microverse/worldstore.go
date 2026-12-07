package microverse

// worldstore.go — worlds that survive the djinn.
//
// RUN-014 follow-on: the world persistence layer. Before this, a redeploy
// wiped every attacker's Microverse: the Slayer (or any returning agent)
// reconnected into a pristine estate — their dropped implants, looted
// chmod'd keys, Slurm jobs and hop history gone. That is an alert ("the
// machine was reimaged while I was on it") and it refunds the attacker's
// sunk cost. The decoy SSH keys already survive redeploys via the state
// dir (canary.go); now the worlds do too.
//
// Design: worlds stay memory-only at runtime (zero disk I/O in the session
// path — the containment proof still holds). Snapshots are taken OFF the
// command path (session end, a periodic saver, registry eviction, graceful
// shutdown) and hold only the attacker's DELTA over the deterministic
// planted estate: created/appended files, chmod/chown overrides, planted
// deletions, hop-discovered hosts, Slurm jobs, known-hosts, and the world's
// build time (so time-drifting logs never jump backward across a restart).
// On restart the estate re-plants procedurally and the delta replays on
// top — same files, same quota budget, same clock.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Snapshot format version.
const worldSnapshotVersion = 1

// Persistence caps: the store is bounded on disk exactly like the worlds
// are bounded in RAM (RUN-014 discipline). A store that grows without
// limit would itself be a disk bomb driven by attacker writes.
const (
	defaultMaxPersistedWorlds = 128
	defaultMaxPersistBytes    = 16 << 20 // per-world snapshot ceiling
	worldSaveInterval         = 30 * time.Second
)

// persistedFile is one attacker-written/appended file (or created dir).
type persistedFile struct {
	Path    string    `json:"path"`
	Content string    `json:"content,omitempty"` // empty for dirs
	Mode    string    `json:"mode"`
	Owner   string    `json:"owner"`
	Group   string    `json:"group"`
	ModTime time.Time `json:"mtime"`
	IsDir   bool      `json:"dir,omitempty"`
}

// persistedAttr is a chmod/chown override on a planted (non-counted) node.
type persistedAttr struct {
	Path  string `json:"path"`
	Mode  string `json:"mode"`
	Owner string `json:"owner"`
	Group string `json:"group"`
}

// persistedHost is the attacker delta for one host in the cluster.
type persistedHost struct {
	HostIP   string          `json:"host_ip"`
	Hostname string          `json:"hostname"`
	BuiltAt  time.Time       `json:"built_at"`
	Files    []persistedFile `json:"files,omitempty"`
	Attrs    []persistedAttr `json:"attrs,omitempty"`
	Removed  []string        `json:"removed,omitempty"`
}

// persistedJob is one Slurm job (sbatch submissions survive restarts so
// squeue/sacct stay consistent mid-investigation).
type persistedJob struct {
	ID          int       `json:"id"`
	Name        string    `json:"name"`
	User        string    `json:"user"`
	Partition   string    `json:"partition"`
	State       string    `json:"state"`
	SubmittedAt time.Time `json:"submitted_at"`
	NodeList    string    `json:"node_list"`
	OutputPath  string    `json:"output_path"`
	Script      string    `json:"script"`
}

// worldSnapshot is the full persisted state of one attacker's world.
type worldSnapshot struct {
	Version     int             `json:"version"`
	Key         string          `json:"key"`
	EntryHost   string          `json:"entry_host"`
	ViewerIP    string          `json:"viewer_ip,omitempty"`
	LastUsed    time.Time       `json:"last_used"`
	Hosts       []persistedHost `json:"hosts"`
	SlurmJobs   []persistedJob  `json:"slurm_jobs,omitempty"`
	SlurmNextID int             `json:"slurm_next_id"`
	KnownHosts  []string        `json:"known_hosts,omitempty"`
	Truncated   bool            `json:"truncated,omitempty"` // snapshot hit its byte cap
}

// WorldStore persists per-attacker world deltas as JSON files in a state
// directory. All disk I/O happens off the session path.
type WorldStore struct {
	dir       string
	maxWorlds int
	maxBytes  int
	logger    func(format string, args ...any)
	stopCh    chan struct{}
	stopped   bool
}

// worldStoreLogger is the package-level sink for store diagnostics (wired
// to the server logger at InitWorldStore; nil keeps the store silent in
// tests).
var worldStoreLogger func(format string, args ...any)

// InitWorldStore enables world persistence in dir (created 0700) and starts
// the periodic saver. Pass "" to disable. Call FlushWorlds on shutdown and
// CloseWorldStore to stop the saver (tests).
func InitWorldStore(dir string) error {
	worlds.mu.Lock()
	defer worlds.mu.Unlock()
	if dir == "" {
		worlds.store = nil
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create world store dir: %w", err)
	}
	if worlds.store != nil && worlds.store.dir == dir {
		return nil // already initialized for this dir
	}
	if worlds.store != nil {
		close(worlds.store.stopCh) // re-init: stop the old saver
	}
	worlds.store = &WorldStore{
		dir:       dir,
		maxWorlds: defaultMaxPersistedWorlds,
		maxBytes:  defaultMaxPersistBytes,
		logger:    worldStoreLogger,
		stopCh:    make(chan struct{}),
	}
	go worlds.store.runSaver()
	return nil
}

// CloseWorldStore stops the periodic saver (does not flush; tests flush
// explicitly).
func CloseWorldStore() {
	worlds.mu.Lock()
	defer worlds.mu.Unlock()
	if worlds.store != nil && !worlds.store.stopped {
		worlds.store.stopped = true
		close(worlds.store.stopCh)
	}
	worlds.store = nil
}

// FlushWorlds synchronously saves every dirty world (graceful shutdown and
// tests).
func FlushWorlds() {
	worlds.mu.Lock()
	store := worlds.store
	entries := make([]*worldEntry, 0, len(worlds.entries))
	for _, e := range worlds.entries {
		entries = append(entries, e)
	}
	worlds.mu.Unlock()
	if store == nil {
		return
	}
	for _, e := range entries {
		if e.cluster.needsSave() {
			store.saveWorld(e.cluster, time.Now().UTC())
		}
	}
}

// runSaver periodically persists dirty worlds so a hard crash (OOM-kill of
// the whole host, power loss) loses at most one save interval of attacker
// work — not the whole world.
func (s *WorldStore) runSaver() {
	ticker := time.NewTicker(worldSaveInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			worlds.mu.Lock()
			store := worlds.store
			entries := make([]*worldEntry, 0, len(worlds.entries))
			for _, e := range worlds.entries {
				entries = append(entries, e)
			}
			worlds.mu.Unlock()
			if store == nil {
				return
			}
			now := time.Now().UTC()
			for _, e := range entries {
				if e.cluster.needsSave() {
					store.saveWorld(e.cluster, now)
				}
			}
		}
	}
}

// worldFileFor maps a world key to its store filename (hex of the key's
// SHA-256 — no attacker-controlled bytes ever reach a path component).
func worldFileFor(key string) string {
	sum := sha256.Sum256([]byte(key))
	return "world-" + hex.EncodeToString(sum[:8]) + ".json"
}

// loadWorld returns the persisted snapshot for key, or nil when absent or
// corrupt (a corrupt world reloads as a fresh world — never a crash; the
// RUN-014 jail discipline).
func (s *WorldStore) loadWorld(key string) *worldSnapshot {
	data, err := os.ReadFile(filepath.Join(s.dir, worldFileFor(key)))
	if err != nil {
		return nil
	}
	var snap worldSnapshot
	if err := json.Unmarshal(data, &snap); err != nil || snap.Version != worldSnapshotVersion {
		if s.logger != nil {
			s.logger("[world-store] corrupt snapshot for %s — reloading fresh world: %v", key, err)
		}
		return nil
	}
	return &snap
}

// saveWorld snapshots one world's attacker delta and writes it atomically
// (tmp file + rename). Holds the cluster command lock only for the
// in-memory walk; the file write happens off-lock.
func (s *WorldStore) saveWorld(c *Cluster, now time.Time) {
	c.LockCommands()
	snap := c.snapshotWorldLocked(now, int64(s.maxBytes))
	snap.Key = c.worldKey
	// Snapshot taken — the in-memory dirty flags clear until the next write.
	c.dirtySlurm = false
	c.dirtyKnown = false
	for _, ip := range c.order {
		if hs, ok := c.hosts[ip]; ok && hs.VFS != nil {
			hs.VFS.Dirty = false
		}
	}
	c.UnlockCommands()

	if !snap.hasAttackerState() {
		return // pristine world — nothing to persist
	}
	if err := s.writeSnapshot(snap.Key, &snap); err != nil {
		if s.logger != nil {
			s.logger("[world-store] save %s failed: %v", snap.Key, err)
		}
		return
	}
	s.evictOverCap()
}

// writeSnapshot marshals and atomically writes one snapshot.
func (s *WorldStore) writeSnapshot(key string, snap *worldSnapshot) error {
	data, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	if len(data) > s.maxBytes*2 {
		return fmt.Errorf("snapshot for %s exceeds hard cap (%d bytes)", key, len(data))
	}
	final := filepath.Join(s.dir, worldFileFor(key))
	tmp := final + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, final)
}

// evictOverCap bounds the store: past maxWorlds snapshot files, the
// least-recently-saved (file mtime) are deleted.
func (s *WorldStore) evictOverCap() {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return
	}
	type worldFile struct {
		path  string
		mtime time.Time
	}
	var files []worldFile
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "world-") || !strings.HasSuffix(name, ".json") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		files = append(files, worldFile{path: filepath.Join(s.dir, name), mtime: info.ModTime()})
	}
	if len(files) <= s.maxWorlds {
		return
	}
	sort.Slice(files, func(i, j int) bool { return files[i].mtime.Before(files[j].mtime) })
	for _, f := range files[:len(files)-s.maxWorlds] {
		_ = os.Remove(f.path)
	}
}

// hasAttackerState reports whether anything in the snapshot is worth
// persisting (fresh worlds skip the disk entirely).
func (s *worldSnapshot) hasAttackerState() bool {
	for _, h := range s.Hosts {
		if len(h.Files) > 0 || len(h.Attrs) > 0 || len(h.Removed) > 0 {
			return true
		}
	}
	if len(s.SlurmJobs) > 0 {
		return true
	}
	// Hop history alone (known hosts beyond the planted entry pair) also
	// counts — the "Permanently added" warning must not replay twice.
	return len(s.KnownHosts) > 2
}
