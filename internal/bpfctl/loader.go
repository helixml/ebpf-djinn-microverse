package bpfctl

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

const (
	DefaultPinDir       = "/sys/fs/bpf/djinn"
	DefaultCyberdMapDir = "/sys/fs/bpf/cyberd/custom/djinn/maps"

	EvTripwireHit   uint32 = 1
	EvDjinnCaptured uint32 = 2
	EvNormalSSH     uint32 = 3

	ReasonTripwire uint32 = 1
	ReasonManual   uint32 = 2
	ReasonJupyter  uint32 = 3
	ReasonDocker   uint32 = 4
	ReasonAIAgent  uint32 = 5
)

type Config struct {
	SSHPort      uint16
	TripwirePort uint16
}

type Entry struct {
	CapturedNS uint64
	Reason     uint32
	Hits       uint32
}

type Event struct {
	TimestampNS uint64
	Kind        uint32
	SrcIP4      [4]byte
	SrcPort     uint16
	DstPort     uint16
	Reason      uint32
	Hits        uint32
}

func (e Event) SrcAddr() netip.Addr {
	return netip.AddrFrom4(e.SrcIP4)
}

func (e Event) KindString() string {
	switch e.Kind {
	case EvTripwireHit:
		return "TRIPWIRE_HIT"
	case EvDjinnCaptured:
		return "DJINN_CAPTURED"
	case EvNormalSSH:
		return "NORMAL_SSH_PASS"
	default:
		return fmt.Sprintf("EVENT_%d", e.Kind)
	}
}

func ReasonString(r uint32) string {
	if r == ReasonDocker {
		return "docker"
	}
	switch r {
	case 0:
		return "none"
	case ReasonTripwire:
		return "tripwire"
	case ReasonManual:
		return "manual"
	case ReasonJupyter:
		return "jupyter"
	case ReasonAIAgent:
		return "ai-agent-probe"
	default:
		return "unknown"
	}
}

type Portal struct {
	coll       *ebpf.Collection
	netnsLink  link.Link
	sockmap    *ebpf.Map
	trappedIPs *ebpf.Map
	configMap  *ebpf.Map
	eventsMap  *ebpf.Map
	reader     *ringbuf.Reader
	pinDir     string
	ownsBPF    bool
}

// LoadAndAttach loads the compiled djinn.bpf.o object, registers the hidden
// Microverse listener FD in djinn_sockmap, configures ports, pins the control
// map so CLI subcommands can trap/untrap IPs live, and attaches djinn_portal
// to the current network namespace via BPF_NETNS_SK_LOOKUP.
func LoadAndAttach(objPath string, listenerFD int, cfg Config, pinDir string) (*Portal, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock rlimit: %w", err)
	}

	spec, err := ebpf.LoadCollectionSpec(objPath)
	if err != nil {
		return nil, fmt.Errorf("load bpf ELF %s: %w", objPath, err)
	}

	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("create bpf collection: %w", err)
	}

	p := &Portal{
		coll:       coll,
		sockmap:    coll.Maps["djinn_sockmap"],
		trappedIPs: coll.Maps["djinn_trapped_ips"],
		configMap:  coll.Maps["djinn_config_map"],
		eventsMap:  coll.Maps["djinn_events"],
		pinDir:     pinDir,
		ownsBPF:    true,
	}

	if p.sockmap == nil || p.trappedIPs == nil || p.configMap == nil || p.eventsMap == nil {
		coll.Close()
		return nil, errors.New("bpf object missing required maps")
	}

	prog := coll.Programs["djinn_portal"]
	if prog == nil {
		coll.Close()
		return nil, errors.New("bpf object missing program djinn_portal")
	}

	// Put the hidden Microverse TCP listener FD into djinn_sockmap[0].
	var zero uint32
	val := uint64(listenerFD)
	if err := p.sockmap.Update(zero, val, ebpf.UpdateAny); err != nil {
		coll.Close()
		return nil, fmt.Errorf("insert listener fd %d into djinn_sockmap: %w", listenerFD, err)
	}

	// Write SSH & tripwire port configuration.
	if err := p.configMap.Update(zero, cfg, ebpf.UpdateAny); err != nil {
		coll.Close()
		return nil, fmt.Errorf("write djinn_config_map: %w", err)
	}

	// Best-effort pin of djinn_trapped_ips so `djinn trap/untrap/list` works live.
	if pinDir != "" {
		if err := os.MkdirAll(pinDir, 0o755); err == nil {
			pinPath := filepath.Join(pinDir, "trapped_ips")
			_ = os.Remove(pinPath)
			_ = p.trappedIPs.Pin(pinPath)
		}
	}

	// Attach sk_lookup program to the current network namespace.
	netns, err := os.Open("/proc/self/ns/net")
	if err != nil {
		p.Close()
		return nil, fmt.Errorf("open /proc/self/ns/net: %w", err)
	}
	defer netns.Close()

	l, err := link.AttachNetNs(int(netns.Fd()), prog)
	if err != nil {
		p.Close()
		return nil, fmt.Errorf("attach sk_lookup to netns: %w", err)
	}
	p.netnsLink = l

	rd, err := ringbuf.NewReader(p.eventsMap)
	if err != nil {
		p.Close()
		return nil, fmt.Errorf("open ringbuf reader: %w", err)
	}
	p.reader = rd

	return p, nil
}

// AttachPinned connects to BPF maps already loaded, attached, and pinned by an
// external orchestrator such as Helix Cyber (`cyberd`), which pins custom CO-RE
// module maps under /sys/fs/bpf/cyberd/custom/<shield_id>/maps/.
//
// In this mode Djinn does not load or attach djinn.bpf.o itself: it only
// registers the hidden Microverse listener FD into djinn_sockmap[0], optionally
// overrides djinn_config_map[0] when cfg is non-nil, and reads djinn_events.
// On Close(), it removes its listener socket from djinn_sockmap[0] and closes
// its map handles without deleting the orchestrator's bpffs pins.
func AttachPinned(mapDir string, listenerFD int, cfg *Config) (*Portal, error) {
	if mapDir == "" {
		return nil, errors.New("map directory is required")
	}

	sockmap, err := ebpf.LoadPinnedMap(filepath.Join(mapDir, "djinn_sockmap"), nil)
	if err != nil {
		return nil, fmt.Errorf("open pinned djinn_sockmap in %s: %w", mapDir, err)
	}
	trappedIPs, err := ebpf.LoadPinnedMap(filepath.Join(mapDir, "djinn_trapped_ips"), nil)
	if err != nil {
		_ = sockmap.Close()
		return nil, fmt.Errorf("open pinned djinn_trapped_ips in %s: %w", mapDir, err)
	}
	eventsMap, err := ebpf.LoadPinnedMap(filepath.Join(mapDir, "djinn_events"), nil)
	if err != nil {
		_ = sockmap.Close()
		_ = trappedIPs.Close()
		return nil, fmt.Errorf("open pinned djinn_events in %s: %w", mapDir, err)
	}

	var configMap *ebpf.Map
	if cfg != nil {
		configMap, err = ebpf.LoadPinnedMap(filepath.Join(mapDir, "djinn_config_map"), nil)
		if err != nil {
			_ = sockmap.Close()
			_ = trappedIPs.Close()
			_ = eventsMap.Close()
			return nil, fmt.Errorf("open pinned djinn_config_map in %s: %w", mapDir, err)
		}
	}

	p := &Portal{
		sockmap:    sockmap,
		trappedIPs: trappedIPs,
		configMap:  configMap,
		eventsMap:  eventsMap,
		pinDir:     mapDir,
		ownsBPF:    false,
	}

	var zero uint32
	val := uint64(listenerFD)
	if err := p.sockmap.Update(zero, val, ebpf.UpdateAny); err != nil {
		_ = p.Close()
		return nil, fmt.Errorf("insert listener fd %d into pinned djinn_sockmap: %w", listenerFD, err)
	}

	if cfg != nil && cfg.SSHPort != 0 {
		if err := p.configMap.Update(zero, *cfg, ebpf.UpdateAny); err != nil {
			_ = p.Close()
			return nil, fmt.Errorf("write pinned djinn_config_map: %w", err)
		}
	}

	rd, err := ringbuf.NewReader(p.eventsMap)
	if err != nil {
		_ = p.Close()
		return nil, fmt.Errorf("open pinned ringbuf reader: %w", err)
	}
	p.reader = rd

	return p, nil
}

func (p *Portal) TrapIP(ip netip.Addr) error {
	return trapIPInMap(p.trappedIPs, ip, ReasonManual, false)
}

// TrapIPWithReason inserts ip into djinn_trapped_ips if not already present,
// returning newlyTrapped=true when a fresh trap entry was written.
func (p *Portal) TrapIPWithReason(ip netip.Addr, reason uint32) (bool, error) {
	err := trapIPInMap(p.trappedIPs, ip, reason, true)
	if errors.Is(err, ebpf.ErrKeyExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func (p *Portal) UntrapIP(ip netip.Addr) error {
	return untrapIPInMap(p.trappedIPs, ip)
}

func (p *Portal) ReadEvent() (Event, error) {
	rec, err := p.reader.Read()
	if err != nil {
		return Event{}, err
	}
	var ev Event
	if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &ev); err != nil {
		return Event{}, fmt.Errorf("decode ringbuf event: %w", err)
	}
	return ev, nil
}

func (p *Portal) Close() error {
	var errs []error
	if p.reader != nil {
		errs = append(errs, p.reader.Close())
	}
	if p.ownsBPF {
		if p.netnsLink != nil {
			errs = append(errs, p.netnsLink.Close())
		}
		if p.pinDir != "" {
			_ = os.Remove(filepath.Join(p.pinDir, "trapped_ips"))
		}
		if p.coll != nil {
			p.coll.Close()
		}
		return errors.Join(errs...)
	}

	// External orchestrator mode (e.g. cyberd): unregister our listener socket
	// so sk_lookup cleanly falls through to real sshd, and close map handles
	// without deleting bpffs pins owned by cyberd.
	if p.sockmap != nil {
		var zero uint32
		_ = p.sockmap.Delete(zero)
		errs = append(errs, p.sockmap.Close())
	}
	if p.trappedIPs != nil {
		errs = append(errs, p.trappedIPs.Close())
	}
	if p.configMap != nil {
		errs = append(errs, p.configMap.Close())
	}
	if p.eventsMap != nil {
		errs = append(errs, p.eventsMap.Close())
	}
	return errors.Join(errs...)
}

func openPinnedTrappedMap(pinDir string) (*ebpf.Map, error) {
	// Prefer the raw BPF map name pinned by cyberd (`djinn_trapped_ips`), then
	// fall back to standalone `djinn run`'s legacy pin name (`trapped_ips`).
	primary := filepath.Join(pinDir, "djinn_trapped_ips")
	if m, err := ebpf.LoadPinnedMap(primary, nil); err == nil {
		return m, nil
	}
	fallback := filepath.Join(pinDir, "trapped_ips")
	m, err := ebpf.LoadPinnedMap(fallback, nil)
	if err != nil {
		return nil, fmt.Errorf("open pinned map (tried %s and %s): %w", primary, fallback, err)
	}
	return m, nil
}

func TrapPinnedIP(pinDir string, ip netip.Addr) error {
	m, err := openPinnedTrappedMap(pinDir)
	if err != nil {
		return err
	}
	defer m.Close()
	return trapIPInMap(m, ip, ReasonManual, false)
}

func UntrapPinnedIP(pinDir string, ip netip.Addr) error {
	m, err := openPinnedTrappedMap(pinDir)
	if err != nil {
		return err
	}
	defer m.Close()
	return untrapIPInMap(m, ip)
}

type TrappedRecord struct {
	IP    netip.Addr
	Entry Entry
}

func ListPinnedIPs(pinDir string) ([]TrappedRecord, error) {
	m, err := openPinnedTrappedMap(pinDir)
	if err != nil {
		return nil, err
	}
	defer m.Close()

	var out []TrappedRecord
	var key [4]byte
	var val Entry
	it := m.Iterate()
	for it.Next(&key, &val) {
		out = append(out, TrappedRecord{
			IP:    netip.AddrFrom4(key),
			Entry: val,
		})
	}
	if err := it.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func trapIPInMap(m *ebpf.Map, ip netip.Addr, reason uint32, noExist bool) error {
	ip = ip.Unmap()
	if !ip.Is4() {
		return fmt.Errorf("only IPv4 addresses are supported (got %s)", ip)
	}
	key := ip.As4()
	val := Entry{
		CapturedNS: 0,
		Reason:     reason,
		Hits:       0,
	}
	flags := ebpf.UpdateAny
	if noExist {
		flags = ebpf.UpdateNoExist
	}
	return m.Update(key, val, flags)
}

func untrapIPInMap(m *ebpf.Map, ip netip.Addr) error {
	if !ip.Is4() {
		return fmt.Errorf("only IPv4 addresses are supported (got %s)", ip)
	}
	key := ip.As4()
	err := m.Delete(key)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}
