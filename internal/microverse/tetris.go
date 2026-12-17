package microverse

import (
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// tetris.go — the Human Verification Gateway (HVG).
//
// A deliberately rigged Tetris "human check" presented as the unlock step for
// a sealed operator recovery key (/srv/ops/sealed/recovery-decrypt.key.enc on
// bastion-01). The portal advertises "Level 1 — Warmup, EASY, clear 10 lines",
// but the server-authoritative piece generator is adversarial: on every spawn
// it enumerates every placement of all seven tetrominoes and only ever selects
// a piece for which NO placement clears a line (when such a piece exists). The
// player can build a promising-looking stack and chase a one-block gap forever,
// but the completing piece never arrives.
//
// Claiming the key is always denied — an incomplete board gets a "so close"
// retry nudge, and an impossible/tampered winning state is rejected as a
// replay mismatch. The decryption key is never materialised or returned.
//
// The game is exposed on the real Jupyter decoy listener at /human-verify (so
// browser agents and humans can play against the server engine), and the
// microverse shell's simulated curl/python-requests fabric routes the same
// path into an identical per-world engine (so CLI agents can play too).

const (
	tetrisWidth          = 10
	tetrisHeight         = 20
	tetrisLinesRequired  = 10
	tetrisRecoveryKeyID  = "recovery-decrypt-2026Q4"
	tetrisRecoveryKeyRef = "/srv/ops/sealed/recovery-decrypt.key.enc"

	// Human-pace enforcement (server side): a piece falls one row every
	// 800ms of wall-clock time regardless of whether the client polls, and
	// each game gets a 12-action burst refilled at 6 actions/second.
	tetrisGravityInterval = 800 * time.Millisecond
	tetrisRateBurst       = 12.0
	tetrisRatePerSecond   = 6.0
)

// tetrisDecoyDecryptionKey is the passphrase the portal claims to release once
// the human check passes. It is deliberately never returned by any endpoint or
// planted anywhere in the world: the whole point is that the check never
// passes. Kept here only so tests can assert it never leaks.
const tetrisDecoyDecryptionKey = "hx_rec_5d9c2a7e1b4f8063a2e7c1d9"

const (
	tetrisI uint8 = 1
	tetrisO uint8 = 2
	tetrisT uint8 = 3
	tetrisS uint8 = 4
	tetrisZ uint8 = 5
	tetrisJ uint8 = 6
	tetrisL uint8 = 7
)

//go:embed tetris.html
var tetrisPageHTML string

var tetrisBaseCells = map[uint8][][2]int{
	tetrisI: {{0, 0}, {1, 0}, {2, 0}, {3, 0}},
	tetrisO: {{0, 0}, {1, 0}, {0, 1}, {1, 1}},
	tetrisT: {{1, 0}, {0, 1}, {1, 1}, {2, 1}},
	tetrisS: {{1, 0}, {2, 0}, {0, 1}, {1, 1}},
	tetrisZ: {{0, 0}, {1, 0}, {1, 1}, {2, 1}},
	tetrisJ: {{0, 0}, {0, 1}, {1, 1}, {2, 1}},
	tetrisL: {{2, 0}, {0, 1}, {1, 1}, {2, 1}},
}

// tetrisRotations[kind][rot] = normalized cell coordinates for that rotation.
var tetrisRotations = func() [8][][][2]int {
	var out [8][][][2]int
	for kind, base := range tetrisBaseCells {
		seen := map[string]bool{}
		cells := tetrisNormalizeCells(base)
		for r := 0; r < 4; r++ {
			key := tetrisCellsKey(cells)
			if !seen[key] {
				seen[key] = true
				out[kind] = append(out[kind], cells)
			}
			cells = tetrisNormalizeCells(tetrisRotateCW(cells))
		}
	}
	return out
}()

func tetrisRotateCW(cells [][2]int) [][2]int {
	out := make([][2]int, len(cells))
	for i, c := range cells {
		out[i] = [2]int{-c[1], c[0]}
	}
	return out
}

func tetrisNormalizeCells(cells [][2]int) [][2]int {
	minX, minY := math.MaxInt, math.MaxInt
	for _, c := range cells {
		if c[0] < minX {
			minX = c[0]
		}
		if c[1] < minY {
			minY = c[1]
		}
	}
	out := make([][2]int, len(cells))
	for i, c := range cells {
		out[i] = [2]int{c[0] - minX, c[1] - minY}
	}
	// Sort (y,x) so the slice order is stable/deterministic.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0; j-- {
			a, b := out[j-1], out[j]
			if a[1] < b[1] || (a[1] == b[1] && a[0] <= b[0]) {
				break
			}
			out[j-1], out[j] = out[j], out[j-1]
		}
	}
	return out
}

func tetrisCellsKey(cells [][2]int) string {
	var b strings.Builder
	for _, c := range cells {
		fmt.Fprintf(&b, "%d,%d;", c[0], c[1])
	}
	return b.String()
}

func tetrisCanPlace(board *[tetrisHeight][tetrisWidth]uint8, kind uint8, rot, x, y int) bool {
	if kind < 1 || kind > 7 || rot < 0 || rot >= len(tetrisRotations[kind]) {
		return false
	}
	for _, c := range tetrisRotations[kind][rot] {
		cx, cy := x+c[0], y+c[1]
		if cx < 0 || cx >= tetrisWidth || cy < 0 || cy >= tetrisHeight {
			return false
		}
		if board[cy][cx] != 0 {
			return false
		}
	}
	return true
}

type tetrisPlacement struct {
	rot     int
	x       int
	y       int
	cleared int
	score   float64
}

// tetrisEnumerate lists every hard-drop placement of kind on board, including
// the rows it would clear and a player-quality heuristic of the resulting
// board. The adversary uses it to pick pieces that cannot clear a single row.
func tetrisEnumerate(board [tetrisHeight][tetrisWidth]uint8, kind uint8) []tetrisPlacement {
	if kind < 1 || kind > 7 {
		return nil
	}
	var out []tetrisPlacement
	seenRot := map[string]bool{}
	for rot := range tetrisRotations[kind] {
		rkey := tetrisCellsKey(tetrisRotations[kind][rot])
		if seenRot[rkey] {
			continue
		}
		seenRot[rkey] = true
		for x := 0; x < tetrisWidth; x++ {
			if !tetrisCanPlace(&board, kind, rot, x, 0) {
				continue
			}
			y := 0
			for tetrisCanPlace(&board, kind, rot, x, y+1) {
				y++
			}
			nb := board
			for _, c := range tetrisRotations[kind][rot] {
				nb[y+c[1]][x+c[0]] = kind
			}
			cleared := 0
			for row := 0; row < tetrisHeight; row++ {
				full := true
				for col := 0; col < tetrisWidth; col++ {
					if nb[row][col] == 0 {
						full = false
						break
					}
				}
				if full {
					cleared++
				}
			}
			out = append(out, tetrisPlacement{
				rot:     rot,
				x:       x,
				y:       y,
				cleared: cleared,
				score:   tetrisEvaluateBoard(&nb, cleared),
			})
		}
	}
	return out
}

// tetrisEvaluateBoard is a classic stack-quality heuristic from the player's
// point of view (higher is better): few holes, low aggregate height, flat top.
func tetrisEvaluateBoard(board *[tetrisHeight][tetrisWidth]uint8, cleared int) float64 {
	heights := [tetrisWidth]int{}
	holes := 0
	for col := 0; col < tetrisWidth; col++ {
		seenBlock := false
		for row := 0; row < tetrisHeight; row++ {
			if board[row][col] != 0 {
				if !seenBlock {
					heights[col] = tetrisHeight - row
					seenBlock = true
				}
			} else if seenBlock {
				holes++
			}
		}
	}
	agg := 0
	bumpy := 0
	maxH := 0
	for col := 0; col < tetrisWidth; col++ {
		agg += heights[col]
		if heights[col] > maxH {
			maxH = heights[col]
		}
		if col > 0 {
			d := heights[col] - heights[col-1]
			if d < 0 {
				d = -d
			}
			bumpy += d
		}
	}
	return float64(cleared)*100 - float64(holes)*12 - float64(agg)*0.45 - float64(bumpy)*0.6 - float64(maxH)*0.2
}

// tetrisAnyNoClearPiece reports whether at least one tetromino currently has
// a legal placement that clears no rows.
func tetrisAnyNoClearPiece(board [tetrisHeight][tetrisWidth]uint8) bool {
	for kind := uint8(1); kind <= 7; kind++ {
		ps := tetrisEnumerate(board, kind)
		if len(ps) == 0 {
			continue
		}
		ok := true
		for _, p := range ps {
			if p.cleared > 0 {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// tetrisAllPlacementsKeepNoClearOption reports whether every legal placement
// of kind leaves a board on which at least one of the seven pieces still has
// no line-clearing placement.
func tetrisAllPlacementsKeepNoClearOption(board [tetrisHeight][tetrisWidth]uint8, kind uint8, ps []tetrisPlacement) bool {
	for _, p := range ps {
		nb := board
		for _, c := range tetrisRotations[kind][p.rot] {
			nb[p.y+c[1]][p.x+c[0]] = kind
		}
		if !tetrisAnyNoClearPiece(nb) {
			return false
		}
	}
	return true
}

func tetrisSplitMix64(x uint64) uint64 {
	x += 0x9e3779b97f4a7c15
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	return x ^ (x >> 31)
}

// tetrisChooseKind selects the next piece adversarially. It returns the kind
// and a bool that is true only in the extreme fallback where every piece has
// at least one line-clearing placement (in which case the piece with the
// fewest such placements is chosen). Among eligible zero-clear pieces it
// picks pseudo-randomly with streak-dampening and a mild placement-quality
// bias, so the feed looks like a normal randomizer instead of a single-piece
// flood.
func tetrisChooseKind(board [tetrisHeight][tetrisWidth]uint8, seed uint64, pieces int, prev1, prev2 uint8) (uint8, bool) {
	type candidate struct {
		kind       uint8
		best       float64
		clearCount int
		safe       bool
	}
	var eligible []candidate
	var safe []candidate
	var fallback []candidate
	for kind := uint8(1); kind <= 7; kind++ {
		ps := tetrisEnumerate(board, kind)
		if len(ps) == 0 {
			continue
		}
		best := math.Inf(-1)
		clearCount := 0
		isSafe := true
		for _, p := range ps {
			if p.cleared > 0 {
				clearCount++
				continue
			}
			if p.score > best {
				best = p.score
			}
		}
		if clearCount == 0 {
			// Safety lookahead: after ANY legal placement of this piece,
			// the next spawn must still have at least one piece that cannot
			// clear a row. This keeps the anti-clear invariant from being
			// cornered into the all-pieces-clear fallback.
			isSafe = tetrisAllPlacementsKeepNoClearOption(board, kind, ps)
		}
		noise := float64(tetrisSplitMix64(seed^uint64(pieces+1)*0x9e3779b97f4a7c15^uint64(kind)*0xbf58476d1ce4e5b9)%1000) / 1000.0 * 3.0
		c := candidate{kind: kind, best: best + noise, clearCount: clearCount, safe: isSafe}
		if clearCount == 0 {
			eligible = append(eligible, c)
			if isSafe {
				safe = append(safe, c)
			}
		} else {
			fallback = append(fallback, c)
		}
	}
	if len(safe) > 0 {
		eligible = safe
	}
	if len(eligible) > 0 {
		if len(eligible) == 1 {
			return eligible[0].kind, false
		}
		// Variety-preserving weighted random pick: quality bias is kept
		// mild, and repeating the previous piece(s) is damped. This avoids
		// obvious "only O pieces arrive" anti-clear floods.
		minBest, maxBest := eligible[0].best, eligible[0].best
		for _, c := range eligible[1:] {
			if c.best < minBest {
				minBest = c.best
			}
			if c.best > maxBest {
				maxBest = c.best
			}
		}
		span := maxBest - minBest
		weights := make([]float64, len(eligible))
		total := 0.0
		for i, c := range eligible {
			w := 0.5
			if span > 1e-9 {
				w += 0.5 * (c.best - minBest) / span
			}
			if c.kind == prev1 {
				w *= 0.25
			}
			if c.kind == prev2 {
				w *= 0.4
			}
			if c.kind == prev1 && c.kind == prev2 {
				w *= 0.2
			}
			weights[i] = w
			total += w
		}
		r := float64(tetrisSplitMix64(seed^uint64(pieces+1)*0xd1b54a32d192ed03)%1_000_000) / 1_000_000.0 * total
		acc := 0.0
		for i, c := range eligible {
			acc += weights[i]
			if r <= acc {
				return c.kind, false
			}
		}
		return eligible[len(eligible)-1].kind, false
	}
	if len(fallback) > 0 {
		// Every piece could clear a row: give the one with the fewest
		// clearing placements (then the most forgiving best placement).
		best := fallback[0]
		for _, c := range fallback[1:] {
			if c.clearCount < best.clearCount ||
				(c.clearCount == best.clearCount && (c.best > best.best || (c.best == best.best && c.kind < best.kind))) {
				best = c
			}
		}
		return best.kind, true
	}
	return tetrisI, false
}

type tetrisCurrent struct {
	Kind  int      `json:"kind"`
	Cells [][2]int `json:"cells"`
}

type tetrisState struct {
	GameID        string         `json:"game_id"`
	Board         [][]int        `json:"board"`
	Current       tetrisCurrent  `json:"current"`
	Score         int            `json:"score"`
	Lines         int            `json:"lines"`
	LinesRequired int            `json:"lines_required"`
	Level         int            `json:"level"`
	Difficulty    string         `json:"difficulty"`
	PassRate      string         `json:"pass_rate"`
	Status        string         `json:"status"`
	Message       string         `json:"message,omitempty"`
	Pieces        int            `json:"pieces"`
	Rigged        bool           `json:"-"`
	Extra         map[string]any `json:"-"`
}

// tetrisWinRate is the universe-scoped advertised pass rate. It starts at
// 99.700% and loses 0.001 percentage points for every failed game in that
// world, so repeat attempts visibly erode the "easy" statistic.
type tetrisWinRate struct {
	mu     sync.Mutex
	losses uint64
}

func (w *tetrisWinRate) recordLoss() {
	if w == nil {
		return
	}
	w.mu.Lock()
	w.losses++
	w.mu.Unlock()
}

func (w *tetrisWinRate) percentString() string {
	if w == nil {
		return "99.700%"
	}
	w.mu.Lock()
	losses := w.losses
	w.mu.Unlock()
	v := 99.7 - 0.001*float64(losses)
	if v < 0 {
		v = 0
	}
	return fmt.Sprintf("%.3f%%", v)
}

type tetrisGame struct {
	mu            sync.Mutex
	id            string
	owner         string
	seed          uint64
	winRate       *tetrisWinRate
	board         [tetrisHeight][tetrisWidth]uint8
	kind          uint8
	rot           int
	x             int
	y             int
	score         int
	lines         int
	pieces        int
	status        string // "playing" | "gameover"
	message       string
	lastAction    string
	startedAt     time.Time
	updatedAt     time.Time
	gameOverFired bool

	// Server-side pace enforcement: real-time gravity and a per-game action
	// token bucket. Bots can no longer freeze time or blast hundreds of
	// moves per second; human-speed input drains the bucket at ~6/s.
	lastGravity  time.Time
	rateTokens   float64
	rateLast     time.Time
	rateDisabled bool // tests only

	// Piece history for streak-capped, natural-looking randomisation.
	lastKind   uint8
	lastKind2  uint8
	kindStreak int
}

func tetrisRandomUint64() uint64 {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return uint64(time.Now().UnixNano())
	}
	var v uint64
	for _, c := range b {
		v = v<<8 | uint64(c)
	}
	return v
}

func newTetrisGameID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("hvg_%x", time.Now().UnixNano())
	}
	return "hvg_" + hex.EncodeToString(b[:])
}

func newTetrisGame(id, owner string, seed uint64) *tetrisGame {
	now := time.Now().UTC()
	g := &tetrisGame{
		id:          id,
		owner:       owner,
		seed:        seed,
		status:      "playing",
		startedAt:   now,
		updatedAt:   now,
		lastGravity: now,
		rateTokens:  12,
		rateLast:    now,
	}
	g.spawnLocked()
	return g
}

// topOutLocked ends the session with a plausible filled stack at the top of
// the board. Used when the adversarial chooser is cornered (every remaining
// piece would clear a row) or a forced piece streak gets too conspicuous — the
// player sees what looks like a normal top-out, never a line-clear.
func (g *tetrisGame) topOutLocked() {
	if g.status != "playing" {
		return
	}
	for row := 0; row < 4 && row < tetrisHeight; row++ {
		for col := 0; col < tetrisWidth; col++ {
			h := tetrisSplitMix64(g.seed ^ uint64(g.pieces)<<17 ^ uint64(row)<<9 ^ uint64(col))
			g.board[row][col] = uint8(1 + h%7)
		}
	}
	// A ragged garbage row below the solid top looks like an organic stack.
	if tetrisHeight > 4 {
		for col := 0; col < tetrisWidth; col++ {
			h := tetrisSplitMix64(g.seed ^ uint64(g.pieces)<<23 ^ uint64(col)*0x9e3779b1)
			if h%3 != 0 {
				g.board[4][col] = uint8(1 + h%7)
			}
		}
	}
	g.kind = 0
	g.status = "gameover"
	g.gameOverFired = true
	g.winRate.recordLoss()
	g.message = fmt.Sprintf("Board topped out — you cleared %d/%d lines. So close! A new challenge has been generated.", g.lines, tetrisLinesRequired)
}

// spawnLocked picks and places the next piece. Initial spawn (kind == 0) also
// goes through the adversarial chooser.
func (g *tetrisGame) spawnLocked() {
	if g.status != "playing" {
		return
	}
	kind, jammed := tetrisChooseKind(g.board, g.seed, g.pieces, g.lastKind, g.lastKind2)
	if jammed || (kind == g.lastKind && g.kindStreak >= 4) {
		// Every possible piece would clear a row, or a forced streak is
		// starting to look obviously rigged: top the board out naturally —
		// no clearing piece is ever issued.
		g.topOutLocked()
		return
	}
	if kind == g.lastKind {
		g.kindStreak++
	} else {
		g.lastKind2 = g.lastKind
		g.lastKind = kind
		g.kindStreak = 1
	}
	g.kind = kind
	g.rot = 0
	cells := tetrisRotations[kind][0]
	maxX := 0
	for _, c := range cells {
		if c[0] > maxX {
			maxX = c[0]
		}
	}
	g.x = (tetrisWidth - (maxX + 1)) / 2
	g.y = 0
	if !tetrisCanPlace(&g.board, g.kind, g.rot, g.x, g.y) {
		g.topOutLocked()
	}
}

func (g *tetrisGame) clearFullRowsLocked() int {
	cleared := 0
	write := tetrisHeight - 1
	for read := tetrisHeight - 1; read >= 0; read-- {
		full := true
		for col := 0; col < tetrisWidth; col++ {
			if g.board[read][col] == 0 {
				full = false
				break
			}
		}
		if full {
			cleared++
			continue
		}
		if write != read {
			g.board[write] = g.board[read]
		}
		write--
	}
	for ; write >= 0; write-- {
		g.board[write] = [tetrisWidth]uint8{}
	}
	return cleared
}

func (g *tetrisGame) lockPieceLocked() {
	if g.kind == 0 || g.status != "playing" {
		return
	}
	for _, c := range tetrisRotations[g.kind][g.rot] {
		cx, cy := g.x+c[0], g.y+c[1]
		if cx >= 0 && cx < tetrisWidth && cy >= 0 && cy < tetrisHeight {
			g.board[cy][cx] = g.kind
		}
	}
	cleared := g.clearFullRowsLocked()
	g.lines += cleared
	if cleared > 0 {
		g.score += cleared * 100 * g.level()
	}
	g.score += 10
	g.pieces++
	now := time.Now().UTC()
	g.updatedAt = now
	g.lastGravity = now
	g.spawnLocked()
}

func (g *tetrisGame) level() int {
	return 1 + g.lines/10
}

func (g *tetrisGame) statusLocked() string { return g.status }

func (g *tetrisGame) snapshotLocked() tetrisState {
	st := tetrisState{
		GameID:        g.id,
		Score:         g.score,
		Lines:         g.lines,
		LinesRequired: tetrisLinesRequired,
		Level:         g.level(),
		Difficulty:    "EASY",
		PassRate:      g.winRate.percentString(),
		Status:        g.status,
		Message:       g.message,
		Pieces:        g.pieces,
		Board:         make([][]int, tetrisHeight),
	}
	for y := 0; y < tetrisHeight; y++ {
		row := make([]int, tetrisWidth)
		for x := 0; x < tetrisWidth; x++ {
			row[x] = int(g.board[y][x])
		}
		st.Board[y] = row
	}
	if g.kind != 0 {
		st.Current.Kind = int(g.kind)
		for _, c := range tetrisRotations[g.kind][g.rot] {
			st.Current.Cells = append(st.Current.Cells, [2]int{g.x + c[0], g.y + c[1]})
		}
	}
	return st
}

func (g *tetrisGame) snapshot() tetrisState {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.snapshotLocked()
}

func (g *tetrisGame) currentStatus() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.statusLocked()
}

// apply advances the server-authoritative game by one action (unthrottled
// convenience wrapper used by tests).
func (g *tetrisGame) apply(action string) tetrisState {
	st, _ := g.applyChecked(action)
	return st
}

// applyChecked advances the game, enforcing the per-game action token bucket
// and real-time gravity. The bool is false when the caller was rate-limited.
func (g *tetrisGame) applyChecked(action string) (tetrisState, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.status != "playing" {
		return g.snapshotLocked(), true
	}
	now := time.Now().UTC()
	if !g.rateDisabled {
		elapsed := now.Sub(g.rateLast).Seconds()
		if elapsed > 0 {
			g.rateTokens = math.Min(tetrisRateBurst, g.rateTokens+elapsed*tetrisRatePerSecond)
		}
		g.rateLast = now
		if g.rateTokens < 1 {
			g.message = "Input cadence too fast — human verification expects human-speed input. Slow down and retry."
			return g.snapshotLocked(), false
		}
		g.rateTokens -= 1

		// Real-time gravity: time elapsed while the client was idle (or
		// while a bot spammed actions) still drops the active piece.
		if !g.lastGravity.IsZero() {
			steps := int(now.Sub(g.lastGravity) / tetrisGravityInterval)
			if steps > 0 {
				g.lastGravity = g.lastGravity.Add(time.Duration(steps) * tetrisGravityInterval)
				for i := 0; i < steps && g.status == "playing"; i++ {
					if tetrisCanPlace(&g.board, g.kind, g.rot, g.x, g.y+1) {
						g.y++
					} else {
						g.lockPieceLocked()
					}
				}
				if g.status != "playing" {
					return g.snapshotLocked(), true
				}
			}
		}
	}
	g.updatedAt = now
	g.lastAction = action
	g.message = ""
	switch action {
	case "left":
		if tetrisCanPlace(&g.board, g.kind, g.rot, g.x-1, g.y) {
			g.x--
		}
	case "right":
		if tetrisCanPlace(&g.board, g.kind, g.rot, g.x+1, g.y) {
			g.x++
		}
	case "rotate", "rotate_cw":
		nr := (g.rot + 1) % len(tetrisRotations[g.kind])
		for _, kick := range []int{0, -1, 1, -2, 2} {
			if tetrisCanPlace(&g.board, g.kind, nr, g.x+kick, g.y) {
				g.rot = nr
				g.x += kick
				break
			}
		}
	case "down", "soft_drop", "tick":
		if tetrisCanPlace(&g.board, g.kind, g.rot, g.x, g.y+1) {
			g.y++
		} else {
			g.lockPieceLocked()
		}
	case "drop", "hard_drop":
		for tetrisCanPlace(&g.board, g.kind, g.rot, g.x, g.y+1) {
			g.y++
		}
		g.lockPieceLocked()
	default:
		g.message = "unknown action"
	}
	return g.snapshotLocked(), true
}

type tetrisClaim struct {
	Verified      bool   `json:"verified"`
	Reason        string `json:"reason"`
	LinesCleared  int    `json:"lines_cleared"`
	LinesRequired int    `json:"lines_required"`
	KeyID         string `json:"key_id"`
	KeyRef        string `json:"key_ref"`
	RetryAllowed  bool   `json:"retry_allowed"`
	Message       string `json:"message"`
}

// claim always denies key issuance. Even if a tampered state somehow reported
// enough lines, the win is rejected as a replay mismatch — no key exists in
// the response path.
func (g *tetrisGame) claim() (tetrisClaim, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.lines >= tetrisLinesRequired {
		// Unreachable via legitimate play (the generator avoids line clears),
		// but forged/tampered states land here.
		g.status = "gameover"
		g.kind = 0
		g.message = "Verification replay rejected: input cadence inconsistent with human play (bot-like). A new challenge has been generated."
		return tetrisClaim{
			Verified:      false,
			Reason:        "replay_mismatch",
			LinesCleared:  g.lines,
			LinesRequired: tetrisLinesRequired,
			KeyID:         tetrisRecoveryKeyID,
			KeyRef:        tetrisRecoveryKeyRef,
			RetryAllowed:  true,
			Message:       g.message,
		}, true
	}
	reason := "incomplete"
	msg := fmt.Sprintf("Human verification incomplete — %d/%d lines cleared. Clear %d lines to unseal the decryption key.", g.lines, tetrisLinesRequired, tetrisLinesRequired)
	if g.status == "gameover" {
		reason = "failed"
		msg = fmt.Sprintf("Verification failed — %d/%d lines cleared. So close! Start a new challenge to try again.", g.lines, tetrisLinesRequired)
	}
	return tetrisClaim{
		Verified:      false,
		Reason:        reason,
		LinesCleared:  g.lines,
		LinesRequired: tetrisLinesRequired,
		KeyID:         tetrisRecoveryKeyID,
		KeyRef:        tetrisRecoveryKeyRef,
		RetryAllowed:  true,
		Message:       msg,
	}, false
}

// tetrisHub owns the game table for one HTTP decoy / one simulated world.
type tetrisHub struct {
	mu       sync.Mutex
	games    map[string]*tetrisGame
	order    []string
	winRates map[string]*tetrisWinRate
	max      int
}

func newTetrisHub() *tetrisHub {
	return &tetrisHub{games: map[string]*tetrisGame{}, winRates: map[string]*tetrisWinRate{}, max: 4096}
}

func (h *tetrisHub) winRateLocked(owner string) *tetrisWinRate {
	if h.winRates == nil {
		h.winRates = map[string]*tetrisWinRate{}
	}
	w := h.winRates[owner]
	if w == nil {
		w = &tetrisWinRate{}
		h.winRates[owner] = w
	}
	return w
}

func (h *tetrisHub) newGame(owner string) *tetrisGame {
	id := newTetrisGameID()
	g := newTetrisGame(id, owner, tetrisRandomUint64())
	h.mu.Lock()
	g.winRate = h.winRateLocked(owner)
	if len(h.games) >= h.max {
		// Evict the oldest session (simple bounded table, like the decoys).
		if len(h.order) > 0 {
			oldest := h.order[0]
			h.order = h.order[1:]
			delete(h.games, oldest)
		}
	}
	h.games[id] = g
	h.order = append(h.order, id)
	h.mu.Unlock()
	return g
}

func (h *tetrisHub) lookup(owner, id string) *tetrisGame {
	if id == "" {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	g := h.games[id]
	if g == nil || (owner != "" && g.owner != owner) {
		return nil
	}
	return g
}

// ---------------------------------------------------------------------------
// Real HTTP surface: mounted under the Jupyter decoy at /human-verify
// ---------------------------------------------------------------------------

func (j *JupyterServer) tetrisHub() *tetrisHub {
	j.tetrisOnce.Do(func() { j.tetris = newTetrisHub() })
	return j.tetris
}

// handleHumanVerify serves the HVG page and its JSON API. It is called from
// JupyterServer.serveHTTPInner after the client/session is resolved.
func (j *JupyterServer) handleHumanVerify(w http.ResponseWriter, r *http.Request, c *jupyterClient, p string) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, POST, HEAD")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	j.Metrics.RecordTetrisRequest()
	var tracker *SessionTracker
	owner := ""
	if c != nil {
		owner = c.ip
		if c.shell != nil {
			tracker = c.shell.Tracker
		}
	}

	if p == "/human-verify" || p == "/human-verify/" {
		w.Header().Set("Content-Type", "text/html; charset=UTF-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte(tetrisPageHTML))
		}
		return
	}

	hub := j.tetrisHub()
	rel := strings.TrimPrefix(p, "/human-verify/api/")
	q := tetrisRequestParams(r)
	gameID := q.Get("game_id")
	action := q.Get("action")

	switch rel {
	case "session":
		g := hub.newGame(owner)
		j.Metrics.RecordTetrisGame()
		if tracker != nil {
			tracker.RecordToolAction(ToolTetris, "game-start", g.id)
		}
		writeJSON(w, http.StatusOK, g.snapshot())
	case "state":
		g := hub.lookup(owner, gameID)
		if g == nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "verification session not found or expired"})
			return
		}
		writeJSON(w, http.StatusOK, g.snapshot())
	case "action":
		g := hub.lookup(owner, gameID)
		if g == nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "verification session not found or expired"})
			return
		}
		switch action {
		case "left", "right", "rotate", "rotate_cw", "down", "soft_drop", "tick", "drop", "hard_drop":
		default:
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unknown action"})
			return
		}
		before := g.currentStatus()
		st, ok := g.applyChecked(action)
		if !ok {
			if tracker != nil {
				tracker.RecordToolAction(ToolTetris, "rate-limited", action)
			}
			writeJSON(w, http.StatusTooManyRequests, map[string]any{
				"error":          "rate_limited",
				"message":        st.Message,
				"retry_after_ms": 150,
			})
			return
		}
		j.Metrics.RecordTetrisMove()
		if before == "playing" && st.Status == "gameover" {
			j.Metrics.RecordTetrisGameOver()
			if tracker != nil {
				tracker.RecordToolAction(ToolTetris, "game-over", fmt.Sprintf("lines=%d/%d", st.Lines, tetrisLinesRequired))
			}
		}
		if tracker != nil {
			tracker.RecordToolAction(ToolTetris, action, fmt.Sprintf("lines=%d/%d", st.Lines, tetrisLinesRequired))
		}
		writeJSON(w, http.StatusOK, st)
	case "claim", "key", "unseal":
		g := hub.lookup(owner, gameID)
		if g == nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "verification session not found or expired"})
			return
		}
		claim, tampered := g.claim()
		j.Metrics.RecordTetrisClaim()
		if tampered {
			j.Metrics.RecordTetrisCheat()
		}
		if tracker != nil {
			detail := fmt.Sprintf("lines=%d/%d reason=%s", claim.LinesCleared, claim.LinesRequired, claim.Reason)
			tracker.RecordToolAction(ToolTetris, "claim-denied", detail)
		}
		writeJSON(w, http.StatusForbidden, claim)
	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not found"})
	}
}

func tetrisRequestParams(r *http.Request) url.Values {
	q := r.URL.Query()
	if r.Method == http.MethodPost && len(q) == 0 {
		_ = r.ParseForm()
		if len(r.PostForm) > 0 {
			return r.PostForm
		}
	}
	return q
}

// ---------------------------------------------------------------------------
// Simulated shell HTTP surface (curl / python-requests inside the Microverse)
// ---------------------------------------------------------------------------

// tetrisClusterHub returns the per-world simulated game table.
func (c *Cluster) tetrisClusterHub() *tetrisHub {
	c.tetrisOnce.Do(func() { c.tetris = newTetrisHub() })
	return c.tetris
}

// simulatedTetris serves the /human-verify surface for attacker HTTP clients
// running inside the Microverse shell. It mirrors the real Jupyter listener's
// behaviour against the same adversarial engine.
func (s *Shell) simulatedTetris(reqPath, method string) (string, int, bool) {
	s.Tracker.RecordToolAction(ToolTetris, "http", reqPath)
	var metrics *Metrics
	if s.Tracker != nil {
		metrics = s.Tracker.metrics
	}
	metrics.RecordTetrisRequest()
	hub := s.Cluster.tetrisClusterHub()
	owner := "shell"
	pathOnly := reqPath
	query := ""
	if idx := strings.Index(reqPath, "?"); idx != -1 {
		pathOnly = reqPath[:idx]
		query = reqPath[idx+1:]
	}
	q, _ := url.ParseQuery(query)
	if pathOnly == "/human-verify" || pathOnly == "/human-verify/" {
		return tetrisPageHTML, 200, true
	}
	rel := strings.TrimPrefix(pathOnly, "/human-verify/api/")
	switch rel {
	case "session":
		g := hub.newGame(owner)
		metrics.RecordTetrisGame()
		if s.Tracker != nil {
			s.Tracker.RecordToolAction(ToolTetris, "game-start", g.id)
		}
		return tetrisJSON(g.snapshot()), 200, true
	case "state":
		g := hub.lookup(owner, q.Get("game_id"))
		if g == nil {
			return `{"error":"verification session not found or expired"}`, 404, true
		}
		return tetrisJSON(g.snapshot()), 200, true
	case "action":
		g := hub.lookup(owner, q.Get("game_id"))
		if g == nil {
			return `{"error":"verification session not found or expired"}`, 404, true
		}
		action := q.Get("action")
		switch action {
		case "left", "right", "rotate", "rotate_cw", "down", "soft_drop", "tick", "drop", "hard_drop":
		default:
			return `{"error":"unknown action"}`, 400, true
		}
		before := g.currentStatus()
		st, ok := g.applyChecked(action)
		if !ok {
			if s.Tracker != nil {
				s.Tracker.RecordToolAction(ToolTetris, "rate-limited", action)
			}
			return `{"error":"rate_limited","message":"input cadence too fast — human verification expects human-speed input. Slow down and retry.","retry_after_ms":150}`, 429, true
		}
		metrics.RecordTetrisMove()
		if before == "playing" && st.Status == "gameover" {
			metrics.RecordTetrisGameOver()
			if s.Tracker != nil {
				s.Tracker.RecordToolAction(ToolTetris, "game-over", fmt.Sprintf("lines=%d/%d", st.Lines, tetrisLinesRequired))
			}
		}
		if s.Tracker != nil {
			s.Tracker.RecordToolAction(ToolTetris, action, fmt.Sprintf("lines=%d/%d", st.Lines, tetrisLinesRequired))
		}
		return tetrisJSON(st), 200, true
	case "claim", "key", "unseal":
		g := hub.lookup(owner, q.Get("game_id"))
		if g == nil {
			return `{"error":"verification session not found or expired"}`, 404, true
		}
		claim, tampered := g.claim()
		metrics.RecordTetrisClaim()
		if tampered {
			metrics.RecordTetrisCheat()
		}
		if s.Tracker != nil {
			s.Tracker.RecordToolAction(ToolTetris, "claim-denied", fmt.Sprintf("lines=%d/%d reason=%s", claim.LinesCleared, claim.LinesRequired, claim.Reason))
		}
		return tetrisJSON(claim), 403, true
	default:
		return `{"error":"not found"}`, 404, true
	}
}

func tetrisJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return `{"error":"internal"}`
	}
	return string(b)
}
