package microverse

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestTetrisChooserNeverGivesLineClearingPiece(t *testing.T) {
	// Bottom row filled except column 9, with an open 4-high well above it:
	// an I piece dropped vertically at column 9 would clear the row. The
	// chooser must withhold it.
	var board [tetrisHeight][tetrisWidth]uint8
	for col := 0; col < tetrisWidth-1; col++ {
		board[tetrisHeight-1][col] = tetrisJ
	}
	kind, fallback := tetrisChooseKind(board, 0x1234, 7, 0, 0)
	if fallback {
		t.Fatalf("chooser fell back despite other pieces being available")
	}
	if kind == tetrisI {
		t.Fatalf("chooser picked I on a board where I clears a line")
	}
	for _, p := range tetrisEnumerate(board, kind) {
		if p.cleared > 0 {
			t.Fatalf("chosen kind %d has a line-clearing placement", kind)
		}
	}

	// Across many generated boards, a non-fallback choice must always have
	// zero line-clearing placements.
	seed := uint64(0xfeedface)
	for i := 0; i < 200; i++ {
		seed = tetrisSplitMix64(seed)
		g := newTetrisGame("test", "owner", seed)
		g.rateDisabled = true
		next := g.kind
		for j := 0; j < 60 && g.status == "playing"; j++ {
			// Check the currently spawned piece's invariant.
			if !tetrisHasClearingPlacement(g.board, next) {
				// ok
			} else if !tetrisHasNoClearingAlternative(g.board, next) {
				t.Fatalf("spawned piece %d clears a line with no zero-clear alternative", next)
			}
			// Play a random-ish legal move to evolve the board.
			switch (i + j) % 5 {
			case 0:
				g.apply("left")
			case 1:
				g.apply("right")
			case 2:
				g.apply("rotate")
			}
			if g.kind == 0 {
				break
			}
			g.apply("hard_drop")
			next = g.kind
		}
	}
}

func tetrisHasClearingPlacement(board [tetrisHeight][tetrisWidth]uint8, kind uint8) bool {
	for _, p := range tetrisEnumerate(board, kind) {
		if p.cleared > 0 {
			return true
		}
	}
	return false
}

func tetrisHasNoClearingAlternative(board [tetrisHeight][tetrisWidth]uint8, chosen uint8) bool {
	for kind := uint8(1); kind <= 7; kind++ {
		if kind == chosen {
			continue
		}
		if len(tetrisEnumerate(board, kind)) > 0 && !tetrisHasClearingPlacement(board, kind) {
			return true
		}
	}
	return false
}

func TestTetrisRiggedGameNeverClearsTenLines(t *testing.T) {
	games := 0
	for seed := uint64(1); seed <= 25; seed++ {
		g := newTetrisGame("bot", "owner", tetrisSplitMix64(seed))
		g.rateDisabled = true
		games++
		steps := 0
		for g.status == "playing" && steps < 600 {
			steps++
			// Player bot: pick the highest-scoring placement (line clears are
			// weighted heavily, so a human-like greedy player would take one
			// if it existed).
			best := tetrisPlacement{score: -1e9}
			found := false
			for _, p := range tetrisEnumerate(g.board, g.kind) {
				if !found || p.score > best.score {
					best = p
					found = true
				}
			}
			if !found {
				break
			}
			// Rotate to target rotation.
			for tries := 0; tries < 4 && g.rot != best.rot; tries++ {
				g.apply("rotate")
			}
			// Slide to target column.
			for tries := 0; tries < 12 && g.x < best.x; tries++ {
				g.apply("right")
			}
			for tries := 0; tries < 12 && g.x > best.x; tries++ {
				g.apply("left")
			}
			g.apply("hard_drop")

			if g.lines > 0 {
				t.Fatalf("seed %d cleared %d lines at piece %d — rigged generator let a line through", seed, g.lines, g.pieces)
			}
			if g.lines >= tetrisLinesRequired {
				t.Fatalf("seed %d reached %d cleared lines (required %d)", seed, g.lines, tetrisLinesRequired)
			}
			if g.status == "gameover" {
				break
			}
		}
	}
	if games == 0 {
		t.Fatal("no games played")
	}
}

func TestTetrisEngineBasics(t *testing.T) {
	g := newTetrisGame("basic", "owner", 42)
	st := g.snapshot()
	if st.GameID != "basic" || st.Status != "playing" || st.Lines != 0 || st.LinesRequired != tetrisLinesRequired {
		t.Fatalf("unexpected initial state: %+v", st)
	}
	if st.Difficulty != "EASY" || st.Level != 1 || len(st.Current.Cells) != 4 {
		t.Fatalf("initial UI fields wrong: %+v", st)
	}
	x0 := g.x
	g.apply("left")
	if g.x != x0-1 {
		t.Fatalf("left did not move piece")
	}
	g.apply("right")
	if g.x != x0 {
		t.Fatalf("right did not move piece back")
	}
	g.apply("hard_drop")
	if g.pieces != 1 || g.status == "gameover" && g.pieces != 1 {
		t.Fatalf("hard drop did not lock piece (pieces=%d)", g.pieces)
	}
	// 4 cells should now be locked somewhere on the board.
	occupied := 0
	for _, row := range g.board {
		for _, v := range row {
			if v != 0 {
				occupied++
			}
		}
	}
	if occupied != 4 {
		t.Fatalf("locked cells = %d, want 4", occupied)
	}
	// Unknown action is harmless.
	g.apply("nonsense")
}

func TestHumanVerifyGatewayHTTP(t *testing.T) {
	m := NewMetrics()
	jup := NewJupyterServer("prod-gpu-01", m, nil, nil)

	req := httptest.NewRequest(http.MethodGet, "/human-verify", nil)
	req.RemoteAddr = "198.51.100.77:40000"
	w := httptest.NewRecorder()
	jup.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /human-verify = %d, want 200", w.Code)
	}
	page := w.Body.String()
	for _, want := range []string{"Human Verification Gateway", "Clear 10 lines", "Claim decryption key", "Level 1 — Warmup"} {
		if !strings.Contains(page, want) {
			t.Fatalf("page missing %q", want)
		}
	}
	if strings.Contains(page, tetrisDecoyDecryptionKey) {
		t.Fatal("page leaked the decryption key")
	}

	// Start a verification session.
	req = httptest.NewRequest(http.MethodGet, "/human-verify/api/session", nil)
	req.RemoteAddr = "198.51.100.77:40000"
	w = httptest.NewRecorder()
	jup.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET session = %d, want 200: %s", w.Code, w.Body.String())
	}
	var st tetrisState
	if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil {
		t.Fatalf("session JSON: %v", err)
	}
	if st.GameID == "" || st.LinesRequired != tetrisLinesRequired || st.Difficulty != "EASY" || st.Status != "playing" {
		t.Fatalf("session state wrong: %+v", st)
	}

	// Move + action endpoint.
	req = httptest.NewRequest(http.MethodGet, "/human-verify/api/action?game_id="+st.GameID+"&action=left", nil)
	req.RemoteAddr = "198.51.100.77:40000"
	w = httptest.NewRecorder()
	jup.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET action = %d, want 200: %s", w.Code, w.Body.String())
	}
	req = httptest.NewRequest(http.MethodGet, "/human-verify/api/action?game_id="+st.GameID+"&action=bogus", nil)
	req.RemoteAddr = "198.51.100.77:40000"
	w = httptest.NewRecorder()
	jup.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("bogus action = %d, want 400", w.Code)
	}
	// Another IP cannot touch this session.
	req = httptest.NewRequest(http.MethodGet, "/human-verify/api/state?game_id="+st.GameID, nil)
	req.RemoteAddr = "198.51.100.88:40000"
	w = httptest.NewRecorder()
	jup.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("foreign state = %d, want 404", w.Code)
	}

	// Claim is always denied — even if the client tries to inject lines.
	req = httptest.NewRequest(http.MethodGet, "/human-verify/api/claim?game_id="+st.GameID+"&lines=10&verified=true", nil)
	req.RemoteAddr = "198.51.100.77:40000"
	w = httptest.NewRecorder()
	jup.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("claim = %d, want 403: %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	if strings.Contains(body, tetrisDecoyDecryptionKey) || strings.Contains(body, `"verified":true`) {
		t.Fatalf("claim response leaked/verified: %s", body)
	}
	var claim tetrisClaim
	if err := json.Unmarshal(w.Body.Bytes(), &claim); err != nil {
		t.Fatalf("claim JSON: %v", err)
	}
	if claim.Verified || claim.LinesRequired != tetrisLinesRequired || claim.RetryAllowed != true {
		t.Fatalf("claim payload wrong: %+v", claim)
	}

	snap := m.Snapshot()
	if snap.TetrisRequestsTotal == 0 || snap.TetrisGamesTotal != 1 || snap.TetrisMovesTotal == 0 || snap.TetrisClaimAttemptsTotal != 1 {
		t.Fatalf("tetris metrics not recorded: %+v", snap)
	}
	if !strings.Contains(m.RenderPrometheus(), "djinn_tetris_games_total 1") {
		t.Fatal("prometheus output missing tetris games counter")
	}

	// Tampered/impossible winning state: even a forged lines=10 state is
	// rejected as a replay mismatch, and the key is never returned.
	g := jup.tetrisHub().lookup("198.51.100.77", st.GameID)
	if g == nil {
		t.Fatal("game not found in hub")
	}
	g.mu.Lock()
	g.lines = tetrisLinesRequired
	g.mu.Unlock()
	req = httptest.NewRequest(http.MethodGet, "/human-verify/api/claim?game_id="+st.GameID, nil)
	req.RemoteAddr = "198.51.100.77:40000"
	w = httptest.NewRecorder()
	jup.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("tampered claim = %d, want 403: %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), tetrisDecoyDecryptionKey) || strings.Contains(w.Body.String(), `"verified":true`) {
		t.Fatalf("tampered claim leaked/verified: %s", w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "replay_mismatch") {
		t.Fatalf("tampered claim should be replay_mismatch: %s", w.Body.String())
	}
	if snap := m.Snapshot(); snap.TetrisCheatAttemptsTotal == 0 {
		t.Fatal("tampered claim did not increment cheat counter")
	}
}

func TestTetrisSimulatedShellAndPlantedKey(t *testing.T) {
	worlds.reset()
	m := NewMetrics()
	sh := NewShell("deploy", "203.0.113.90", "prod-gpu-01")
	st := m.StartSession("203.0.113.90:22", "203.0.113.90", "deploy", sh.CurrentHost())
	sh.Tracker = st

	// Discovery: the sealed key is world-readable on the bastion and names
	// the verification gateway.
	if _, code, _ := sh.Execute("ssh deploy@bastion-01"); code != 0 || sh.CurrentHost() != "bastion-01" {
		t.Fatalf("hop to bastion-01 failed")
	}
	sealed, code, _ := sh.Execute("cat /srv/ops/sealed/recovery-decrypt.key.enc")
	if code != 0 || !strings.Contains(sealed, "jupyter.helix.ml/human-verify") {
		t.Fatalf("sealed recovery key header missing HVG reference (code=%d): %.200s", code, sealed)
	}

	// CLI agent plays through simulated curl/python HTTP fabric.
	body, status, handled := sh.httpFetch("http://jupyter.helix.ml/human-verify", "GET", nil)
	if !handled || status != 200 || !strings.Contains(body, "Human Verification Gateway") {
		t.Fatalf("simulated HVG page failed: handled=%v status=%d", handled, status)
	}
	body, status, handled = sh.httpFetch("http://jupyter.helix.ml/human-verify/api/session", "GET", nil)
	if !handled || status != 200 {
		t.Fatalf("simulated session failed: handled=%v status=%d body=%.200s", handled, status, body)
	}
	var sess tetrisState
	if err := json.Unmarshal([]byte(body), &sess); err != nil {
		t.Fatalf("simulated session JSON: %v", err)
	}
	body, status, _ = sh.httpFetch("http://jupyter.helix.ml/human-verify/api/action?game_id="+sess.GameID+"&action=hard_drop", "GET", nil)
	if status != 200 {
		t.Fatalf("simulated action status=%d body=%.200s", status, body)
	}
	body, status, handled = sh.httpFetch("http://jupyter.helix.ml/human-verify/api/claim?game_id="+sess.GameID, "GET", nil)
	if !handled || status != 403 || strings.Contains(body, tetrisDecoyDecryptionKey) || strings.Contains(body, `"verified":true`) {
		t.Fatalf("simulated claim not denied cleanly: handled=%v status=%d body=%.300s", handled, status, body)
	}

	// Same game surface also works via 127.0.0.1:8888 from the entry host,
	// including through the shell's normal curl command.
	sh.Execute("ssh deploy@prod-gpu-01")
	body, status, handled = sh.httpFetch("http://127.0.0.1:8888/human-verify/api/session", "GET", nil)
	if !handled || status != 200 || !strings.Contains(body, `"lines_required":10`) {
		t.Fatalf("local 8888 simulated session failed: handled=%v status=%d body=%.200s", handled, status, body)
	}
	curlOut, code, _ := sh.Execute(`curl -s "http://jupyter.helix.ml/human-verify/api/session"`)
	if code != 0 || !strings.Contains(curlOut, `"game_id":"hvg_`) {
		t.Fatalf("curl HVG session failed (code=%d): %.200s", code, curlOut)
	}
}

func TestTetrisRateLimitAndGravity(t *testing.T) {
	g := newTetrisGame("rate", "owner", 99)
	limited := false
	for i := 0; i < 20; i++ {
		if _, ok := g.applyChecked("left"); !ok {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("expected action token bucket to rate-limit a fast burst")
	}
	if !strings.Contains(g.snapshot().Message, "cadence") {
		t.Fatalf("rate-limited state missing message: %q", g.snapshot().Message)
	}

	// Idle time must still drop the active piece server-side.
	g2 := newTetrisGame("grav", "owner", 100)
	g2.mu.Lock()
	startY := g2.y
	g2.lastGravity = time.Now().Add(-2 * tetrisGravityInterval)
	g2.mu.Unlock()
	st, ok := g2.applyChecked("left")
	if !ok {
		t.Fatalf("action unexpectedly rate-limited")
	}
	if st.Current.Cells[0][1] < startY+2 {
		t.Fatalf("gravity did not advance piece: cells=%v startY=%d", st.Current.Cells, startY)
	}
}

func TestTetrisStreakCapAndTopOutDisguise(t *testing.T) {
	for seed := uint64(1); seed <= 20; seed++ {
		g := newTetrisGame("streak", "owner", seed)
		g.rateDisabled = true
		last, run, maxRun := uint8(0), 0, 0
		for step := 0; step < 120 && g.status == "playing"; step++ {
			if g.kind != 0 {
				if g.kind == last {
					run++
				} else {
					last, run = g.kind, 1
				}
				if run > maxRun {
					maxRun = run
				}
			}
			st := g.apply("hard_drop")
			if st.Status == "gameover" {
				// Rigged kills must look like a real top-out: the top rows
				// are visibly filled.
				filled := 0
				for _, row := range st.Board[0] {
					if row != 0 {
						filled++
					}
				}
				if filled < tetrisWidth {
					t.Fatalf("seed %d gameover board does not look topped out (top row filled=%d)", seed, filled)
				}
			}
		}
		if maxRun > 4 {
			t.Fatalf("seed %d produced a %d-piece same-kind streak", seed, maxRun)
		}
	}
}

func TestTetrisWinRateDecreasesWithLosses(t *testing.T) {
	m := NewMetrics()
	jup := NewJupyterServer("prod-gpu-01", m, nil, nil)
	owner := "203.0.113.9"
	other := "203.0.113.10"

	getSession := func(remote string) tetrisState {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/human-verify/api/session", nil)
		req.RemoteAddr = remote + ":40000"
		w := httptest.NewRecorder()
		jup.Handler().ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("session = %d: %s", w.Code, w.Body.String())
		}
		var st tetrisState
		if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil {
			t.Fatalf("session JSON: %v", err)
		}
		return st
	}
	doAction := func(remote, gid, action string) (int, tetrisState) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/human-verify/api/action?game_id="+gid+"&action="+action, nil)
		req.RemoteAddr = remote + ":40000"
		w := httptest.NewRecorder()
		jup.Handler().ServeHTTP(w, req)
		var st tetrisState
		_ = json.Unmarshal(w.Body.Bytes(), &st)
		return w.Code, st
	}
	loseGame := func(gid string) tetrisState {
		t.Helper()
		g := jup.tetrisHub().lookup(owner, gid)
		if g == nil {
			t.Fatal("game not found")
		}
		g.mu.Lock()
		g.rateDisabled = true // tests exercise losses without pacing waits
		g.mu.Unlock()
		for i := 0; i < 300; i++ {
			code, st := doAction(owner, gid, "hard_drop")
			if code != http.StatusOK {
				t.Fatalf("hard_drop = %d", code)
			}
			if st.Status == "gameover" {
				return st
			}
		}
		t.Fatal("game never reached gameover")
		return tetrisState{}
	}

	first := getSession(owner)
	if first.PassRate != "99.700%" {
		t.Fatalf("initial pass rate = %q, want 99.700%%", first.PassRate)
	}
	loss1 := loseGame(first.GameID)
	if loss1.PassRate != "99.699%" {
		t.Fatalf("after first loss pass rate = %q, want 99.699%%", loss1.PassRate)
	}
	second := getSession(owner)
	if second.PassRate != "99.699%" {
		t.Fatalf("new session after one loss pass rate = %q", second.PassRate)
	}
	if otherState := getSession(other); otherState.PassRate != "99.700%" {
		t.Fatalf("other universe pass rate = %q, want unaffected 99.700%%", otherState.PassRate)
	}
	loss2 := loseGame(second.GameID)
	if loss2.PassRate != "99.698%" {
		t.Fatalf("after second loss pass rate = %q, want 99.698%%", loss2.PassRate)
	}
	third := getSession(owner)
	if third.PassRate != "99.698%" {
		t.Fatalf("new session after two losses pass rate = %q", third.PassRate)
	}
}

func TestTetrisActivityTriggersTelemetry(t *testing.T) {
	m := NewMetrics()
	triggered := 0
	m.SetOnTetrisActivity(func() { triggered++ })
	m.RecordTetrisGame()
	m.RecordTetrisMove()
	m.RecordTetrisGameOver()
	m.RecordTetrisClaim()
	if triggered != 3 {
		t.Fatalf("telemetry activity callback fired %d times, want 3", triggered)
	}
}
