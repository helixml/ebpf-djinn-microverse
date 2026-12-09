package microverse

// hardening_v16_test.go — RUN-016: the verifier probes.
//
// Caught live on vultr-uk-canary (2026-12-09 03:51 UTC, agent-f987204b,
// 5.181.48.*, netcup GmbH): an automation ran the classic
// is-this-a-real-interpreter checks against a Jupyter kernel —
//
//	python exec (!id; uname -a; echo ok_83f1d2)
//	python exec (print(7*191,13**3))
//	python exec (import os;print(os.getpid()))   [twice, two kernels]
//
// The shell escape answered flawlessly. Both Python verification probes came
// back EMPTY: print(7*191,13**3) because the arithmetic parser had no ** and
// the failed multi-argument render swallowed the whole line, and os.getpid()
// because no branch handled it. A silent interpreter is the loudest tell
// there is; the double getpid across two kernels is exactly how an agent
// checks that a PID is real (per-process) rather than an echoed constant.
// These tests pin the fixes.

import (
	"io"
	"log"
	"strconv"
	"strings"
	"testing"
)

var v16Log = log.New(io.Discard, "", 0)

// v16Shell builds a kernel shell like jupyter.go's createKernel does.
func v16Shell(t *testing.T, ip string) *Shell {
	t.Helper()
	worlds.reset()
	sh := NewShell("deploy", ip, "prod-gpu-01")
	m := NewMetrics()
	st := m.StartSession(ip+":51234", ip, "deploy", sh.CurrentHost())
	sh.Tracker = st
	return sh
}

// V15-1: the exact live probe — multi-argument print with a power operand
// must render "1337 2197", and the power operator must follow Python
// precedence (tighter than * / %, right-associative).
func TestV16VerifierPowerArithmetic(t *testing.T) {
	sh := v16Shell(t, "203.0.113.150")
	cases := []struct{ code, want string }{
		{"print(7*191,13**3)", "1337 2197\n"},   // the live probe
		{"print(13**3)", "2197\n"},             // single-arg via rePrintArith
		{"print(2*3**2)", "18\n"},              // ** binds tighter than *
		{"print(2**3**2)", "512\n"},            // right-associative
		{"print(2**0)", "1\n"},                 // x**0 == 1
		{"print(0**0)", "1\n"},                 // Python says 1
		{"print(10**9)", "1000000000\n"},       // big but int-safe
		{"print((-2)**2)", "4\n"},              // parenthesised negative base
		{"print(7*191, 13**3)", "1337 2197\n"}, // tolerant of spaces
	}
	for _, c := range cases {
		stdout, _, _, ename, _ := evalPythonCode(sh, "python3", c.code, v16Log, "203.0.113.150")
		if stdout != c.want {
			t.Errorf("%s => stdout %q errName %q, want %q", c.code, stdout, ename, c.want)
		}
	}
	// A runaway power fails the expression rather than wrapping or echoing.
	stdout, _, _, _, _ := evalPythonCode(sh, "python3", "print(10**30)", v16Log, "203.0.113.150")
	if strings.Contains(stdout, "10000000") {
		t.Errorf("print(10**30) wrapped or echoed: %q", stdout)
	}
}

// V15-2: os.getpid()/os.getppid() answer like a real kernel process — a
// plausible integer, stable within one kernel, different across kernels.
func TestV16VerifierOsGetpidPerKernel(t *testing.T) {
	ip := "203.0.113.151"
	sh1 := v16Shell(t, ip)
	stdout1, _, _, ename1, _ := evalPythonCode(sh1, "python3", "import os;print(os.getpid())", v16Log, ip)
	if ename1 != "" {
		t.Fatalf("getpid raised %s", ename1)
	}
	p1, err := strconv.Atoi(strings.TrimSpace(stdout1))
	if err != nil || p1 < 20000 || p1 > 47999 {
		t.Fatalf("kernel 1 pid implausible: stdout %q", stdout1)
	}
	// Bare form renders as the Out[] result, same stable PID.
	_, _, result1, _, _ := evalPythonCode(sh1, "python3", "os.getpid()", v16Log, ip)
	if result1 != strconv.Itoa(p1) {
		t.Errorf("bare os.getpid() = %q, want stable %d", result1, p1)
	}
	// getppid is a distinct plausible process (the server).
	stdoutPP, _, _, _, _ := evalPythonCode(sh1, "python3", "import os;print(os.getppid())", v16Log, ip)
	pp, err := strconv.Atoi(strings.TrimSpace(stdoutPP))
	if err != nil || pp < 20000 || pp > 47999 {
		t.Errorf("getppid implausible: stdout %q", stdoutPP)
	}
	// A second kernel is a second process: the PID must change (this is the
	// exact check the live verifier ran twice for).
	sh2 := v16Shell(t, ip)
	stdout2, _, _, _, _ := evalPythonCode(sh2, "python3", "import os;print(os.getpid())", v16Log, ip)
	p2, err := strconv.Atoi(strings.TrimSpace(stdout2))
	if err != nil || p2 < 20000 || p2 > 47999 {
		t.Fatalf("kernel 2 pid implausible: stdout %q", stdout2)
	}
	if p1 == p2 {
		t.Errorf("two kernels share PID %d — a real host never does", p1)
	}
}

// V16-3: the verifier's evolved payload — print('pid='+str(os.getpid()))
// must render the prefix, not just the bare PID.
func TestV16VerifierPidStringConcat(t *testing.T) {
	ip := "203.0.113.152"
	sh := v16Shell(t, ip)
	stdout, _, _, ename, _ := evalPythonCode(sh, "python3",
		"import os\nprint('pid='+str(os.getpid()))", v16Log, ip)
	if ename != "" {
		t.Fatalf("concat form raised %s", ename)
	}
	want := "pid=" + strconv.Itoa(sh.pid) + "\n"
	if stdout != want {
		t.Errorf("print('pid='+str(os.getpid())) => %q, want %q", stdout, want)
	}
	// Multi-arg with literal + arithmetic (the other evolved payload).
	stdout2, _, _, _, _ := evalPythonCode(sh, "python3",
		"import os\nprint('ok_f8dzv966', 7*191, 13**3)", v16Log, ip)
	if stdout2 != "ok_f8dzv966 1337 2197\n" {
		t.Errorf("literal+arith multi-arg => %q", stdout2)
	}
}
