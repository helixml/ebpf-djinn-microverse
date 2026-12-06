package microverse

import (
	"fmt"
	"testing"
)

func TestShellProbeTells(t *testing.T) {
	worlds.reset()
	sh := NewShell("deploy", "203.0.113.99", "prod-gpu-01")
	for _, cmd := range []string{
		"echo $((6*7))",
		"echo result=$(id -u)",
		"python3 -c 'print(6*7)'",
		"echo shell-pid=$$",
		"date +%Y-%m-%d",
		"date +%s",
		"echo $((2+3*4))",
		"echo x$((10/3))y",
	} {
		out, code, _ := sh.Execute(cmd)
		fmt.Printf("CMD %-28q -> code=%d out=%q\n", cmd, code, out)
	}
}
