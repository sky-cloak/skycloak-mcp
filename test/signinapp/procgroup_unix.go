//go:build unix

package signinapp

import (
	"os/exec"
	"syscall"
)

// processGroup puts a started app in its own group, so stopping it also stops
// the processes it started (npx starts next as a child).
func processGroup() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setpgid: true} }

func killGroup(cmd *exec.Cmd) {
	if cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
