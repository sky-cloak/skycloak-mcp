//go:build !unix

package signinapp

import (
	"os/exec"
	"syscall"
	"time"
)

func processGroup() *syscall.SysProcAttr { return nil }

func killGroup(cmd *exec.Cmd) {
	// A child that outlives the parent keeps the output pipes open, so Wait
	// must not wait for them for long.
	cmd.WaitDelay = time.Second
	if cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}
