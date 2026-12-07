//go:build !unix

package tools

import (
	"os/exec"
	"syscall"
)

func processGroup() *syscall.SysProcAttr { return nil }

func killGroup(cmd *exec.Cmd) {
	if cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}
