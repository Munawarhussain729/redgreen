//go:build linux || darwin

package locktest

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

// Use a separate process group so a canceled shell's ordinary children
// (such as grep or sleep) do not keep running. This is not a sandbox.
func configureTestProcess(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
}
