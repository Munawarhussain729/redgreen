//go:build !linux && !darwin

package locktest

import "os/exec"

// CommandContext's default cancellation kills the direct child.
func configureTestProcess(cmd *exec.Cmd) {}
