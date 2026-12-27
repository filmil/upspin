// SPDX-License-Identifier: Apache-2.0

//go:build !windows && !plan9
// +build !windows,!plan9

package cacheutil

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"time"
)

const stopGracePeriod = 5 * time.Second

// terminateProcess sends SIGTERM to pid if it is a valid non-self PID.
// The OS kernel enforces that this only succeeds for processes owned by the
// same user.
var terminateProcess = func(pid int) error {
	if pid <= 1 || pid == os.Getpid() {
		return fmt.Errorf("refusing to signal pid %d", pid)
	}
	return syscall.Kill(pid, syscall.SIGTERM)
}

// stopCmd asks a cacheserver child started by this process to exit cleanly
// with SIGTERM, falling back to SIGKILL after stopGracePeriod.
func stopCmd(cmd *exec.Cmd, done <-chan struct{}) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-done:
		return
	case <-time.After(stopGracePeriod):
	}
	_ = cmd.Process.Kill()
	select {
	case <-done:
	case <-time.After(time.Second):
	}
}
