// SPDX-License-Identifier: Apache-2.0

//go:build windows || plan9
// +build windows plan9

package cacheutil

import (
	"fmt"
	"os"
	"os/exec"
	"time"
)

// terminateProcess terminates pid if it is a valid non-self PID.
var terminateProcess = func(pid int) error {
	if pid <= 1 || pid == os.Getpid() {
		return fmt.Errorf("refusing to terminate pid %d", pid)
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return p.Kill()
}

// stopCmd terminates a cacheserver child started by this process.
func stopCmd(cmd *exec.Cmd, done <-chan struct{}) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
	select {
	case <-done:
	case <-time.After(time.Second):
	}
}
