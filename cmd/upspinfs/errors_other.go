// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !windows

package main

import "syscall"

// keyAuthErrno is the POSIX errno returned to FUSE callers on non-Linux Unix
// platforms when an operation fails due to a key or authentication error (#147).
const keyAuthErrno = syscall.EACCES
