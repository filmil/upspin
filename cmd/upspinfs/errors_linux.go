// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import "syscall"

// keyAuthErrno is the POSIX errno returned to FUSE callers on Linux when an
// operation fails due to a key mismatch, unknown key at the key server, or
// decryption failure, distinguishing it from Access-file denials (EACCES) (#147).
const keyAuthErrno = syscall.EKEYREJECTED
