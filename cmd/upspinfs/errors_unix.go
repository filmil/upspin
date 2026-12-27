// Copyright 2016 The Upspin Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build !windows
// +build !windows

package main

import (
	"strings"
	"syscall"

	"upspin.io/third_party/fuse"

	"upspin.io/errors"
	"upspin.io/log"
	"upspin.io/path"
)

// errnoError is a go string with a POSIX syscall error number.
type errnoError struct {
	errno syscall.Errno
	err   error
}

func (u *errnoError) Error() string {
	return u.err.Error()
}

func (u *errnoError) Errno() fuse.Errno {
	return fuse.Errno(u.errno)
}

var errs = []struct {
	str   string
	errno syscall.Errno
}{
	{"not found", syscall.ENOENT},
	{"not a directory", syscall.ENOTDIR},
	{"no such", syscall.ENOENT},
	{"permission", syscall.EACCES},
	{"not empty", syscall.ENOTEMPTY},
	{"sequence number", syscall.EEXIST},
}

var errnoToKind = map[syscall.Errno]errors.Kind{
	syscall.EPERM:     errors.CannotDecrypt,
	syscall.EACCES:    errors.Permission,
	syscall.EEXIST:    errors.Exist,
	syscall.ENOENT:    errors.NotExist,
	syscall.EISDIR:    errors.IsDir,
	syscall.ENOTDIR:   errors.NotDir,
	syscall.ENOTEMPTY: errors.NotEmpty,
}

var kindToErrno = map[errors.Kind]syscall.Errno{
	errors.Permission:    syscall.EACCES,
	errors.Exist:         syscall.EEXIST,
	errors.NotExist:      syscall.ENOENT,
	errors.IsDir:         syscall.EISDIR,
	errors.NotDir:        syscall.ENOTDIR,
	errors.NotEmpty:      syscall.ENOTEMPTY,
	errors.CannotDecrypt: keyAuthErrno,
	errors.Private:       syscall.EACCES,
}

func notSupported(s string) *errnoError {
	return &errnoError{syscall.ENOSYS, errors.Str(s)}
}

// errorKind returns the first non-Other errors.Kind in the *errors.Error chain.
func errorKind(err error) errors.Kind {
	ue, ok := err.(*errors.Error)
	if !ok {
		return errors.Other
	}
	if ue.Kind != errors.Other {
		return ue.Kind
	}
	return errorKind(ue.Err)
}

// errorOpAndUser extracts the outermost operation and the most specific user
// name (from e.User or parsed from e.Path) in an *errors.Error chain.
func errorOpAndUser(err error) (op, user string) {
	for cur := err; cur != nil; {
		ue, ok := cur.(*errors.Error)
		if !ok {
			break
		}
		if op == "" && ue.Op != "" {
			op = string(ue.Op)
		}
		if user == "" {
			if ue.User != "" {
				user = string(ue.User)
			} else if ue.Path != "" {
				if p, perr := path.Parse(ue.Path); perr == nil {
					user = string(p.User())
				}
			}
		}
		cur = ue.Err
	}
	if op == "" {
		op = "unknown"
	}
	if user == "" {
		user = "unknown"
	}
	return op, user
}

// keyAuthReason classifies key, authentication, and decryption failures so
// upspinfs can log a clear diagnostic at error level and distinguish them from
// Access-file permission denials (#147).
func keyAuthReason(err error) (string, bool) {
	if err == nil {
		return "", false
	}
	if errors.Is(errors.CannotDecrypt, err) {
		return "key mismatch or missing decryption key (cannot decrypt)", true
	}
	msg := err.Error()
	lower := strings.ToLower(msg)
	switch {
	case strings.Contains(msg, "rpc.SessionForRequest") &&
		(errors.Is(errors.NotExist, err) || strings.Contains(lower, "does not exist") || strings.Contains(lower, "not found")):
		return "unknown user or key at key server during authentication", true
	case strings.Contains(lower, "invalid signature"),
		strings.Contains(lower, "signature does not match"),
		strings.Contains(lower, "signature fails to validate"),
		strings.Contains(lower, "401 unauthorized"),
		strings.Contains(lower, "user not authenticated"),
		strings.Contains(lower, "proxy server must authenticate"),
		strings.Contains(lower, "does not match server"),
		strings.Contains(lower, "no factotum available"),
		strings.Contains(lower, "rpc.sessionforrequest"):
		return "key or authentication failure (check local keys and key server)", true
	case strings.Contains(lower, "empty public key"),
		strings.Contains(lower, "invalid public key"):
		return "invalid or unknown key at key server", true
	}
	return "", false
}

// e2e converts an upspin error into a fuse one.
func e2e(err error) *errnoError {
	if reason, ok := keyAuthReason(err); ok {
		op, user := errorOpAndUser(err)
		log.Error.Printf("upspinfs: %s for %s failed: %s: %v", op, user, reason, err)
		log.Debug.Println(err.Error())
		return &errnoError{keyAuthErrno, err}
	}

	errno := syscall.EIO
	if k := errorKind(err); k != errors.Other {
		if e, ok := kindToErrno[k]; ok {
			errno = e
		}
	}
	if errno == syscall.EIO {
		for _, e := range errs {
			if strings.Contains(err.Error(), e.str) {
				errno = e.errno
				break
			}
		}
	}
	log.Debug.Println(err.Error())
	return &errnoError{errno, err}
}

func unsupported(err error) *errnoError {
	return &errnoError{syscall.ENOTSUP, err}
}

// classify returns the Kind of error whether or not this is from the upspin errors pkg.
func classify(err error) errors.Kind {
	if k := errorKind(err); k != errors.Other {
		return k
	}
	for _, e := range errs {
		if strings.Contains(err.Error(), e.str) {
			if k, ok := errnoToKind[e.errno]; ok {
				return k
			}
			break
		}
	}
	return errors.IO
}
