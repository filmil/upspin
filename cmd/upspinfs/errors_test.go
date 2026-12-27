// SPDX-License-Identifier: Apache-2.0

//go:build !windows
// +build !windows

package main

import (
	"bytes"
	"os"
	"strings"
	"syscall"
	"testing"

	"upspin.io/errors"
	"upspin.io/log"
	"upspin.io/upspin"
)

func TestKeyAndAuthErrorsLoggedAndClassified(t *testing.T) {
	var buf bytes.Buffer
	oldLevel := log.GetLevel()
	log.SetOutput(&buf)
	log.SetLevel("error")
	t.Cleanup(func() {
		log.SetLevel(oldLevel)
		log.SetOutput(os.Stderr)
	})

	cases := []struct {
		name         string
		err          error
		wantErrno    syscall.Errno
		wantLog      bool
		wantContains []string
	}{
		{
			name: "cannot decrypt nested in Open",
			err: errors.E(errors.Op("Open"), upspin.PathName("f@hdlfactory.com/secret"),
				errors.E(errors.Op("pack/ee.Unpack"), errors.CannotDecrypt, upspin.UserName("f@hdlfactory.com"))),
			wantErrno:    keyAuthErrno,
			wantLog:      true,
			wantContains: []string{"Open", "f@hdlfactory.com", "cannot decrypt"},
		},
		{
			name: "invalid signature 401 from server",
			err: errors.E(errors.Op("Open"), upspin.PathName("f@hdlfactory.com/"),
				errors.E(errors.Op("dir/remote.Glob"), errors.IO,
					errors.E(errors.Op("rpc.Invoke"), errors.IO,
						errors.Str("401 Unauthorized: rpc.SessionForRequest: permission denied: f@hdlfactory.com: invalid signature: key mismatch")))),
			wantErrno:    keyAuthErrno,
			wantLog:      true,
			wantContains: []string{"Open", "f@hdlfactory.com", "key or authentication failure"},
		},
		{
			name: "unknown key at key server during auth",
			err: errors.E(errors.Op("Lookup"), upspin.PathName("f@hdlfactory.com/file"),
				errors.E(errors.Op("rpc.Invoke"), errors.IO,
					errors.Str("401 Unauthorized: rpc.SessionForRequest: f@hdlfactory.com: key/usercache.Lookup: item does not exist"))),
			wantErrno:    keyAuthErrno,
			wantLog:      true,
			wantContains: []string{"Lookup", "f@hdlfactory.com", "unknown user or key at key server"},
		},
		{
			name: "Access file permission denial stays EACCES and is not logged as key error",
			err: errors.E(errors.Op("Open"), upspin.PathName("alice@example.com/private"),
				errors.E(errors.Permission, upspin.PathName("alice@example.com/private"))),
			wantErrno: syscall.EACCES,
			wantLog:   false,
		},
		{
			name: "nonexistent user lookup stays ENOENT and is not logged as key error",
			err: errors.E(errors.Op("Lookup"), upspin.PathName("nobody@example.com"),
				errors.E(errors.Op("key/usercache.Lookup"), errors.NotExist, upspin.UserName("nobody@example.com"))),
			wantErrno: syscall.ENOENT,
			wantLog:   false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			buf.Reset()
			got := e2e(tc.err)
			if got.errno != tc.wantErrno {
				t.Errorf("e2e errno = %v, want %v", got.errno, tc.wantErrno)
			}
			logged := buf.String()
			if tc.wantLog {
				for _, substr := range tc.wantContains {
					if !strings.Contains(logged, substr) {
						t.Errorf("error log missing %q:\n%s", substr, logged)
					}
				}
			} else if logged != "" {
				t.Errorf("unexpected error-level log for non-key error:\n%s", logged)
			}
		})
	}
}
