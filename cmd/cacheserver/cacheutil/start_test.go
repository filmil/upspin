// Copyright 2026 The Upspin Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package cacheutil

import (
	"flag"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"upspin.io/config"
	"upspin.io/errors"
	"upspin.io/factotum"
	"upspin.io/flags"
	"upspin.io/test/testutil"
	"upspin.io/upspin"
)

// eepqArgs returns the arguments in args that set -eepq, in any form.
func eepqArgs(args []string) []string {
	var out []string
	for _, a := range args {
		if a == "-eepq" || strings.HasPrefix(a, "-eepq=") {
			out = append(out, a)
		}
	}
	return out
}

// TestCacheserverArgsEEPQ checks the arguments cacheserverArgs builds for a
// cacheserver: -eepq=true when this process has -eepq set, and no -eepq
// otherwise. The log level always comes first.
func TestCacheserverArgsEEPQ(t *testing.T) {
	if flag.Lookup("eepq") == nil {
		flags.Register("eepq")
	}
	was := flag.Lookup("eepq").Value.String()
	t.Cleanup(func() {
		if err := flag.Set("eepq", was); err != nil {
			t.Errorf("restoring -eepq: %v", err)
		}
	})

	if err := flag.Set("eepq", "false"); err != nil {
		t.Fatal(err)
	}
	args := cacheserverArgs()
	if !strings.HasPrefix(args[0], "-log=") {
		t.Errorf("cacheserverArgs()[0] = %q, want -log=...", args[0])
	}
	if got := eepqArgs(args); len(got) != 0 {
		t.Errorf("cacheserverArgs without -eepq has %q, want none", got)
	}

	if err := flag.Set("eepq", "true"); err != nil {
		t.Fatal(err)
	}
	if got := eepqArgs(cacheserverArgs()); len(got) != 1 || got[0] != "-eepq=true" {
		t.Errorf("cacheserverArgs with -eepq has %q, want [-eepq=true]", got)
	}
}

func TestConfigFingerprintChangesOnKeyOrConfigChange(t *testing.T) {
	f1, err := factotum.NewFromDir(testutil.Repo("key", "testdata", "test"))
	if err != nil {
		t.Fatal(err)
	}
	f2, err := factotum.NewFromDir(testutil.Repo("key", "testdata", "joe"))
	if err != nil {
		t.Fatal(err)
	}

	base := config.SetUserName(config.New(), "alice@example.com")
	base = config.SetFactotum(base, f1)
	base = config.SetPacking(base, upspin.EEPack)
	base = config.SetDirEndpoint(base, upspin.Endpoint{Transport: upspin.Remote, NetAddr: "dir1.example.com:443"})
	fpBase := ConfigFingerprint(base)
	if fpBase == "" {
		t.Fatal("ConfigFingerprint returned empty string")
	}
	if fpBase != ConfigFingerprint(base) {
		t.Fatal("ConfigFingerprint is not deterministic")
	}

	rotated := config.SetFactotum(base, f2)
	if ConfigFingerprint(rotated) == fpBase {
		t.Error("ConfigFingerprint did not change after key rotation")
	}

	otherDir := config.SetDirEndpoint(base, upspin.Endpoint{Transport: upspin.Remote, NetAddr: "dir2.example.com:443"})
	if ConfigFingerprint(otherDir) == fpBase {
		t.Error("ConfigFingerprint did not change after dir endpoint change")
	}

	otherPack := config.SetPacking(base, upspin.PlainPack)
	if ConfigFingerprint(otherPack) == fpBase {
		t.Error("ConfigFingerprint did not change after packing change")
	}
}

func TestCheckExisting(t *testing.T) {
	cfg := config.SetUserName(config.New(), "alice@example.com")
	ce := upspin.Endpoint{Transport: upspin.Remote, NetAddr: "localhost:5234"}
	cfg = config.SetCacheEndpoint(cfg, ce)
	wantFP := ConfigFingerprint(cfg)

	origQuery := queryCacheserverVars
	origTerm := terminateProcess
	origPing := ping
	t.Cleanup(func() {
		queryCacheserverVars = origQuery
		terminateProcess = origTerm
		ping = origPing
	})

	t.Run("reuses matching cacheserver", func(t *testing.T) {
		killed := 0
		queryCacheserverVars = func(upspin.NetAddr) (cacheserverVars, bool) {
			return cacheserverVars{Fingerprint: wantFP, PID: 12345}, true
		}
		terminateProcess = func(pid int) error { killed = pid; return nil }
		ping = func(upspin.Config, *upspin.Endpoint) error { return nil }

		reuse, abort := checkExisting(cfg, &ce)
		if !reuse || abort {
			t.Errorf("checkExisting = (reuse=%v, abort=%v), want (true, false)", reuse, abort)
		}
		if killed != 0 {
			t.Errorf("terminateProcess called with pid %d, want 0", killed)
		}
	})

	t.Run("stops stale cacheserver with mismatched fingerprint", func(t *testing.T) {
		var running atomic.Bool
		running.Store(true)
		killed := 0
		queryCacheserverVars = func(upspin.NetAddr) (cacheserverVars, bool) {
			if !running.Load() {
				return cacheserverVars{}, false
			}
			return cacheserverVars{Fingerprint: "stale-fingerprint", PID: 42424}, true
		}
		terminateProcess = func(pid int) error {
			killed = pid
			running.Store(false)
			return nil
		}
		ping = func(upspin.Config, *upspin.Endpoint) error {
			return errors.E(errors.Permission, "invalid signature")
		}

		reuse, abort := checkExisting(cfg, &ce)
		if reuse || abort {
			t.Errorf("checkExisting = (reuse=%v, abort=%v), want (false, false)", reuse, abort)
		}
		if killed != 42424 {
			t.Errorf("terminateProcess called with pid %d, want 42424", killed)
		}
	})

	t.Run("reports legacy cacheserver failing auth", func(t *testing.T) {
		queryCacheserverVars = func(upspin.NetAddr) (cacheserverVars, bool) {
			return cacheserverVars{}, true // older cacheserver without fingerprint
		}
		ping = func(upspin.Config, *upspin.Endpoint) error {
			return errors.E(errors.Permission, "401 Unauthorized")
		}

		reuse, abort := checkExisting(cfg, &ce)
		if reuse || !abort {
			t.Errorf("checkExisting = (reuse=%v, abort=%v), want (false, true)", reuse, abort)
		}
	})
}

func TestStartManagedStopsChild(t *testing.T) {
	if os.Getenv("UPSPIN_TEST_HELPER_SLEEP") == "1" {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGTERM)
		select {
		case <-sig:
			os.Exit(0)
		case <-time.After(30 * time.Second):
			os.Exit(2)
		}
	}

	origExec := execCommand
	origQuery := queryCacheserverVars
	origPing := ping
	origDetach := detach
	t.Cleanup(func() {
		execCommand = origExec
		queryCacheserverVars = origQuery
		ping = origPing
		detach = origDetach
	})

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	execCommand = func(_ string, _ ...string) *exec.Cmd {
		return exec.Command(self, "-test.run=^TestStartManagedStopsChild$")
	}
	t.Setenv("UPSPIN_TEST_HELPER_SLEEP", "1")
	queryCacheserverVars = func(upspin.NetAddr) (cacheserverVars, bool) {
		return cacheserverVars{}, false
	}
	var pingCalls atomic.Int32
	ping = func(upspin.Config, *upspin.Endpoint) error {
		if pingCalls.Add(1) == 1 {
			// Initial checkExisting sees no running cacheserver.
			return errors.E(errors.IO, "connection refused")
		}
		// After child starts, pretend it is healthy.
		return nil
	}

	cfg := config.SetUserName(config.New(), "alice@example.com")
	cfg = config.SetCacheEndpoint(cfg, upspin.Endpoint{Transport: upspin.Remote, NetAddr: "localhost:5234"})

	using, stop := StartManaged(cfg)
	if !using {
		t.Fatal("StartManaged returned usingCache=false, want true")
	}

	start := time.Now()
	stop()
	// Calling stop a second time must be a safe no-op.
	stop()
	if elapsed := time.Since(start); elapsed > 4*time.Second {
		t.Errorf("stop() took %v, expected prompt termination", elapsed)
	}
}
