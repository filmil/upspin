// Copyright 2017 The Upspin Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package cacheutil provides a mechanism to start the cacheserver
// if a config requires it and it is not already running.
// It is used by programs like upspin and upspinfs.
package cacheutil // import "upspin.io/cmd/cacheserver/cacheutil"

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"sync"
	"time"

	"upspin.io/bind"
	"upspin.io/config"
	"upspin.io/log"
	"upspin.io/pack"
	"upspin.io/rpc/local"
	"upspin.io/serverutil"
	"upspin.io/upspin"
)

var (
	// Writethrough makes the storage cache writethrough.
	Writethrough = flag.Bool("writethrough", false, "make storage cache writethrough")
)

// detach detaches a process from the parent process group,
// on platforms that support it.
var detach = func(*exec.Cmd) {}

// execCommand creates the *exec.Cmd for starting cacheserver. Overridden in tests.
var execCommand = exec.Command

// ConfigFingerprint returns a stable SHA-256 digest of the public
// configuration and key identity that a cacheserver serves. Two processes
// serving the same user, public key, endpoints, packing, and eepq setting
// produce the same fingerprint; a key rotation or config change produces a
// different one (#143).
func ConfigFingerprint(cfg upspin.Config) string {
	if cfg == nil {
		return ""
	}
	h := sha256.New()
	write := func(k, v string) {
		fmt.Fprintf(h, "%s=%s\n", k, v)
	}
	write("user", string(cfg.UserName()))
	if f := cfg.Factotum(); f != nil {
		write("pubkey", string(f.PublicKey()))
	}
	write("dir", cfg.DirEndpoint().String())
	write("store", cfg.StoreEndpoint().String())
	write("key", cfg.KeyEndpoint().String())
	write("cache", cfg.CacheEndpoint().String())
	write("packing", cfg.Packing().String())
	write("eepq", fmt.Sprintf("%t", pack.Enabled(upspin.EEPQPack)))
	return hex.EncodeToString(h.Sum(nil))
}

// Start starts the cacheserver if the config requires it and it is not already running.
func Start(cfg upspin.Config) (usingCache bool) {
	usingCache, _ = StartManaged(cfg)
	return usingCache
}

// StartManaged starts the cacheserver if the config requires it and it is not
// already running with a matching key and configuration. If an existing
// cacheserver is serving a different key or configuration, StartManaged stops
// it before starting a fresh one (#143).
//
// The returned stop function terminates the cacheserver started by this call
// (and is a no-op if an existing matching cacheserver was reused or no cache
// is configured). It is safe to call stop multiple times.
func StartManaged(cfg upspin.Config) (usingCache bool, stop func()) {
	noop := func() {}
	if cfg == nil {
		return false, noop
	}
	ce := cfg.CacheEndpoint()
	if ce.Unassigned() {
		// TODO(adg): log error message?
		return false, noop // not using a cache server
	}
	usingCache = true

	// Check whether a cacheserver is already running on ce and whether its
	// key and configuration match cfg.
	if reuse, abort := checkExisting(cfg, &ce); reuse || abort {
		return usingCache, noop
	}

	// Start a cache server.
	cmd := execCommand("cacheserver", cacheserverArgs()...) // #nosec G204 -- fixed binary name ("cacheserver") with validated flags.
	detach(cmd)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		log.Info.Printf("cacheserver not started: %s", err)
		return usingCache, noop
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := cmd.Wait(); err != nil {
			log.Info.Printf("cacheserver terminated: %s", err)
		}
	}()

	var stopOnce sync.Once
	stop = func() {
		stopOnce.Do(func() {
			stopCmd(cmd, done)
		})
	}

	// Wait for it. Give up and continue without if it doesn't start in a timely fashion.
	for tries := 0; tries < 10; tries++ {
		time.Sleep(500 * time.Millisecond)
		select {
		case <-done:
			return usingCache, noop
		default:
		}
		if err := ping(cfg, &ce); err == nil {
			return usingCache, stop
		}
	}

	fmt.Fprintf(os.Stderr, "Timed out waiting for cacheserver to start.\n")
	return usingCache, stop
}

type cacheserverVars struct {
	Fingerprint string `json:"cacheserver-config-fingerprint"`
	PID         int    `json:"cacheserver-pid"`
}

// queryCacheserverVars fetches expvar metadata from a loopback cacheserver.
// It returns (vars, true) if /debug/vars responded with HTTP 200.
var queryCacheserverVars = func(addr upspin.NetAddr) (cacheserverVars, bool) {
	addrStr := string(addr)
	if !config.IsLocal(addrStr) && !serverutil.IsLoopback(addrStr) {
		return cacheserverVars{}, false
	}
	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			DialContext: (&local.Dialer{Timeout: 2 * time.Second}).DialContext,
		},
	}
	req, err := http.NewRequest("GET", "http://"+addrStr+"/debug/vars", nil)
	if err != nil {
		return cacheserverVars{}, false
	}
	resp, err := client.Do(req) // #nosec G704 -- loopback/local cacheserver endpoint verified above.
	if err != nil {
		return cacheserverVars{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return cacheserverVars{}, false
	}
	var vars cacheserverVars
	if err := json.NewDecoder(resp.Body).Decode(&vars); err != nil {
		return cacheserverVars{}, true
	}
	return vars, true
}

// checkExisting inspects any cacheserver currently listening on ce.
//   - reuse=true: a healthy cacheserver matching cfg is already running.
//   - abort=true: a stale cacheserver is running and could not be stopped.
//   - reuse=false, abort=false: no cacheserver is listening (or a stale one
//     was stopped cleanly), so the caller should start a new one.
func checkExisting(cfg upspin.Config, ce *upspin.Endpoint) (reuse, abort bool) {
	vars, reachable := queryCacheserverVars(ce.NetAddr)
	if !reachable {
		// Fall back to ping in case a custom StoreServer handles ce.
		if err := ping(cfg, ce); err == nil {
			return true, false
		}
		return false, false
	}

	wantFP := ConfigFingerprint(cfg)
	if vars.Fingerprint != "" && vars.Fingerprint != wantFP {
		log.Info.Printf("cacheutil: running cacheserver at %s (pid %d) has a different key or config; stopping it before starting a fresh one", ce.NetAddr, vars.PID)
		if vars.PID <= 0 {
			log.Error.Printf("cacheutil: stale cacheserver at %s did not report its PID; stop it manually and restart", ce.NetAddr)
			return false, true
		}
		if err := terminateProcess(vars.PID); err != nil {
			log.Error.Printf("cacheutil: could not stop stale cacheserver (pid %d) at %s: %v; stop it manually and restart", vars.PID, ce.NetAddr, err)
			return false, true
		}
		// Wait for the stale cacheserver to release its listener.
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			time.Sleep(100 * time.Millisecond)
			if _, stillUp := queryCacheserverVars(ce.NetAddr); !stillUp {
				return false, false
			}
		}
		log.Error.Printf("cacheutil: stale cacheserver (pid %d) at %s did not exit after SIGTERM; kill it manually and restart", vars.PID, ce.NetAddr)
		return false, true
	}

	if err := ping(cfg, ce); err == nil {
		return true, false
	} else {
		log.Error.Printf("cacheutil: cacheserver at %s is running but rejected authentication (%v); it likely holds stale keys or config -- stop it and retry", ce.NetAddr, err)
		return false, true
	}
}

// cacheserverArgs returns the arguments of a cacheserver started by this
// process: its log level, and those of its flags that the cacheserver also
// takes (cmd/cacheserver parses flags.Server, which includes eepq), when they
// are not at their defaults. Flags this process did not register are left
// out. Without -eepq, a cacheserver refuses a config with "packing: eepq"
// unless the config also says "experimental: eepq", and the process that
// started it runs without a cache.
func cacheserverArgs() []string {
	args := []string{"-log=" + log.GetLevel()}
	for _, name := range []string{"config", "addr", "cachedir", "cachesize", "writethrough", "eepq"} {
		args = addFlag(args, name)
	}
	return args
}

// addFlag adds a flag to the command if it is at a non-default value.
func addFlag(args []string, name string) []string {
	f := flag.Lookup(name)
	if f == nil {
		return args
	}
	if f.Value.String() == f.DefValue {
		return args
	}
	return append(args, fmt.Sprintf("-%s=%s", name, f.Value.String()))
}

// ping determines if the cacheserver is functioning.
var ping = func(cfg upspin.Config, ce *upspin.Endpoint) error {
	store, err := bind.StoreServer(cfg, *ce)
	if err != nil {
		return err
	}
	msg, _, _, err := store.Get(upspin.HealthMetadata)
	if err == nil {
		log.Debug.Printf("Cacheserver said %q", string(msg))
	}
	return err
}
