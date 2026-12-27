// SPDX-License-Identifier: Apache-2.0

//go:build !windows
// +build !windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRootSyntheticFilesAndStatus(t *testing.T) {
	entries, err := os.ReadDir(testConfig.mountpoint)
	if err != nil {
		t.Fatalf("ReadDir(mountpoint): %v", err)
	}
	found := make(map[string]os.DirEntry, len(entries))
	for _, e := range entries {
		found[e.Name()] = e
	}
	for _, want := range []struct {
		name  string
		isDir bool
	}{
		{statusDirName, true},
		{rootReadmeName, false},
		{rootAgentsName, false},
		{testConfig.user, true},
	} {
		e, ok := found[want.name]
		if !ok {
			t.Errorf("mount root missing %q (got entries: %v)", want.name, entries)
			continue
		}
		if e.IsDir() != want.isDir {
			t.Errorf("mount root entry %q IsDir()=%v, want %v", want.name, e.IsDir(), want.isDir)
		}
	}

	statusEntries, err := os.ReadDir(filepath.Join(testConfig.mountpoint, statusDirName))
	if err != nil {
		t.Fatalf("ReadDir(.status): %v", err)
	}
	statusFound := make(map[string]bool, len(statusEntries))
	for _, e := range statusEntries {
		statusFound[e.Name()] = true
	}
	for _, name := range []string{statusDaemonName, statusUsersName, statusCacheName} {
		if !statusFound[name] {
			t.Errorf(".status missing %q", name)
		}
	}

	daemonBytes, err := os.ReadFile(filepath.Join(testConfig.mountpoint, statusDirName, statusDaemonName))
	if err != nil {
		t.Fatalf("ReadFile(.status/daemon): %v", err)
	}
	daemonText := string(daemonBytes)
	for _, substr := range []string{
		"daemon=upspinfs\n",
		"version=",
		"pid=",
		"mode=direct\n",
		"mountpoint=" + filepath.Clean(testConfig.mountpoint) + "\n",
		"fuse_control_path=",
		"cache_dir=" + testConfig.cacheDir + "\n",
		"started_at=",
		"uptime=",
		"hang_timeout=0s\n",
		"user=" + testConfig.user + "\n",
	} {
		if !strings.Contains(daemonText, substr) {
			t.Errorf(".status/daemon missing %q:\n%s", substr, daemonText)
		}
	}

	usersBytes, err := os.ReadFile(filepath.Join(testConfig.mountpoint, statusDirName, statusUsersName))
	if err != nil {
		t.Fatalf("ReadFile(.status/users): %v", err)
	}
	usersText := string(usersBytes)
	if !strings.HasPrefix(usersText, "user\tknown_dir\twatching\trefs\n") {
		t.Errorf("unexpected .status/users header:\n%s", usersText)
	}
	if !strings.Contains(usersText, testConfig.user+"\ttrue\t") {
		t.Errorf(".status/users missing %s:\n%s", testConfig.user, usersText)
	}

	cacheBytes, err := os.ReadFile(filepath.Join(testConfig.mountpoint, statusDirName, statusCacheName))
	if err != nil {
		t.Fatalf("ReadFile(.status/cache): %v", err)
	}
	cacheText := string(cacheBytes)
	for _, substr := range []string{
		"cache_dir=" + testConfig.cacheDir + "\n",
		"lru_entries=",
		"lru_bytes=",
		"lru_max_bytes=",
		"cached_nodes=",
		"enoent_entries=",
	} {
		if !strings.Contains(cacheText, substr) {
			t.Errorf(".status/cache missing %q:\n%s", substr, cacheText)
		}
	}

	readmeBytes, err := os.ReadFile(filepath.Join(testConfig.mountpoint, rootReadmeName))
	if err != nil {
		t.Fatalf("ReadFile(README.md): %v", err)
	}
	readmeText := string(readmeBytes)
	for _, substr := range []string{"# Upspin FUSE Mount", ".status/daemon", testConfig.user} {
		if !strings.Contains(readmeText, substr) {
			t.Errorf("README.md missing %q:\n%s", substr, readmeText)
		}
	}

	agentsBytes, err := os.ReadFile(filepath.Join(testConfig.mountpoint, rootAgentsName))
	if err != nil {
		t.Fatalf("ReadFile(AGENTS.md): %v", err)
	}
	agentsText := string(agentsBytes)
	for _, substr := range []string{"# Instructions for AI Agents", ".status/daemon", ".status/users", testConfig.user} {
		if !strings.Contains(agentsText, substr) {
			t.Errorf("AGENTS.md missing %q:\n%s", substr, agentsText)
		}
	}
}

func TestSyntheticFilesAreReadOnly(t *testing.T) {
	paths := []string{
		filepath.Join(testConfig.mountpoint, rootReadmeName),
		filepath.Join(testConfig.mountpoint, rootAgentsName),
		filepath.Join(testConfig.mountpoint, statusDirName, statusDaemonName),
		filepath.Join(testConfig.mountpoint, statusDirName, statusUsersName),
		filepath.Join(testConfig.mountpoint, statusDirName, statusCacheName),
	}
	for _, p := range paths {
		if err := os.WriteFile(p, []byte("mutated"), 0600); err == nil {
			t.Errorf("WriteFile(%q) succeeded, want error", p)
		}
		if err := os.Remove(p); err == nil {
			t.Errorf("Remove(%q) succeeded, want error", p)
		}
	}
	if err := os.WriteFile(filepath.Join(testConfig.mountpoint, statusDirName, "extra"), []byte("x"), 0600); err == nil {
		t.Error("creating file inside .status succeeded, want error")
	}
	if err := os.Remove(filepath.Join(testConfig.mountpoint, statusDirName)); err == nil {
		t.Error("removing .status succeeded, want error")
	}
	if _, err := os.Stat(filepath.Join(testConfig.mountpoint, statusDirName, "nonexistent")); !os.IsNotExist(err) {
		t.Errorf("Stat(.status/nonexistent) = %v, want ENOENT", err)
	}
}

func TestRenderDaemonStatusFields(t *testing.T) {
	f := newUpspinFS(testConfig.cfg, "/mnt/u", "/var/cache/u", maxBytes)
	f.setRuntimeInfo(true, 45*time.Second, "/sys/fs/fuse/connections/42")
	got := string(f.renderDaemonStatus())
	for _, want := range []string{
		"daemon=upspinfs\n",
		"mode=supervised\n",
		"mountpoint=/mnt/u\n",
		"fuse_control_path=/sys/fs/fuse/connections/42\n",
		"cache_dir=/var/cache/u\n",
		"hang_timeout=45s\n",
		"user=" + testConfig.user + "\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("renderDaemonStatus() missing %q:\n%s", want, got)
		}
	}
}
