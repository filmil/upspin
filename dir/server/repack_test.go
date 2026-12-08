// Copyright 2026 The Upspin Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package server

import (
	"os"
	"testing"

	"upspin.io/bind"
	"upspin.io/config"
	"upspin.io/errors"
	"upspin.io/factotum"
	"upspin.io/test/testutil"
	"upspin.io/upspin"
)

// TestRepackTrees writes two users' trees with the server's key, rotates the
// key, and repacks every tree in the log directory: a server with the new
// key then reads them all, a second run skips them, and a run without an
// old key to read with is refused.
func TestRepackTrees(t *testing.T) {
	read := func(dir, name string) []byte {
		b, err := os.ReadFile(testutil.Repo("key", "testdata", dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	oldF, err := factotum.NewFromDir(testutil.Repo("key", "testdata", "test"))
	if err != nil {
		t.Fatal(err)
	}
	inProcess := upspin.Endpoint{Transport: upspin.InProcess}
	const serverUser upspin.UserName = "repack-server@server.com"
	users := []upspin.UserName{"repack1@example.com", "repack2@example.com"}

	cfg := config.New()
	cfg = config.SetUserName(cfg, serverUser)
	cfg = config.SetPacking(cfg, upspin.EEPack)
	cfg = config.SetFactotum(cfg, oldF)
	cfg = config.SetKeyEndpoint(cfg, inProcess)
	cfg = config.SetStoreEndpoint(cfg, inProcess)
	cfg = config.SetDirEndpoint(cfg, inProcess)
	key, err := bind.KeyServer(cfg, cfg.KeyEndpoint())
	if err != nil {
		t.Fatal(err)
	}
	// Every directory block is wrapped for the server and the tree's owner.
	putKey := func(name upspin.UserName, pub upspin.PublicKey) {
		t.Helper()
		err := key.Put(&upspin.User{Name: name, Dirs: []upspin.Endpoint{inProcess}, Stores: []upspin.Endpoint{inProcess}, PublicKey: pub})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, u := range append([]upspin.UserName{serverUser}, users...) {
		putKey(u, oldF.PublicKey())
	}

	logDir := t.TempDir()
	logOpt := "logDir=" + logDir
	srv, err := New(cfg, logOpt)
	if err != nil {
		t.Fatal(err)
	}
	dial := func(srv upspin.DirServer, u upspin.UserName) *server {
		t.Helper()
		s, err := srv.Dial(config.SetUserName(cfg, u), inProcess)
		if err != nil {
			t.Fatal(err)
		}
		return s.(*server)
	}
	for _, u := range users {
		s := dial(srv, u)
		for _, dir := range []upspin.PathName{"/", "/a", "/a/b"} {
			if _, err := makeDirectory(s, upspin.PathName(u)+dir); err != nil {
				t.Fatalf("%s%s: %v", u, dir, err)
			}
		}
		tr, err := s.loadTreeFor(u)
		if err != nil {
			t.Fatal(err)
		}
		if err := tr.Flush(); err != nil {
			t.Fatal(err)
		}
		if err := s.closeTree(u); err != nil {
			t.Fatal(err)
		}
	}

	// Rotate the server's key to a post-quantum one, keeping the old key
	// in the archive.
	archive := append([]byte("# EE \n"), read("test", "public.upspinkey")...)
	archive = append(archive, read("test", "secret.upspinkey")...)
	rotated, err := factotum.NewFromKeys(read("pqjoe", "public.upspinkey"), read("pqjoe", "secret.upspinkey"), archive)
	if err != nil {
		t.Fatal(err)
	}
	newCfg := config.SetFactotum(cfg, rotated)
	readCfg := config.SetFactotum(cfg, rotated.Pop())
	for _, u := range append([]upspin.UserName{serverUser}, users...) {
		putKey(u, rotated.PublicKey())
	}

	if _, err := RepackTrees(newCfg, newCfg, logOpt); !errors.Is(errors.Invalid, err) {
		t.Errorf("RepackTrees with the same key to read and write: got %v, want Invalid", err)
	}

	done, err := RepackTrees(readCfg, newCfg, logOpt)
	if err != nil {
		t.Fatalf("RepackTrees: %v", err)
	}
	for _, u := range users {
		if done[u] != 3 {
			t.Errorf("%s: %d directories rewritten, want 3", u, done[u])
		}
	}

	// A second run finds nothing to do.
	done, err = RepackTrees(readCfg, newCfg, logOpt)
	if err != nil {
		t.Fatalf("second RepackTrees: %v", err)
	}
	for _, u := range users {
		if done[u] != 0 {
			t.Errorf("second run: %s: %d directories rewritten, want 0", u, done[u])
		}
	}

	// A server with the new key reads every tree.
	srv2, err := New(newCfg, logOpt)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range users {
		if _, err := dial(srv2, u).Lookup(upspin.PathName(u) + "/a/b"); err != nil {
			t.Errorf("after the repack, %s/a/b: %v", u, err)
		}
	}
}
