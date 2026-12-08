// Copyright 2026 The Upspin Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package server

import (
	"crypto/ecdsa"
	"os"
	"testing"

	"upspin.io/bind"
	"upspin.io/config"
	"upspin.io/factotum"
	"upspin.io/pack"
	"upspin.io/test/testutil"
	"upspin.io/upspin"
)

// TestRepackTrees writes two users' trees with the server's key, one of them
// left in the log only, rotates the key, and repacks every tree in the log
// directory: a server with the new key then reads them all, and a second
// run skips them. A third run changes only the packing, to eepq.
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
		// The second user's tree stays in the log: Repack writes what
		// the log recovers.
		if u == users[0] {
			tr, err := s.loadTreeFor(u)
			if err != nil {
				t.Fatal(err)
			}
			if err := tr.Flush(); err != nil {
				t.Fatal(err)
			}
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
	for _, u := range append([]upspin.UserName{serverUser}, users...) {
		putKey(u, rotated.PublicKey())
	}

	check := func(run string, res *RepackResult, err error, rewritten int) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: RepackTrees: %v", run, err)
		}
		for _, u := range users {
			if got := res.Rewritten[u]; got != rewritten {
				t.Errorf("%s: %s: %d directories rewritten, want %d", run, u, got, rewritten)
			}
		}
		if rewritten == 0 && len(res.Skipped) != len(users) {
			t.Errorf("%s: skipped %v, want %v", run, res.Skipped, users)
		}
		if len(res.Failed) != 0 {
			t.Errorf("%s: failed: %v", run, res.Failed)
		}
	}
	readsAll := func(run string, cfg upspin.Config) {
		t.Helper()
		srv, err := New(cfg, logOpt)
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range users {
			if _, err := dial(srv, u).Lookup(upspin.PathName(u) + "/a/b"); err != nil {
				t.Errorf("%s: %s/a/b: %v", run, u, err)
			}
		}
	}

	res, err := RepackTrees(newCfg, logOpt)
	check("first run", res, err, 3)
	readsAll("after the first run", newCfg)

	// A second run finds nothing to do.
	res, err = RepackTrees(newCfg, logOpt)
	check("second run", res, err, 0)

	// A third run changes only the packing, with the same key: every
	// owner has a post-quantum key now.
	pack.SetEnabled(upspin.EEPQPack, true)
	t.Cleanup(func() { pack.SetEnabled(upspin.EEPQPack, false) })
	eepqCfg := config.SetPacking(newCfg, upspin.EEPQPack)
	res, err = RepackTrees(eepqCfg, logOpt)
	check("eepq run", res, err, 3)
	readsAll("after the eepq run", eepqCfg)
}

// TestReadFactotum checks that the factotum RepackTrees reads with has the
// old key as its own, and signs requests to servers with the current one.
func TestReadFactotum(t *testing.T) {
	oldF, err := factotum.NewFromDir(testutil.Repo("key", "testdata", "joe"))
	if err != nil {
		t.Fatal(err)
	}
	newF, err := factotum.NewFromDir(testutil.Repo("key", "testdata", "joe2"))
	if err != nil {
		t.Fatal(err)
	}
	f := readFactotum{Factotum: newF.Pop(), signer: newF}
	if f.PublicKey() != oldF.PublicKey() {
		t.Fatal("readFactotum's own key is not the old key")
	}
	hash := make([]byte, 32)
	sig, err := f.Sign(hash)
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := factotum.ParsePublicKey(newF.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if !ecdsa.Verify(newKey, hash, sig.R, sig.S) {
		t.Error("readFactotum did not sign with the current key")
	}
}
