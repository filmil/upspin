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
	"upspin.io/errors"
	"upspin.io/factotum"
	"upspin.io/pack"
	"upspin.io/test/testutil"
	"upspin.io/upspin"
)

// TestRepackTrees writes two users' trees with the server's key, one left in
// the log only and one with a directory in the log beside flushed ones,
// rotates the key, and repacks every tree in the log directory: a server
// with the new key reads them all, and a second run is harmless. Then a
// packing-only run to eepq, with one owner failing alone and a retry, and a
// rotation between post-quantum keys on the eepq trees.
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
		// The first user's tree is flushed, then gets one more
		// directory that stays in the log, beside flushed ones.
		if u == users[0] {
			tr, err := s.loadTreeFor(u)
			if err != nil {
				t.Fatal(err)
			}
			if err := tr.Flush(); err != nil {
				t.Fatal(err)
			}
			if _, err := makeDirectory(s, upspin.PathName(u)+"/c"); err != nil {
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

	// Directories per tree: the first has /c too.
	want := map[upspin.UserName]int{users[0]: 4, users[1]: 3}
	check := func(run string, res *RepackResult, err error, failed ...upspin.UserName) {
		t.Helper()
		if len(failed) == 0 && err != nil {
			t.Fatalf("%s: RepackTrees: %v", run, err)
		}
		if len(failed) > 0 && err == nil {
			t.Fatalf("%s: RepackTrees: no error, want %v failed", run, failed)
		}
		isFailed := map[upspin.UserName]bool{}
		for _, u := range failed {
			isFailed[u] = true
			if res.Failed[u] == nil {
				t.Errorf("%s: %s did not fail", run, u)
			}
		}
		for _, u := range users {
			if isFailed[u] {
				continue
			}
			if got := res.Rewritten[u]; got != want[u] {
				t.Errorf("%s: %s: %d directories rewritten, want %d", run, u, got, want[u])
			}
		}
		if len(res.Failed) != len(failed) {
			t.Errorf("%s: failed: %v, want %v", run, res.Failed, failed)
		}
		if len(res.Skipped) != 0 {
			t.Errorf("%s: skipped %v, want none", run, res.Skipped)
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
		// The directory that was only in the log before the first run.
		if _, err := dial(srv, users[0]).Lookup(upspin.PathName(users[0]) + "/c"); err != nil {
			t.Errorf("%s: %s/c: %v", run, users[0], err)
		}
	}

	res, err := RepackTrees(newCfg, logOpt)
	check("first run", res, err)
	readsAll("after the first run", newCfg)

	// A second run rewrites the trees again, which is harmless.
	res, err = RepackTrees(newCfg, logOpt)
	check("second run", res, err)

	// A packing-only run, with the same key, to eepq. Every block is
	// wrapped for the tree's owner too, so an owner with a classic key
	// fails, alone: the other tree is done, and a retry after the owner
	// moves to a post-quantum key finishes.
	pack.SetEnabled(upspin.EEPQPack, true)
	t.Cleanup(func() { pack.SetEnabled(upspin.EEPQPack, false) })
	eepqCfg := config.SetPacking(newCfg, upspin.EEPQPack)
	putKey(users[1], oldF.PublicKey())
	res, err = RepackTrees(eepqCfg, logOpt)
	check("eepq run, one owner classic", res, err, users[1])
	putKey(users[1], rotated.PublicKey())
	res, err = RepackTrees(eepqCfg, logOpt)
	check("eepq retry", res, err)
	readsAll("after the eepq run", eepqCfg)

	// Another rotation, between post-quantum keys, on eepq trees: reading
	// with the previous key needs ML-KEM decapsulation through the read
	// factotum.
	rotated2, err := factotum.NewFromKeys(read("pqjoe2", "public.upspinkey"), read("pqjoe2", "secret.upspinkey"), read("pqjoe2", "secret2.upspinkey"))
	if err != nil {
		t.Fatal(err)
	}
	if rotated2.Pop().PublicKey() != rotated.PublicKey() {
		t.Fatal("pqjoe2's archive does not hold pqjoe's key")
	}
	for _, u := range append([]upspin.UserName{serverUser}, users...) {
		putKey(u, rotated2.PublicKey())
	}
	eepqCfg2 := config.SetFactotum(eepqCfg, rotated2)
	res, err = RepackTrees(eepqCfg2, logOpt)
	check("post-quantum rotation", res, err)
	readsAll("after the post-quantum rotation", eepqCfg2)

	// A disabled packing is refused before any tree is touched.
	pack.SetEnabled(upspin.EEPQPack, false)
	if _, err := RepackTrees(eepqCfg2, logOpt); !errors.Is(errors.Invalid, err) {
		t.Errorf("RepackTrees with a disabled packing: got %v, want Invalid", err)
	}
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
